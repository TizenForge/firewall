//! Ends the wait of the service when a process or the config changes.
use std::cell::RefCell;
use std::collections::BTreeSet;
use std::ffi::CString;
use std::io;
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::rc::{Rc, Weak};
use std::time::{Duration, Instant};
use tizenforge_app::{Application, Event, Source};
use tizenforge_firewall_core::events::{Changes, ProcessEvents};
use tizenforge_firewall_core::process::Table;

/// A process can get its label some milliseconds after its last event.
const LOOKS: [Duration; 2] = [Duration::from_millis(30), Duration::from_millis(300)];
/// The second looks at many processes share one step.
const GRID: u128 = 30;

struct Processes {
    events: ProcessEvents,
    changes: Changes,
    error: Option<io::Error>,
}

impl Source for Processes {
    fn prepare(&mut self) -> tizenforge_app::Result<Option<Duration>> {
        Ok(None)
    }

    fn dispatch(&mut self, readable: bool, _: &mut Vec<Event>) -> tizenforge_app::Result<()> {
        if readable && let Err(e) = self.events.read(&mut self.changes) {
            self.error = Some(e);
        }
        Ok(())
    }
}

struct Folder(OwnedFd);

impl Source for Folder {
    fn prepare(&mut self) -> tizenforge_app::Result<Option<Duration>> {
        Ok(None)
    }

    /// The end of the wait is enough, because each step compares the config.
    fn dispatch(&mut self, readable: bool, _: &mut Vec<Event>) -> tizenforge_app::Result<()> {
        let mut data = [0u8; 4096];
        // SAFETY: the pointer and the size describe the buffer, and the descriptor does not block.
        while readable && unsafe { libc::read(self.0.as_raw_fd(), data.as_mut_ptr().cast(), data.len()) } > 0 {}
        Ok(())
    }
}

pub struct Watch {
    processes: Option<Rc<RefCell<Processes>>>,
    folder: Option<Rc<RefCell<Folder>>>,
    /// The second looks at a process.
    due: BTreeSet<(Instant, u32)>,
    start: Instant,
}

/// The processes to look at. `None` means all of them.
pub type Look = Option<BTreeSet<u32>>;

impl Watch {
    /// Without the events, the service works as before with a scan of the processes.
    pub fn new(app: &Application, folder: &Path) -> Watch {
        let processes = watch_processes(app).inspect_err(|e| log::warn!("firewall: no process events: {e}")).ok();
        let folder = watch_folder(app, folder).inspect_err(|e| log::warn!("firewall: no events of the config: {e}")).ok();
        Watch { processes, folder, due: BTreeSet::new(), start: Instant::now() }
    }

    /// True when the wait ends for each new process and for each new config.
    pub fn complete(&self) -> bool {
        self.processes.is_some() && self.folder.is_some()
    }

    pub fn take(&mut self, now: Instant, table: &mut Table) -> Look {
        let processes = self.processes.as_ref()?;
        let (mut changes, error) = {
            let mut processes = processes.borrow_mut();
            (std::mem::take(&mut processes.changes), processes.error.take())
        };
        if let Some(e) = error {
            log::error!("firewall: the process events ended: {e}");
            self.processes = None;
            return None;
        }
        // The table needs the parents before it forgets the processes that ended.
        for &(parent, pid) in &changes.copies {
            table.copied(parent, pid);
        }
        // The threads of other processes do not matter.
        changes.pids.extend(changes.threads.intersection(&table.hosts()));
        let start = self.start;
        let later = |wait: Duration| {
            let steps = (now + wait - start).as_millis().div_ceil(GRID);
            start + Duration::from_millis((steps * GRID) as u64)
        };
        self.due.extend(
            changes
                .pids
                .iter()
                .copied()
                .chain(changes.copies.iter().map(|copy| copy.1))
                .flat_map(|pid| LOOKS.map(|wait| (later(wait), pid))),
        );
        if changes.lost {
            log::warn!("firewall: the kernel dropped process events");
            return None;
        }
        let due = self.due.extract_if(.., |(at, _)| *at <= now).map(|(_, pid)| pid);
        Some(due.chain(changes.pids).collect())
    }

    /// Ends the second looks at a process that ended.
    pub fn forget(&mut self, pid: u32) {
        self.due.retain(|(_, other)| *other != pid);
    }

    pub fn due(&self) -> Option<Instant> {
        self.due.first().map(|(at, _)| *at)
    }
}

fn watch_processes(app: &Application) -> Result<Rc<RefCell<Processes>>, Box<dyn std::error::Error>> {
    let source = Rc::new(RefCell::new(Processes { events: ProcessEvents::open()?, changes: Changes::default(), error: None }));
    let weak: Weak<RefCell<dyn Source>> = Rc::downgrade(&(source.clone() as Rc<RefCell<dyn Source>>));
    app.add_source(source.borrow().events.as_fd(), weak)?;
    Ok(source)
}

fn watch_folder(app: &Application, folder: &Path) -> Result<Rc<RefCell<Folder>>, Box<dyn std::error::Error>> {
    // SAFETY: inotify_init1 has no preconditions.
    let fd = unsafe { libc::inotify_init1(libc::IN_CLOEXEC | libc::IN_NONBLOCK) };
    if fd < 0 {
        return Err(io::Error::last_os_error().into());
    }
    // SAFETY: the descriptor is new and nothing else owns it.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let path = CString::new(folder.as_os_str().as_bytes())?;
    let events = libc::IN_CLOSE_WRITE | libc::IN_MOVED_TO | libc::IN_DELETE | libc::IN_ONLYDIR;
    // SAFETY: the path ends with a null byte.
    if unsafe { libc::inotify_add_watch(fd.as_raw_fd(), path.as_ptr(), events) } < 0 {
        return Err(io::Error::last_os_error().into());
    }
    let source = Rc::new(RefCell::new(Folder(fd)));
    let weak: Weak<RefCell<dyn Source>> = Rc::downgrade(&(source.clone() as Rc<RefCell<dyn Source>>));
    app.add_source(source.borrow().0.as_fd(), weak)?;
    Ok(source)
}
