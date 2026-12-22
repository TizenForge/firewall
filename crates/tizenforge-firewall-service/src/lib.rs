//! The root service that owns the rules and the group.
mod ask;
mod iptables;
mod watch;
mod web;
mod wifi;

use ask::Asker;
use std::collections::BTreeSet;
use std::error::Error;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use tizenforge_app::{AppControlResult, Application, Event};
use tizenforge_firewall_core::config::{self, Config, Mode};
use tizenforge_firewall_core::group::{self, Group};
use tizenforge_firewall_core::process::{Identity, Processes, Table};
use tizenforge_firewall_core::status::{self, Status};
use tizenforge_firewall_core::{files, sockets};
use tizenforge_packages::ApplicationManager;
use watch::Watch;
use wifi::Wifi;

tizenforge_app::app_main!(main);

/// The time between two steps while an app waits for a question, or without the events of the kernel.
const SCAN: Duration = Duration::from_millis(500);
/// Samsung services can replace the table.
const CHECK: Duration = Duration::from_secs(5);
/// The events tell about each process, so this scan of all processes only repairs an error.
const FULL: Duration = Duration::from_secs(60);
/// WiFi comes soon after the rules at the start of the TV.
const WIFI: Duration = Duration::from_secs(2);
const REPORT: Duration = Duration::from_secs(2);
const NET_CLS: &str = "/sys/fs/cgroup/net_cls";
const SEEN_LIMIT: usize = 200;

fn main(app: &Application) -> Result<(), Box<dyn Error>> {
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        return Err("the firewall needs the root context".into());
    }
    let folder = app.directory_info().data;
    std::fs::create_dir_all(&folder)?;
    let mut firewall = Firewall::new(folder, app)?;
    while !app.stopped() {
        firewall.step(app);
        for event in app.wait(firewall.wait())? {
            match event {
                Event::Terminate => log::info!("firewall: terminate request, the rules stay"),
                Event::LaunchResult { request, result } if result != AppControlResult::None => {
                    firewall.asker.launch_failed(request);
                }
                _ => {}
            }
        }
    }
    firewall.wifi.end(|| is_removed(app.application_id()));
    Ok(())
}

/// The query for one ID still finds the own app after its removal, so this reads the list of all enabled apps.
fn is_removed(id: &str) -> bool {
    ApplicationManager::installed_applications().is_ok_and(|apps| !apps.is_empty() && apps.iter().all(|app| app.application_id != id))
}

struct Firewall {
    folder: PathBuf,
    package: String,
    stamp: Option<(u64, u64, i64, i64)>,
    config: Config,
    active: Option<Mode>,
    processes: Processes,
    table: Table,
    watch: Watch,
    scanned: Option<Instant>,
    /// The screen of the firewall is open and shows the counter.
    ui: bool,
    group: Group,
    /// A thread of a shared process changed its group in this step.
    moved: bool,
    wifi: Wifi,
    asker: Asker,
    checked: Option<Instant>,
    wifi_due: Instant,
    wifi_error: String,
    reported: Option<Instant>,
    /// The inodes of the sockets that already have an owner.
    known: BTreeSet<u64>,
    status: Status,
    config_error: String,
}

impl Firewall {
    fn new(folder: PathBuf, app: &Application) -> io::Result<Firewall> {
        let package = app.package_id();
        let path = folder.join(config::FILE);
        let stamp = files::stamp(&path);
        let (config, config_error) = match config::load(&folder) {
            Ok(config) => (config, String::new()),
            // The firewall can be on, so a damaged file must not open the network.
            Err(e) => (Config { mode: Mode::On, ..Config::default() }, e),
        };
        if !config_error.is_empty() {
            log::error!("firewall: {config_error}");
        }
        log::info!(
            "firewall: mode={} allow={} block={} programs={}",
            config.mode.text(),
            config.allowed.len(),
            config.blocked.len(),
            config.programs.len()
        );
        Ok(Firewall {
            processes: Processes::new("/proc"),
            group: Group::open(Path::new(NET_CLS))?,
            table: Table::default(),
            moved: false,
            watch: Watch::new(app, &folder),
            scanned: None,
            ui: false,
            wifi: Wifi::new(&folder),
            asker: Asker::new(package, Path::new(NET_CLS))?,
            package: package.into(),
            active: None,
            checked: None,
            wifi_due: Instant::now(),
            wifi_error: String::new(),
            reported: None,
            known: BTreeSet::new(),
            status: Status::default(),
            folder,
            stamp,
            config,
            config_error,
        })
    }

    fn step(&mut self, app: &Application) {
        let now = Instant::now();
        let new_config = self.reload() | self.end_limits();
        let active = self.config.mode;
        let mut error = self.config_error.clone();

        let changed = self.active != Some(active);
        let check = changed || self.checked.is_none_or(|at| now - at >= self.interval());

        // The group comes before the rules, so that the rules do not stop an allowed app.
        if let Err(e) = self.sort(check || new_config, now) {
            error = format!("cannot sort the processes: {e}");
        }
        if check {
            self.checked = Some(now);
            match iptables::ensure(active) {
                Ok(()) => {
                    if changed {
                        log::info!("firewall: the rules are now in the mode {}", active.text());
                    }
                    self.active = Some(active);
                    self.status.active = active.text().into();
                }
                Err(e) => {
                    self.active = None;
                    self.status.active = "unknown".into();
                    error = e;
                }
            }
            if active != Mode::Off {
                self.find_sources();
            }
            if self.active.is_some()
                && let Err(e) = web::ensure(active == Mode::On, &self.processes, &self.table)
            {
                error = e;
            }
        }
        if self.active == Some(Mode::On) {
            self.asker.step(app, &self.folder, &self.config, &self.table);
        } else {
            self.asker.pause();
        }
        if (self.asker.moved() | std::mem::take(&mut self.moved))
            && let Err(e) = self.group.settle(&self.table, &self.config)
        {
            log::warn!("firewall: cannot move a shared process: {e}");
        }
        // WiFi can start only when the rules exist. The user can still turn the option off if they fail.
        if now >= self.wifi_due && (self.active.is_some() || !self.config.wifi_waits) {
            let result = self.wifi.step(self.config.wifi_waits, &self.table);
            self.wifi_due = Instant::now() + if result == Ok(true) { WIFI } else { self.interval() };
            self.wifi_error = result.err().unwrap_or_default();
        }
        if error.is_empty() {
            error.clone_from(&self.wifi_error);
        }
        self.report(now, changed, error);
    }

    /// Tells if there is a new config.
    fn reload(&mut self) -> bool {
        let path = self.folder.join(config::FILE);
        let stamp = files::stamp(&path);
        if stamp == self.stamp {
            return false;
        }
        self.stamp = stamp;
        match config::load(&self.folder) {
            Ok(config) => {
                self.status.seen.retain(|name| !config.allows(name));
                // A removed package can open its old sockets again.
                self.known.clear();
                self.asker.reset();
                self.config = config;
                self.config_error.clear();
            }
            Err(e) => {
                log::error!("firewall: {e}");
                self.config_error = e;
            }
        }
        true
    }

    fn end_limits(&mut self) -> bool {
        let ended = self.config.expire();
        if !ended.is_empty() {
            log::info!("firewall: the time limit ended: {}", ended.join(" "));
            self.known.clear();
            self.asker.ask_again();
        }
        !ended.is_empty()
    }

    /// The time between two checks of the rules. Without rules, there is nothing to protect.
    fn interval(&self) -> Duration {
        if self.config.mode == Mode::Off && self.active == Some(Mode::Off) { FULL } else { CHECK }
    }

    /// The longest wait for the next step. An event of the kernel or of the app ends it earlier.
    fn wait(&self) -> Duration {
        let now = Instant::now();
        let mut wait = if self.watch.complete() && !self.asker.waits() { FULL } else { SCAN };
        if self.ui {
            wait = wait.min(REPORT);
        }
        let times = [self.watch.due(), self.checked.map(|at| at + self.interval()), Some(self.wifi_due).filter(|at| *at > now)];
        times.into_iter().flatten().map(|at| at.saturating_duration_since(now)).fold(wait, Duration::min)
    }

    /// Updates the table, and tells if a process changed.
    fn look(&mut self, now: Instant) -> io::Result<bool> {
        let look = self.watch.take(now, &mut self.table);
        let Some(pids) = look.filter(|_| self.scanned.is_some_and(|at| now - at < FULL)) else {
            // Without events, most scans read only the processes that can change.
            let full = self.watch.complete() || self.scanned.is_none_or(|at| now - at >= CHECK);
            self.table.scan(&self.processes, full, now)?;
            if full {
                self.scanned = Some(now);
            }
            self.ui = self.ui_runs();
            return Ok(true);
        };
        let mut changed = false;
        // The label of a thread changes without an event.
        let hosts = if self.checked.is_none_or(|at| now - at >= self.interval()) { self.table.hosts() } else { Default::default() };
        let own = |table: &Table, pid| table.identity(pid).is_some_and(|identity| identity.name() == self.package);
        let mut screen = false;
        for pid in pids.into_iter().chain(hosts) {
            screen |= own(&self.table, pid);
            if self.table.look(&self.processes, pid, now) {
                let allowed = self.table.identity(pid).is_some_and(|identity| identity.allowed(&self.config));
                changed |= self.table.is_thread(pid) || allowed != self.processes.has_access(pid);
            }
            screen |= own(&self.table, pid);
            if !self.table.contains(pid) {
                self.watch.forget(pid);
            }
        }
        // The memory map of a process is slow to read. The screen loads its library after its last event, and the second
        // looks find it.
        if screen {
            self.ui = self.ui_runs();
        }
        Ok(changed)
    }

    fn sort(&mut self, always: bool, now: Instant) -> io::Result<()> {
        if !self.look(now)? && !always {
            return Ok(());
        }
        let change = group::plan(&self.processes, &self.table, &self.config, &self.group.members(&self.table)?);
        let done = self.group.apply(&change, &self.table);
        self.moved |= done.add.iter().chain(&done.remove).any(|&id| self.table.is_thread(id));
        self.moved |= self.group.share(&self.table, &self.config)?;
        for (pid, action) in done.add.iter().map(|pid| (pid, "allow")).chain(done.remove.iter().map(|pid| (pid, "stop"))) {
            let name = self.table.identity(*pid);
            log::info!("firewall: {action} pid={pid} {}", name.map_or("ended", Identity::name));
        }
        Ok(())
    }

    /// Finds the packages and programs without access that have a connection.
    fn find_sources(&mut self) {
        let open: BTreeSet<u64> = sockets::remote(self.processes.path()).into_iter().collect();
        self.known.retain(|inode| open.contains(inode));
        let new: BTreeSet<u64> = open.difference(&self.known).copied().collect();
        if new.is_empty() {
            return;
        }
        // Most new sockets belong to a selected app, so a look at these processes first saves the look at all others.
        let (allowed, others): (Vec<_>, Vec<_>) = self.table.owners().into_iter().partition(|(_, identity)| identity.allowed(&self.config));
        let mut missing = new.clone();
        for (pid, identity) in allowed.into_iter().chain(others) {
            if missing.is_empty() {
                break;
            }
            let count = missing.len();
            for inode in self.processes.sockets(pid) {
                missing.remove(&inode);
            }
            if missing.len() < count
                && !identity.allowed(&self.config)
                && self.status.seen.len() < SEEN_LIMIT
                && self.status.seen.insert(identity.name().into())
            {
                log::info!("firewall: {} has a connection and no access", identity.name());
            }
        }
        self.known.extend(new);
    }

    /// The counter changes all the time, so without the UI only a new mode or a new error goes to the flash memory.
    fn report(&mut self, now: Instant, changed: bool, error: String) {
        let new = error != self.status.error;
        if new && !error.is_empty() {
            log::error!("firewall: {error}");
        }
        self.status.error = error;
        let due = self.reported.is_none_or(|at| now - at >= REPORT);
        if due {
            self.reported = Some(now);
        }
        let shown = due && self.ui;
        if !(changed || new || shown) {
            return;
        }
        if let Some(active) = self.active.filter(|_| shown) {
            self.status.stopped = iptables::stopped(active);
        }
        self.status.uptime = status::uptime();
        if let Err(e) = files::replace(&self.folder, status::FILE, &self.status.text(), false) {
            log::error!("firewall: cannot write the status: {e}");
        }
    }

    /// The owner process that started this service has the same label, but it does not load the library of the UI.
    fn ui_runs(&self) -> bool {
        self.table.iter().any(|(pid, identity)| {
            identity.is_some_and(|identity| identity.name() == self.package) && self.processes.maps(pid, "libtizenforge_firewall_ui.so")
        })
    }
}
