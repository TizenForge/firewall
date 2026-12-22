//! The kernel reports the start, the end and each change of a process to root, through the process connector of netlink.
use std::collections::BTreeSet;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

const CN_IDX_PROC: u32 = 1;
const CN_VAL_PROC: u32 = 1;
const LISTEN: u32 = 1;
const FORK: u32 = 1;
/// fork, exec, user ID, group ID, session, name and exit. A new app changes its name after its label.
const WANTED: u32 = 0x1 | 0x2 | 0x4 | 0x40 | 0x80 | 0x200 | 0x8000_0000;
const HEADER: usize = 16;
const CONNECTOR: usize = 20;
/// The events of some seconds, so that a busy service loses none.
const BUFFER: libc::c_int = 1 << 20;

pub struct ProcessEvents(OwnedFd);

/// The processes that changed. `lost` tells that the kernel dropped events, so only a scan of all processes helps.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Changes {
    pub pids: BTreeSet<u32>,
    /// The new copies of a process. A copy has the program, the label and the group of its parent.
    /// Each entry is the parent and the copy, in the order of the kernel.
    pub copies: Vec<(u32, u32)>,
    /// The processes with a thread that changed.
    pub threads: BTreeSet<u32>,
    pub lost: bool,
}

impl ProcessEvents {
    pub fn open() -> io::Result<ProcessEvents> {
        let kind = libc::SOCK_DGRAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK;
        // SAFETY: socket has no preconditions.
        let fd = unsafe { libc::socket(libc::AF_NETLINK, kind, libc::NETLINK_CONNECTOR) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the descriptor is new and nothing else owns it.
        let socket = unsafe { OwnedFd::from_raw_fd(fd) };
        let size = BUFFER;
        // SAFETY: the option has the type c_int, and the kernel only reads it. The default size is also enough most of the time.
        unsafe { libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_RCVBUFFORCE, (&raw const size).cast(), 4) };
        // SAFETY: zero is a valid value for each field of the address.
        let mut address: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        address.nl_family = libc::AF_NETLINK as _;
        address.nl_groups = CN_IDX_PROC;
        // SAFETY: the pointer and the size describe the address above.
        if unsafe { libc::bind(fd, (&raw const address).cast(), size_of::<libc::sockaddr_nl>() as _) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let request = request();
        // SAFETY: the pointer and the size describe the request.
        if unsafe { libc::send(fd, request.as_ptr().cast(), request.len(), 0) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(ProcessEvents(socket))
    }

    /// Adds the events that the kernel has now. It does not wait.
    pub fn read(&self, changes: &mut Changes) -> io::Result<()> {
        let mut data = [0u8; 4096];
        loop {
            // SAFETY: the pointer and the size describe the buffer.
            let size = unsafe { libc::recv(self.0.as_raw_fd(), data.as_mut_ptr().cast(), data.len(), 0) };
            if let Ok(size) = usize::try_from(size) {
                match process(&data[..size]) {
                    Some((pid, Kind::Copy(parent))) => changes.copies.push((parent, pid)),
                    Some((pid, Kind::Change)) => _ = changes.pids.insert(pid),
                    Some((pid, Kind::Thread)) => _ = changes.threads.insert(pid),
                    None => {}
                }
                continue;
            }
            let e = io::Error::last_os_error();
            match e.raw_os_error() {
                Some(libc::EAGAIN) => return Ok(()),
                Some(libc::EINTR) => {}
                Some(libc::ENOBUFS) => changes.lost = true,
                _ => return Err(e),
            }
        }
    }
}

impl std::os::fd::AsFd for ProcessEvents {
    fn as_fd(&self) -> std::os::fd::BorrowedFd<'_> {
        self.0.as_fd()
    }
}

/// Asks the kernel for the events: the netlink header, the connector header and one number.
fn request() -> Vec<u8> {
    let mut data = Vec::new();
    data.extend(((HEADER + CONNECTOR + 4) as u32).to_ne_bytes());
    data.extend((libc::NLMSG_DONE as u16).to_ne_bytes());
    data.extend([0; 10]);
    for value in [CN_IDX_PROC, CN_VAL_PROC, 0, 0] {
        data.extend(value.to_ne_bytes());
    }
    data.extend(4u16.to_ne_bytes());
    data.extend([0; 2]);
    data.extend(LISTEN.to_ne_bytes());
    data
}

#[derive(Debug, PartialEq, Eq)]
enum Kind {
    /// The parent of the copy.
    Copy(u32),
    Change,
    Thread,
}

/// The process of one event. `None` for an event that does not matter.
fn process(data: &[u8]) -> Option<(u32, Kind)> {
    let start = HEADER + CONNECTOR;
    let word = |at: usize| Some(u32::from_ne_bytes(data.get(at..at + 4)?.try_into().ok()?));
    let what = word(start)?;
    if what & WANTED == 0 {
        return None;
    }
    // After the kind, the processor and the time. The first two numbers of a fork are the parent.
    let at = start + 16 + if what == FORK { 8 } else { 0 };
    let (pid, group) = (word(at)?, word(at + 4)?);
    let kind = match (pid == group, what) {
        (false, _) => Kind::Thread,
        (true, FORK) => Kind::Copy(word(start + 20)?),
        _ => Kind::Change,
    };
    Some((group, kind))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(what: u32, words: [u32; 4]) -> Vec<u8> {
        let mut data = vec![0; HEADER + CONNECTOR];
        data.extend(what.to_ne_bytes());
        data.extend([0; 12]);
        words.iter().for_each(|word| data.extend(word.to_ne_bytes()));
        data
    }

    #[test]
    fn an_event_gives_the_process_and_no_thread() {
        assert_eq!(process(&event(FORK, [10, 10, 20, 20])), Some((20, Kind::Copy(10))));
        assert_eq!(process(&event(FORK, [10, 10, 21, 20])), Some((20, Kind::Thread)), "a new thread");
        assert_eq!(process(&event(0x200, [20, 20, 0, 0])), Some((20, Kind::Change)));
        assert_eq!(process(&event(0x200, [21, 20, 0, 0])), Some((20, Kind::Thread)), "the name of a thread");
        assert_eq!(process(&event(0x8000_0000, [20, 20, 0, 0])), Some((20, Kind::Change)));
        assert_eq!(process(&event(0, [0, 0, 0, 0])), None, "the answer to the request");
        assert_eq!(process(&event(FORK, [10, 10, 20, 20])[..50]), None);
    }

    #[test]
    fn the_request_has_its_own_length() {
        let request = request();
        assert_eq!(request.len(), 40);
        assert_eq!(request[..4], 40u32.to_ne_bytes());
    }
}
