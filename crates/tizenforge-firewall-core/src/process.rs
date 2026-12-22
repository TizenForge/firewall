//! Finds the package or the program of a process.
use crate::config::{Config, Verdict};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const APPS: [&str; 2] = ["/opt/usr/apps/", "/usr/apps/"];

const RUNTIMES: [&str; 2] = ["/corerun", "/dotnet"];

/// The folder where sdbd puts the files of the SDK tools. `/home/owner` is a link to `/opt/usr/home/owner`.
const SDK_TOOLS: [&str; 2] = ["/opt/usr/home/owner/share/tmp/sdk_tools/", "/home/owner/share/tmp/sdk_tools/"];

/// The root helpers of tizenforge run from the SDK folder and detach from sdbd, so they share its rule.
const SDBD: &str = "/usr/sbin/sdbd";
/// A new process changes its program and its label in this time.
const YOUNG: Duration = Duration::from_secs(10);

/// Samsung runs the background services of all web apps as threads of this program. Each thread has the label of its app.
const HOST: &str = "/usr/bin/wrt-service";
/// The process that the TV starts beside each of these services.
const LAUNCHER: &str = "/usr/bin/wrt-service-launcher";

/// The processes of the last scan, and the threads of [`HOST`] beside them. A scan of all labels is slow on the TV, so most scans
/// read only the processes that can change.
#[derive(Default)]
pub struct Table {
    entries: BTreeMap<u32, Entry>,
    /// The packages and programs that a process comes from. The kernel forgets a parent that ended.
    origins: BTreeMap<u32, Vec<Identity>>,
}

struct Entry {
    identity: Option<Identity>,
    loader: bool,
    since: Instant,
    /// The process of a thread of [`HOST`]. Its first thread has the same number as the process.
    host: Option<u32>,
}

impl Table {
    pub fn scan(&mut self, processes: &Processes, full: bool, now: Instant) -> std::io::Result<()> {
        let pids: BTreeSet<u32> = processes.all()?.into_iter().collect();
        self.entries.retain(|pid, entry| pids.contains(&entry.host.unwrap_or(*pid)));
        self.origins.retain(|pid, _| pids.contains(pid));
        for &pid in &pids {
            let old = self.entries.get(&pid);
            if !full && old.is_some_and(|old| old.host.is_none() && !old.loader && now - old.since > YOUNG) {
                continue;
            }
            self.read(processes, pid, now);
        }
        for pid in pids {
            self.trace(processes, pid);
        }
        Ok(())
    }

    /// Finds the origins of a process that started before the first event.
    fn trace(&mut self, processes: &Processes, pid: u32) {
        let mut line = vec![pid];
        while let Some(&last) = line.last()
            && !self.origins.contains_key(&last)
            && let Some(parent) = processes.parent(last).filter(|parent| *parent != 0 && !line.contains(parent))
        {
            line.push(parent);
        }
        for pair in line.windows(2).rev() {
            self.copied(pair[1], pair[0]);
        }
    }

    /// Notes the parent of a new process. A package does not pass on the origins that it has itself.
    pub fn copied(&mut self, parent: u32, pid: u32) {
        let identity = self.identity(parent).cloned();
        let mut origins = match identity {
            Some(Identity::Package(_)) => Vec::new(),
            _ => self.origins.get(&parent).cloned().unwrap_or_default(),
        };
        if let Some(identity) = identity.filter(|identity| !origins.contains(identity)) {
            origins.push(identity);
        }
        self.origins.insert(pid, origins);
    }

    /// Tells if a process comes from a package or a program with access.
    pub fn inherits(&self, pid: u32, config: &Config) -> bool {
        self.origins.get(&pid).is_some_and(|origins| origins.iter().any(|origin| origin.allowed(config)))
    }

    /// Reads one process again after an event, and tells if its identity changed.
    pub fn look(&mut self, processes: &Processes, pid: u32, now: Instant) -> bool {
        if !processes.path().join(pid.to_string()).exists() {
            self.entries.retain(|other, entry| *other != pid && entry.host != Some(pid));
            self.origins.remove(&pid);
            // The kernel takes an ended process out of its group.
            return false;
        }
        self.read(processes, pid, now)
    }

    fn read(&mut self, processes: &Processes, pid: u32, now: Instant) -> bool {
        let (identity, loader) = processes.look(&pid.to_string());
        let host = (identity == Some(Identity::Program(HOST.into()))).then_some(pid);
        let mut changed = self.put(pid, identity, loader, host, now);
        if host.is_none() {
            return changed;
        }
        let threads = processes.threads(pid);
        self.entries.retain(|thread, entry| {
            let ended = entry.host == host && !threads.contains(thread);
            changed |= ended;
            !ended
        });
        for thread in threads.into_iter().filter(|thread| *thread != pid) {
            let (identity, _) = processes.look(&format!("{pid}/task/{thread}"));
            changed |= self.put(thread, identity, false, host, now);
        }
        changed
    }

    fn put(&mut self, id: u32, identity: Option<Identity>, loader: bool, host: Option<u32>, now: Instant) -> bool {
        let old = self.entries.get(&id);
        let since = old.map_or(now, |old| old.since);
        let changed = old.is_none_or(|old| old.identity != identity);
        self.entries.insert(id, Entry { identity, loader, since, host });
        changed
    }

    /// The processes whose threads belong to more than one app.
    pub fn hosts(&self) -> BTreeSet<u32> {
        self.entries.values().filter_map(|entry| entry.host).collect()
    }

    pub fn host(&self, id: u32) -> Option<u32> {
        self.entries.get(&id)?.host
    }

    pub fn is_thread(&self, id: u32) -> bool {
        self.host(id).is_some()
    }

    /// The threads of a host that belong to no app.
    pub fn helpers(&self, host: u32) -> Vec<u32> {
        let helper = |entry: &Entry| entry.host == Some(host) && !matches!(entry.identity, Some(Identity::Package(_)));
        self.entries.iter().filter(|(_, entry)| helper(entry)).map(|(&id, _)| id).collect()
    }

    /// The apps in a host.
    pub fn apps(&self, host: u32) -> BTreeSet<&str> {
        let app = |entry: &'_ Entry| entry.host == Some(host) && matches!(entry.identity, Some(Identity::Package(_)));
        self.entries.values().filter(|entry| app(entry)).filter_map(|entry| Some(entry.identity.as_ref()?.name())).collect()
    }

    /// Tells if the helpers of a host work for an app with access.
    pub fn shares(&self, host: u32, config: &Config) -> bool {
        self.apps(host).into_iter().any(|id| config.verdict(id, false) == Verdict::Allow)
    }

    /// One process or thread for each owner of sockets. The threads of a host share their sockets, so its apps count and
    /// not the program.
    pub fn owners(&self) -> Vec<(u32, &Identity)> {
        let mut seen = BTreeSet::new();
        let apps: BTreeSet<u32> = self
            .entries
            .values()
            .filter(|entry| matches!(entry.identity, Some(Identity::Package(_))))
            .filter_map(|entry| entry.host)
            .collect();
        let mut owner = |id: u32, entry: &Entry| match (&entry.identity, entry.host) {
            (Some(Identity::Program(_)), Some(host)) => id == host && !apps.contains(&host),
            (Some(Identity::Package(name)), Some(host)) => seen.insert((host, name.clone())),
            _ => true,
        };
        self.entries
            .iter()
            .filter(|&(&id, entry)| owner(id, entry))
            .filter_map(|(&id, entry)| Some((id, entry.identity.as_ref()?)))
            .collect()
    }

    pub fn contains(&self, pid: u32) -> bool {
        self.entries.contains_key(&pid)
    }

    pub fn iter(&self) -> impl Iterator<Item = (u32, Option<&Identity>)> {
        self.entries.iter().map(|(&pid, entry)| (pid, entry.identity.as_ref()))
    }

    pub fn identity(&self, pid: u32) -> Option<&Identity> {
        self.entries.get(&pid)?.identity.as_ref()
    }
}

pub struct Processes {
    proc: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Identity {
    Package(String),
    Program(String),
}

impl Identity {
    pub fn name(&self) -> &str {
        match self {
            Identity::Package(name) | Identity::Program(name) => name,
        }
    }

    pub fn allowed(&self, config: &Config) -> bool {
        match self {
            Identity::Package(id) => config.verdict(id, false) == Verdict::Allow,
            Identity::Program(path) => config.programs.contains(path),
        }
    }
}

impl Processes {
    pub fn new(proc: impl Into<PathBuf>) -> Self {
        Processes { proc: proc.into() }
    }

    pub fn path(&self) -> &Path {
        &self.proc
    }

    pub fn all(&self) -> std::io::Result<Vec<u32>> {
        Ok(fs::read_dir(&self.proc)?.flatten().filter_map(|entry| entry.file_name().to_str()?.parse().ok()).collect())
    }

    fn file(&self, pid: u32, name: &str) -> PathBuf {
        self.proc.join(pid.to_string()).join(name)
    }

    /// `None` for a kernel thread and for a process that ended.
    pub fn identity(&self, pid: u32) -> Option<Identity> {
        self.look(&pid.to_string()).0
    }

    /// Also tells if the process has the label of an app loader, which becomes an app without a new process. `id` is the number of a process, or `<process>/task/<thread>`.
    fn look(&self, id: &str) -> (Option<Identity>, bool) {
        let folder = self.proc.join(id);
        let label = fs::read(folder.join("attr/current")).unwrap_or_default();
        if let Some(id) = package_of_label(&label) {
            return (Some(Identity::Package(id)), false);
        }
        let loader = label.strip_suffix(b"\0").unwrap_or(&label) == b"User";
        let Some(program) = fs::read_link(folder.join("exe")).ok().and_then(|path| path.to_str().map(String::from)) else {
            return (None, loader);
        };
        // The root context of loader has no package label. A process can change its command line, so only root counts.
        if RUNTIMES.iter().any(|name| program.ends_with(name)) && status(&folder, "Uid:") == Some(0) {
            let line = fs::read(folder.join("cmdline")).unwrap_or_default();
            if let Some(id) = package_of_command(&line) {
                return (Some(Identity::Package(id)), loader);
            }
            let session = fs::read_link(folder.join("cwd")).unwrap_or_default();
            if sdk_tool(&line, &session) {
                return (Some(Identity::Program(SDBD.into())), loader);
            }
        }
        (Some(Identity::Program(program)), loader)
    }

    pub fn has_access(&self, pid: u32) -> bool {
        let text = fs::read_to_string(self.file(pid, "cgroup")).unwrap_or_default();
        text.lines().filter_map(|line| line.split_once("net_cls:/")).any(|(_, group)| group == crate::group::NAME)
    }

    /// The application IDs of the web services that run.
    pub fn web_services(&self, table: &Table) -> BTreeSet<String> {
        let service = |(pid, identity): (u32, Option<&Identity>)| {
            let Some(Identity::Package(package)) = identity else {
                return None;
            };
            if fs::read_link(self.file(pid, "exe")).ok()? != Path::new(LAUNCHER) {
                return None;
            }
            // The app can change its command line, so the ID must belong to the package.
            let line = fs::read(self.file(pid, "cmdline")).ok()?;
            let id = std::str::from_utf8(line.split(|byte| *byte == 0).next()?).ok()?.rsplit('/').next()?;
            let rest = id.strip_prefix(package.as_str())?.strip_prefix('.')?;
            let valid = !rest.is_empty() && rest.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte));
            valid.then(|| id.to_owned())
        };
        table.iter().filter_map(service).collect()
    }

    pub fn parent(&self, pid: u32) -> Option<u32> {
        status(&self.proc.join(pid.to_string()), "PPid:")
    }

    fn threads(&self, pid: u32) -> BTreeSet<u32> {
        let folder = fs::read_dir(self.file(pid, "task"));
        folder.into_iter().flatten().flatten().filter_map(|entry| entry.file_name().to_str()?.parse().ok()).collect()
    }

    /// Tells if the process has the file `name` in its memory.
    pub fn maps(&self, pid: u32, name: &str) -> bool {
        let maps = fs::read_to_string(self.file(pid, "maps")).unwrap_or_default();
        maps.lines().any(|line| line.rsplit('/').next() == Some(name))
    }

    /// The inodes of the open sockets.
    pub fn sockets(&self, pid: u32) -> Vec<u64> {
        let Ok(files) = fs::read_dir(self.file(pid, "fd")) else {
            return Vec::new();
        };
        files
            .flatten()
            .filter_map(|file| {
                let target = fs::read_link(file.path()).ok()?;
                let inode = target.as_os_str().as_bytes().strip_prefix(b"socket:[")?.strip_suffix(b"]")?;
                std::str::from_utf8(inode).ok()?.parse().ok()
            })
            .collect()
    }
}

fn status(folder: &Path, key: &str) -> Option<u32> {
    let text = fs::read_to_string(folder.join("status")).ok()?;
    text.lines().find_map(|line| line.strip_prefix(key))?.split_whitespace().next()?.parse().ok()
}

/// `User::Pkg::<package>`, with `::App::<app>` for an app of a hybrid package.
fn package_of_label(label: &[u8]) -> Option<String> {
    let label = std::str::from_utf8(label).ok()?.trim_end_matches(['\0', '\n']);
    let id = label.strip_prefix("User::Pkg::")?;
    let id = id.split_once("::").map_or(id, |(id, _)| id);
    (!id.is_empty()).then(|| id.into())
}

fn package_of_command(line: &[u8]) -> Option<String> {
    line.split(|&byte| byte == 0).filter_map(|word| std::str::from_utf8(word).ok()).find_map(|word| {
        let (id, file) = APPS.iter().find_map(|folder| word.strip_prefix(folder))?.split_once('/')?;
        file.ends_with("TizenForge.Loader.dll").then(|| id.into())
    })
}

/// Tells if the command starts a .NET program from the SDK folder. A relative path starts in `folder`.
fn sdk_tool(line: &[u8], folder: &Path) -> bool {
    line.split(|&byte| byte == 0).filter_map(|word| std::str::from_utf8(word).ok()).any(|word| {
        let path = folder.join(word);
        let Some(path) = path.to_str() else {
            return false;
        };
        path.ends_with(".dll") && !path.contains("/../") && SDK_TOOLS.iter().any(|tools| path.starts_with(tools))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels() {
        let package = |label: &[u8]| package_of_label(label);
        assert_eq!(package(b"User::Pkg::org.example.app\0").as_deref(), Some("org.example.app"));
        assert_eq!(package(b"User::Pkg::org.example::App::org.example.ui").as_deref(), Some("org.example"));
        for other in [&b"User"[..], b"System::Privileged", b"_", b"User::Pkg::", b""] {
            assert_eq!(package(other), None);
        }
    }

    #[test]
    fn root_commands() {
        let line = b"/usr/share/dotnet.tizen/netcoreapp/corerun\0/opt/usr/apps/org.example.sshd/bin/TizenForge.Loader.dll\0";
        assert_eq!(package_of_command(line).as_deref(), Some("org.example.sshd"));
        assert_eq!(package_of_command(b"cat\0/opt/usr/apps/org.example.sshd/bin/x\0"), None);
    }

    #[test]
    fn sdk_tools() {
        let session = Path::new("/opt/usr/home/owner/share/tmp/sdk_tools/archive-root-0123456789abcdef");
        let line = b"/usr/bin/dotnet\0TizenForge.Loader.dll\0--library\0libtizenforge_root_session.so\0";
        assert!(sdk_tool(line, session));
        let home = b"/usr/bin/dotnet\0/home/owner/share/tmp/sdk_tools/tizenforge-home-control/TizenForge.Loader.dll\0";
        assert!(sdk_tool(home, Path::new("/")));
        assert!(!sdk_tool(line, Path::new("/tmp")));
        assert!(!sdk_tool(b"/usr/bin/dotnet\0../../x/TizenForge.Loader.dll\0", session));
        assert!(!sdk_tool(b"/usr/bin/dotnet\0x.so\0", session));
    }
}
