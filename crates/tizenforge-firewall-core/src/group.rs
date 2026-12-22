//! The `net_cls` group of the processes that have network access.
use crate::config::Config;
use crate::process::{Identity, Processes, Table};
use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

pub const CLASS: u32 = 0x00f1_0001;
pub(crate) const NAME: &str = "tizenforge-firewall";
/// The threads of a shared process that belong to no app.
pub const SHARED_CLASS: u32 = CLASS + 0x100;
const SHARED: &str = "tizenforge-firewall-shared";

pub struct Group {
    root: PathBuf,
    folder: PathBuf,
    shared: PathBuf,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Change {
    pub add: Vec<u32>,
    pub remove: Vec<u32>,
}

impl Group {
    pub fn open(root: &Path) -> io::Result<Group> {
        let open = |name: &str, class: u32| {
            let folder = root.join(name);
            match fs::create_dir(&folder) {
                Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(e),
                _ => {}
            }
            fs::write(folder.join("net_cls.classid"), class.to_string())?;
            Ok(folder)
        };
        Ok(Group { root: root.into(), folder: open(NAME, CLASS)?, shared: open(SHARED, SHARED_CLASS)? })
    }

    pub fn members(&self, table: &Table) -> io::Result<BTreeSet<u32>> {
        members(&self.folder, table)
    }

    /// Moves the threads without an app while an app in their process has access, and tells if a thread moved.
    pub fn share(&self, table: &Table, config: &Config) -> io::Result<bool> {
        let members = members(&self.shared, table)?;
        let mut moved = false;
        for host in table.hosts() {
            let shared = table.shares(host, config);
            for thread in table.helpers(host) {
                if shared != members.contains(&thread) && !(table.identity(thread).is_some_and(|identity| identity.allowed(config))) {
                    // A thread can end at any time.
                    moved |= enter(if shared { &self.shared } else { &self.root }, thread, table).is_ok();
                }
            }
        }
        Ok(moved)
    }

    /// The move of a thread gives its class to all open sockets of the process, and a write of the same group does nothing.
    /// So the first thread moves last. The rules then end the old connections, and each app connects again with its own class.
    pub fn settle(&self, table: &Table, config: &Config) -> io::Result<()> {
        for host in table.hosts() {
            let folder = if table.identity(host).is_some_and(|identity| identity.allowed(config)) {
                &self.folder
            } else if table.shares(host, config) {
                &self.shared
            } else {
                continue;
            };
            match enter(&self.root, host, table).and_then(|()| enter(folder, host, table)) {
                // The process ended, and its event comes soon.
                Err(e) if e.raw_os_error() == Some(libc::ESRCH) => {}
                result => result?,
            }
        }
        Ok(())
    }

    /// Moves the processes, and gives the moves that the kernel accepted.
    pub fn apply(&self, change: &Change, table: &Table) -> Change {
        let into = |folder: &Path, pids: &[u32]| {
            let moved = |pid: &&u32| enter(folder, **pid, table).is_ok();
            pids.iter().filter(moved).copied().collect()
        };
        Change { add: into(&self.folder, &change.add), remove: into(&self.root, &change.remove) }
    }
}

/// The processes in a group, and the threads of the processes that belong to more than one app.
pub(crate) fn members(folder: &Path, table: &Table) -> io::Result<BTreeSet<u32>> {
    let read = |file: &str| -> io::Result<BTreeSet<u32>> {
        Ok(fs::read_to_string(folder.join(file))?.lines().filter_map(|line| line.parse().ok()).collect())
    };
    let mut ids = read("cgroup.procs")?;
    if !table.hosts().is_empty() {
        ids.retain(|&id| !table.is_thread(id));
        ids.extend(read("tasks")?.into_iter().filter(|&id| table.is_thread(id)));
    }
    Ok(ids)
}

/// Moves a process with all its threads, or only one thread of a process that belongs to more than one app.
pub(crate) fn enter(folder: &Path, id: u32, table: &Table) -> io::Result<()> {
    fs::write(folder.join(if table.is_thread(id) { "tasks" } else { "cgroup.procs" }), id.to_string())
}

/// Compares the members with the choices. A child of an allowed process stays, unless it belongs to another package.
pub fn plan(processes: &Processes, table: &Table, config: &Config, members: &BTreeSet<u32>) -> Change {
    let mut keep = BTreeSet::new();
    let mut doubtful = BTreeSet::new();
    let mut change = Change::default();
    for (pid, identity) in table.iter() {
        let member = members.contains(&pid);
        if identity.is_some_and(|identity| identity.allowed(config)) {
            keep.insert(pid);
            if !member {
                change.add.push(pid);
            }
        } else if member {
            match identity {
                Some(Identity::Program(_)) if table.inherits(pid, config) => _ = keep.insert(pid),
                Some(Identity::Program(_)) => _ = doubtful.insert(pid),
                Some(Identity::Package(_)) => change.remove.push(pid),
                None => {}
            }
        }
    }
    loop {
        let children: Vec<u32> =
            doubtful.iter().copied().filter(|&pid| processes.parent(pid).is_some_and(|parent| keep.contains(&parent))).collect();
        if children.is_empty() {
            break;
        }
        for pid in children {
            doubtful.remove(&pid);
            keep.insert(pid);
        }
    }
    change.remove.extend(doubtful);
    change.add.sort_unstable();
    change.remove.sort_unstable();
    change
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::files::scratch;

    fn process(proc: &Path, pid: u32, parent: u32, uid: u32, label: &str, exe: &str, command: &str) {
        let folder = proc.join(pid.to_string());
        fs::create_dir_all(folder.join("attr")).unwrap();
        fs::write(folder.join("attr/current"), label).unwrap();
        fs::write(folder.join("status"), format!("Name:\tx\nPPid:\t{parent}\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n")).unwrap();
        fs::write(folder.join("cmdline"), command).unwrap();
        std::os::unix::fs::symlink(exe, folder.join("exe")).unwrap();
    }

    #[test]
    fn the_threads_of_one_process_belong_to_their_apps() {
        let proc = scratch("threads");
        process(&proc, 30, 1, 5001, "System::Privileged", "/usr/bin/wrt-service", "");
        for (thread, label) in [(30, "System::Privileged"), (31, "System::Privileged"), (32, "User::Pkg::ok"), (33, "User::Pkg::no")] {
            process(&proc.join("30/task"), thread, 1, 5001, label, "/usr/bin/wrt-service", "");
        }
        let mut config = Config::default();
        config.toggle("ok");
        let processes = Processes::new(&proc);
        let mut table = Table::default();
        let now = std::time::Instant::now();
        table.scan(&processes, true, now).unwrap();
        assert_eq!(plan(&processes, &table, &config, &BTreeSet::new()), Change { add: vec![32], remove: vec![] });
        assert_eq!(plan(&processes, &table, &config, &BTreeSet::from([32, 33])), Change { add: vec![], remove: vec![33] });
        assert_eq!(table.owners().iter().map(|(_, identity)| identity.name()).collect::<Vec<_>>(), ["ok", "no"]);

        // The kernel lists the process of a thread in cgroup.procs.
        let root = scratch("threads-group");
        let group = Group::open(&root).unwrap();
        fs::write(group.folder.join("cgroup.procs"), "30\n40\n").unwrap();
        fs::write(group.folder.join("tasks"), "32\n40\n41\n").unwrap();
        assert_eq!(group.members(&table).unwrap(), BTreeSet::from([32, 40]));
        let shared = |name: &str| fs::read_to_string(group.shared.join(name)).unwrap();
        fs::write(group.shared.join("cgroup.procs"), "").unwrap();
        fs::write(group.shared.join("tasks"), "30\n").unwrap();
        assert!(group.share(&table, &config).unwrap());
        assert_eq!(shared("tasks"), "31");
        fs::write(group.shared.join("tasks"), "30\n31\n").unwrap();
        assert!(!group.share(&table, &config).unwrap());
        group.settle(&table, &config).unwrap();
        assert_eq!(fs::read_to_string(root.join("tasks")).unwrap(), "30");
        assert_eq!(shared("tasks"), "30");
        // Without an allowed app, all threads leave the group.
        fs::write(group.shared.join("tasks"), "31\n").unwrap();
        assert!(group.share(&table, &Config::default()).unwrap());
        assert_eq!(fs::read_to_string(root.join("tasks")).unwrap(), "31");

        process(&proc, 50, 1, 5001, "User::Pkg::ok", "/usr/bin/wrt-service-launcher", "/opt/usr/apps/ok/bin/ok.svc\0`token`\0");
        process(&proc, 51, 1, 5001, "User::Pkg::no", "/usr/bin/wrt-service-launcher", "/opt/usr/apps/ok/bin/ok.other\0");
        process(&proc, 52, 1, 5001, "User::Pkg::ok", "/usr/bin/dotnet", "/opt/usr/apps/ok/bin/ok.app\0");
        for pid in [50, 51, 52] {
            table.look(&processes, pid, now);
        }
        assert_eq!(processes.web_services(&table), BTreeSet::from(["ok.svc".to_owned()]));

        assert!(!processes.has_access(30));
        fs::write(proc.join("30/cgroup"), "3:cpu:/\n2:net_cls:/tizenforge-firewall-shared\n").unwrap();
        assert!(!processes.has_access(30));
        fs::write(proc.join("30/cgroup"), "2:net_cls:/tizenforge-firewall\n1:name=systemd:/\n").unwrap();
        assert!(processes.has_access(30));

        fs::remove_dir_all(proc.join("30/task/33")).unwrap();
        assert!(table.look(&processes, 30, now) && !table.contains(33));
        assert!(!table.look(&processes, 30, now));
        fs::remove_dir_all(proc.join("30")).unwrap();
        assert!(!table.look(&processes, 30, now) && !table.contains(32));
        fs::remove_dir_all(proc).unwrap();
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_child_keeps_the_access_when_its_parent_ends() {
        let proc = scratch("orphan");
        process(&proc, 1, 0, 0, "_", "/usr/lib/systemd/systemd", "");
        process(&proc, 10, 1, 901, "System", "/usr/sbin/sdbd", "");
        process(&proc, 11, 10, 901, "User", "/usr/bin/bash", "");
        process(&proc, 12, 1, 5001, "User::Pkg::org.example.no", "/usr/bin/dotnet", "");
        let mut config = Config::default();
        config.programs.insert("/usr/sbin/sdbd".into());
        let processes = Processes::new(&proc);
        let mut table = Table::default();
        let now = std::time::Instant::now();
        table.scan(&processes, true, now).unwrap();
        // The parents of 21 and 22 end before the first look at them.
        for (parent, pid) in [(11, 20), (20, 21), (12, 22)] {
            table.copied(parent, pid);
        }
        fs::remove_dir_all(proc.join("11")).unwrap();
        process(&proc, 21, 1, 901, "User", "/usr/bin/base64", "");
        process(&proc, 22, 1, 901, "User", "/usr/bin/base64", "");
        for pid in [11, 20, 21, 22] {
            table.look(&processes, pid, now);
        }
        let members = BTreeSet::from([10, 21, 22]);
        assert_eq!(plan(&processes, &table, &config, &members), Change { add: vec![], remove: vec![22] });
        assert_eq!(plan(&processes, &table, &config, &BTreeSet::from([10])), Change::default(), "no new access");
        config.programs.remove("/usr/sbin/sdbd");
        assert_eq!(plan(&processes, &table, &config, &members).remove, [10, 21, 22]);
        fs::remove_dir_all(proc).unwrap();
    }

    #[test]
    fn the_plan_follows_packages_programs_and_children() {
        let proc = scratch("plan");
        let corerun = "/usr/share/dotnet.tizen/netcoreapp/corerun";
        let host = "corerun\0/opt/usr/apps/org.example.root/bin/TizenForge.Loader.dll\0";
        process(&proc, 1, 0, 0, "_", "/usr/lib/systemd/systemd", "");
        process(&proc, 10, 1, 5001, "User::Pkg::org.example.ok", "/usr/bin/dotnet", "");
        process(&proc, 11, 1, 5001, "User::Pkg::org.example.no", "/usr/bin/dotnet", "");
        process(&proc, 12, 1, 0, "User", corerun, host);
        process(&proc, 13, 12, 0, "User", "/bin/bash", "");
        process(&proc, 14, 13, 0, "User", "/usr/bin/curl", "");
        // An owner process can lie about its command line.
        process(&proc, 15, 1, 5001, "User", corerun, host);
        process(&proc, 16, 1, 0, "System", "/usr/sbin/connmand", "");
        process(&proc, 17, 1, 0, "System", "/usr/bin/other", "");
        // An allowed app can be the parent of another package.
        process(&proc, 18, 10, 5001, "User::Pkg::org.example.no", "/usr/bin/dotnet", "");
        let mut config = Config::default();
        config.toggle("org.example.ok");
        config.toggle("org.example.root");
        let members = BTreeSet::from([11, 13, 14, 15, 17, 18]);
        let processes = Processes::new(&proc);
        let mut table = Table::default();
        let now = std::time::Instant::now();
        table.scan(&processes, true, now).unwrap();
        let change = plan(&processes, &table, &config, &members);
        assert_eq!(change, Change { add: vec![10, 12, 16], remove: vec![11, 15, 17, 18] });

        // Much later, a fast scan still finds a loader that became an app, and a new process.
        let later = now + std::time::Duration::from_secs(60);
        fs::write(proc.join("15/attr/current"), "User::Pkg::org.example.ok").unwrap();
        process(&proc, 20, 1, 5001, "User::Pkg::org.example.ok", "/usr/bin/dotnet", "");
        fs::remove_dir_all(proc.join("10")).unwrap();
        table.scan(&processes, false, later).unwrap();
        let change = plan(&processes, &table, &config, &BTreeSet::from([12, 13, 14, 16]));
        assert_eq!(change, Change { add: vec![15, 20], remove: vec![] });

        fs::remove_dir_all(proc.join("15")).unwrap();
        // An event gives the end and the new label of one process.
        assert!(!table.look(&processes, 15, later) && !table.contains(15), "no folder");
        fs::write(proc.join("20/attr/current"), "User::Pkg::org.example.no").unwrap();
        assert!(table.look(&processes, 20, later));
        assert!(!table.look(&processes, 20, later));
        assert_eq!(plan(&processes, &table, &config, &BTreeSet::from([20])).remove, [20]);
        fs::remove_dir_all(proc).unwrap();
    }
}
