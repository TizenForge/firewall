//! Finds the packages without a rule that try to use the network. Each package has its own `net_cls` group and its own counter.
use crate::group::{CLASS, enter, members};
use crate::process::Table;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// The rules have a fixed number of counters, so the chain does not change when an app starts.
pub const SLOTS: usize = 8;

pub type Counts = [u64; SLOTS];

pub fn class(slot: usize) -> u32 {
    CLASS + 1 + slot as u32
}

struct Slot {
    package: String,
    base: u64,
    tried: bool,
}

pub struct Attempts {
    root: PathBuf,
    slots: [Option<Slot>; SLOTS],
    moved: bool,
}

impl Attempts {
    /// Also empties the groups, because a previous run of the service can leave processes in them.
    pub fn open(root: &Path) -> io::Result<Attempts> {
        let attempts = Attempts { root: root.into(), slots: Default::default(), moved: false };
        for slot in 0..SLOTS {
            let folder = attempts.folder(slot);
            match fs::create_dir(&folder) {
                Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(e),
                _ => {}
            }
            fs::write(folder.join("net_cls.classid"), class(slot).to_string())?;
            attempts.clear(slot);
        }
        Ok(attempts)
    }

    fn folder(&self, slot: usize) -> PathBuf {
        self.root.join(format!("tizenforge-firewall-ask-{slot}"))
    }

    /// Moves each thread, because the other threads of its process can be in another group.
    fn clear(&self, slot: usize) -> bool {
        let threads = fs::read_to_string(self.folder(slot).join("tasks")).unwrap_or_default();
        for thread in threads.lines() {
            // A thread can end at any time.
            let _ = fs::write(self.root.join("tasks"), thread);
        }
        !threads.is_empty()
    }

    /// Releases the groups of all packages that do not wait, and tells if a waiting package can get a group.
    pub fn release(&mut self, waiting: &BTreeSet<String>) -> bool {
        for slot in 0..SLOTS {
            if self.slots[slot].take_if(|old| !waiting.contains(&old.package)).is_some() {
                self.moved |= self.clear(slot);
            }
        }
        let used = self.slots.iter().flatten().count();
        used < SLOTS && used < waiting.len()
    }

    /// Compares the counters. A new load of the rules sets them to 0.
    pub fn count(&mut self, counts: &Counts) {
        for (slot, &count) in self.slots.iter_mut().zip(counts) {
            if let Some(slot) = slot {
                slot.tried |= count > if count < slot.base { 0 } else { slot.base };
                slot.base = count;
            }
        }
    }

    /// Gives a group to each new package. The counters must be from before this call, so that no packet is lost.
    pub fn assign(&mut self, waiting: &BTreeSet<String>, counts: &Counts) {
        for package in waiting {
            if self.slots.iter().flatten().any(|slot| slot.package == *package) {
                continue;
            }
            let Some(free) = self.slots.iter().position(Option::is_none) else {
                return;
            };
            self.slots[free] = Some(Slot { package: package.clone(), base: counts[free], tried: false });
        }
    }

    /// Moves the processes of the packages into their groups.
    pub fn gather(&mut self, processes: &BTreeMap<u32, &str>, table: &Table) {
        for (index, slot) in self.slots.iter().enumerate() {
            let Some(slot) = slot else {
                continue;
            };
            let folder = self.folder(index);
            let members = members(&folder, table).unwrap_or_default();
            for (pid, _) in processes.iter().filter(|(pid, package)| **package == slot.package && !members.contains(pid)) {
                let _ = enter(&folder, *pid, table);
                self.moved |= table.is_thread(*pid);
            }
        }
    }

    /// Tells if a thread moved since the last call.
    pub fn moved(&mut self) -> bool {
        std::mem::take(&mut self.moved)
    }

    /// The packages that sent a packet since they have a group.
    pub fn tried(&self) -> BTreeSet<&str> {
        self.slots.iter().flatten().filter(|slot| slot.tried).map(|slot| slot.package.as_str()).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::files::scratch;

    fn names(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(|name| name.to_string()).collect()
    }

    fn counts(first: u64, second: u64) -> Counts {
        let mut counts = [0; SLOTS];
        counts[0] = first;
        counts[1] = second;
        counts
    }

    #[test]
    fn only_a_package_that_sends_a_packet_tried() {
        let root = scratch("attempts");
        let mut attempts = Attempts::open(&root).unwrap();
        let waiting = names(&["a", "b"]);
        assert!(attempts.release(&waiting));
        attempts.assign(&waiting, &counts(5, 7));
        assert!(!attempts.release(&waiting));
        attempts.count(&counts(5, 7));
        assert!(attempts.tried().is_empty(), "old packets do not count");
        attempts.count(&counts(5, 8));
        assert_eq!(attempts.tried(), BTreeSet::from(["b"]));
        // A new load of the rules.
        attempts.count(&counts(0, 0));
        assert_eq!(attempts.tried(), BTreeSet::from(["b"]));
        attempts.count(&counts(1, 0));
        assert_eq!(attempts.tried(), BTreeSet::from(["a", "b"]));
        // Another package gets the group without the old attempt.
        let waiting = names(&["b", "c"]);
        assert!(attempts.release(&waiting));
        attempts.assign(&waiting, &counts(3, 0));
        attempts.count(&counts(3, 0));
        assert_eq!(attempts.tried(), BTreeSet::from(["b"]));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn packets_between_a_reset_and_the_next_look_count() {
        let root = scratch("attempts-reset");
        let mut attempts = Attempts::open(&root).unwrap();
        attempts.assign(&names(&["a"]), &counts(9, 0));
        attempts.count(&counts(2, 0));
        assert_eq!(attempts.tried(), BTreeSet::from(["a"]));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn processes_go_into_the_group_and_out() {
        let root = scratch("attempts-move");
        let mut attempts = Attempts::open(&root).unwrap();
        let read = |path: &str| fs::read_to_string(root.join(path)).unwrap_or_default();
        assert_eq!(read("tizenforge-firewall-ask-0/net_cls.classid"), class(0).to_string());
        attempts.assign(&names(&["a"]), &counts(0, 0));
        attempts.gather(&BTreeMap::from([(10, "a"), (11, "b")]), &Table::default());
        assert_eq!(read("tizenforge-firewall-ask-0/cgroup.procs"), "10");
        fs::write(root.join("tizenforge-firewall-ask-0/tasks"), "10\n").unwrap();
        attempts.release(&names(&[]));
        assert_eq!(read("tasks"), "10");
        assert!(attempts.moved() && !attempts.moved());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_package_waits_for_a_free_group() {
        let root = scratch("attempts-full");
        let mut attempts = Attempts::open(&root).unwrap();
        let mut waiting: BTreeSet<String> = (0..=SLOTS).map(|i| format!("p{i}")).collect();
        attempts.assign(&waiting, &[0; SLOTS]);
        assert!(!attempts.release(&waiting));
        waiting.remove("p0");
        assert!(attempts.release(&waiting));
        fs::remove_dir_all(root).unwrap();
    }
}
