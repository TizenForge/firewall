//! The question about a new app. The service writes the package ID, and the dialog writes the answer to the config.
//! Another app can start the dialog, but it cannot select the package.
use std::collections::{BTreeMap, BTreeSet};

pub const FILE: &str = "firewall.question";
/// The end of the app ID of the dialog, after the package ID.
pub const APP: &str = ".ask";

/// The packages that got a question, with the processes that they had then.
#[derive(Debug, Default)]
pub struct Asked(BTreeMap<String, BTreeSet<u32>>);

impl Asked {
    pub fn insert(&mut self, package: &str, processes: BTreeSet<u32>) {
        self.0.insert(package.into(), processes);
    }

    pub fn contains(&self, package: &str) -> bool {
        self.0.contains_key(package)
    }

    pub fn remove(&mut self, package: &str) {
        self.0.remove(package);
    }

    pub fn clear(&mut self) {
        self.0.clear();
    }

    /// Forgets each package whose processes ended, also when a new start already has other processes.
    pub fn retain(&mut self, alive: impl Fn(u32) -> bool) {
        self.0.retain(|_, processes| processes.iter().any(|&pid| alive(pid)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_new_start_of_an_app_gets_a_new_question() {
        let mut asked = Asked::default();
        asked.insert("a.b", BTreeSet::from([10, 11]));
        asked.retain(|pid| pid == 10);
        assert!(asked.contains("a.b"), "one process still runs");
        // The app runs again as process 20.
        asked.retain(|pid| pid == 20);
        assert!(!asked.contains("a.b"));
    }
}
