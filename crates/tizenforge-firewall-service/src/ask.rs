//! Opens the question about an app that no rule matches and that tries to use the network.
use crate::iptables;
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::Path;
use std::time::{Duration, Instant};
use tizenforge_app::{AppControl, Application, LaunchId};
use tizenforge_firewall_core::attempts::Attempts;
use tizenforge_firewall_core::config::{Config, Verdict};
use tizenforge_firewall_core::files;
use tizenforge_firewall_core::process::{Identity, Table};
use tizenforge_firewall_core::question::{self, Asked};
use tizenforge_packages::{AppState, ApplicationComponentType, ApplicationManager, PackageManager};

/// Tizen rejects a launch while the previous question closes.
const TRIES: u32 = 10;
/// Each look starts two programs.
const COUNT: Duration = Duration::from_secs(1);

pub struct Asker {
    dialog: String,
    own: String,
    /// The packages that get no question, because they came with the TV or have no app with a window.
    silent: BTreeSet<String>,
    asked: Asked,
    /// The packages that get a question after their first attempt.
    waiting: BTreeSet<String>,
    attempts: Attempts,
    counted: Option<Instant>,
    failed: BTreeMap<String, u32>,
    sent: Option<(LaunchId, String)>,
}

impl Asker {
    pub fn new(package: &str, root: &Path) -> io::Result<Asker> {
        Ok(Asker {
            dialog: format!("{package}{}", question::APP),
            own: package.into(),
            silent: BTreeSet::new(),
            asked: Asked::default(),
            waiting: BTreeSet::new(),
            attempts: Attempts::open(root)?,
            counted: None,
            failed: BTreeMap::new(),
            sent: None,
        })
    }

    /// A rule for preloaded packages can change, and an update can change a package.
    pub fn reset(&mut self) {
        self.silent.clear();
        self.waiting.clear();
    }

    /// An app with a time limit can still run at the end of the limit.
    pub fn ask_again(&mut self) {
        self.silent.clear();
        self.asked.clear();
    }

    /// True while an app can get a question. The kernel gives no event for a counter or for a change of the app in front.
    pub fn waits(&self) -> bool {
        !self.waiting.is_empty()
    }

    /// Tells if a thread of a shared process moved since the last call.
    pub fn moved(&mut self) -> bool {
        self.attempts.moved()
    }

    /// Without the rules there are no counters.
    pub fn pause(&mut self) {
        self.waiting.clear();
        self.attempts.release(&self.waiting);
    }

    pub fn step(&mut self, app: &Application, folder: &Path, config: &Config, table: &Table) {
        let mut processes: BTreeMap<u32, &str> = table
            .iter()
            .filter_map(|(pid, identity)| match identity? {
                Identity::Package(id) => Some((pid, id.as_str())),
                Identity::Program(_) => None,
            })
            .collect();
        let running: BTreeSet<&str> = processes.values().copied().collect();
        // The next start of the app asks again if the user gave no answer.
        // The table can hold an ended process for some time, so this looks at the process itself.
        self.asked.retain(|pid| Path::new("/proc").join(pid.to_string()).exists());
        self.failed.retain(|id, _| running.contains(id.as_str()));
        self.silent.retain(|id| running.contains(id.as_str()));
        let open = |id: &str| id != self.own && !self.asked.contains(id) && config.verdict(id, false) == Verdict::Ask;
        self.waiting.retain(|id| running.contains(id.as_str()) && open(id));
        for id in running {
            if self.waiting.contains(id) || self.silent.contains(id) || !open(id) {
                continue;
            }
            match askable(id, config) {
                Ok(true) => _ = self.waiting.insert(id.into()),
                Ok(false) => _ = self.silent.insert(id.into()),
                Err(e) => {
                    log::warn!("firewall: no question for {id}: {e}");
                    self.silent.insert(id.into());
                }
            }
        }
        let new = self.attempts.release(&self.waiting);
        if self.waiting.is_empty() {
            return;
        }
        if new || self.counted.is_none_or(|at| at.elapsed() >= COUNT) {
            self.counted = Some(Instant::now());
            match iptables::attempts() {
                Ok(counts) => {
                    self.attempts.count(&counts);
                    self.attempts.assign(&self.waiting, &counts);
                }
                Err(e) => log::warn!("firewall: cannot count the attempts: {e}"),
            }
        }
        // A helper thread resolves names for the apps of its process, and for some apps this is the first attempt.
        for host in table.hosts().into_iter().filter(|&host| !table.shares(host, config)) {
            if let Some(id) = table.apps(host).into_iter().find(|id| self.waiting.contains(*id)) {
                let free = |id: &u32| !table.identity(*id).is_some_and(|identity| identity.allowed(config));
                processes.extend(table.helpers(host).into_iter().filter(free).map(|thread| (thread, id)));
            }
        }
        self.attempts.gather(&processes, table);
        if let Err(e) = self.open(app, folder, &processes) {
            log::warn!("firewall: cannot ask: {e}");
        }
    }

    /// Asks about the app in the foreground if it tried to use the network. An attempt from the background waits for this.
    fn open(&mut self, app: &Application, folder: &Path, processes: &BTreeMap<u32, &str>) -> Result<(), Box<dyn std::error::Error>> {
        let tried = self.attempts.tried();
        if tried.is_empty() {
            return Ok(());
        }
        let Some(id) = ApplicationManager::running_applications()?
            .into_iter()
            .filter(|app| app.state == AppState::Foreground)
            .map(|app| app.package_id)
            .find(|id| tried.contains(id.as_str()))
        else {
            return Ok(());
        };
        self.asked.insert(&id, processes.iter().filter(|(_, package)| **package == id).map(|(&pid, _)| pid).collect());
        files::replace(folder, question::FILE, &id, false)?;
        self.launch(app, id)
    }

    fn launch(&mut self, app: &Application, id: String) -> Result<(), Box<dyn std::error::Error>> {
        let launch = AppControl::new(self.dialog.as_str()).send_launch_request_async(app)?;
        log::info!("firewall: ask about {id}");
        self.sent = Some((launch, id));
        Ok(())
    }

    /// Lets the next step try again, but not without an end.
    pub fn launch_failed(&mut self, request: LaunchId) {
        if let Some((_, id)) = self.sent.take_if(|(sent, _)| *sent == request) {
            log::warn!("firewall: the question about {id} did not open");
            let count = self.failed.entry(id.clone()).or_default();
            *count += 1;
            if *count < TRIES {
                self.asked.remove(&id);
            }
        }
    }
}

fn askable(id: &str, config: &Config) -> tizenforge_app::Result<bool> {
    let Some(package) = PackageManager::package(id)? else {
        return Ok(false);
    };
    if config.verdict(id, package.is_preloaded) != Verdict::Ask {
        return Ok(false);
    }
    Ok(package.applications()?.iter().any(|app| app.component_type == Some(ApplicationComponentType::Ui) && !app.is_no_display))
}
