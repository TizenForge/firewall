//! Keeps WiFi off at the start of the TV until the rules exist.
use std::collections::BTreeSet;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use tizenforge_firewall_core::process::{Identity, Table};
use tizenforge_firewall_core::wifi::Profiles;

const CONNMAN: &str = "/usr/sbin/connmand";
/// The PID of the connmand that can connect. The folder is empty after a restart of the TV.
const READY: &str = "/run/tizenforge-firewall.wifi";
const LIMIT: Duration = Duration::from_secs(5);
/// The TV removes the app from its list 0.7 s after the end of the app process, and the loader gives this process 6 s.
const REMOVAL: Duration = Duration::from_secs(3);

pub struct Wifi {
    profiles: Profiles,
    connman: Option<u32>,
    ready: bool,
    /// The profiles that the running connmand does not connect automatically.
    pending: BTreeSet<String>,
}

impl Wifi {
    pub fn new(folder: &Path) -> Wifi {
        Wifi { profiles: Profiles::new("/var/lib/connman", folder), connman: None, ready: false, pending: BTreeSet::new() }
    }

    /// Runs only after the rules are right. Gives true while a profile waits for connmand.
    pub fn step(&mut self, waits: bool, table: &Table) -> Result<bool, String> {
        let text = |e: std::io::Error| format!("cannot change the WiFi profiles: {e}");
        let held = self.profiles.held();
        if !waits && held.is_empty() {
            return Ok(false);
        }
        // A new connmand read the file with AutoConnect=false. After a restart of only this service, connmand still has `true`
        // and does not write the file again.
        let connman = find(table);
        if connman != self.connman {
            self.connman = connman;
            self.ready = connman.is_some() && connman == ready();
            self.pending = if self.ready { BTreeSet::new() } else { held };
        }
        self.pending.retain(|id| self.profiles.connects(id).is_some());
        for id in self.pending.clone() {
            // connmanctl also ends with 0 after an error. connmand writes the file when it accepts the change.
            run(&["config", &id, "--autoconnect", "yes"]);
            if self.profiles.connects(&id) == Some(true) {
                log::info!("firewall: WiFi can connect now");
                self.pending.remove(&id);
                // This command ends only after the connection, and the scan of the processes must not wait for it.
                std::thread::spawn(move || run(&["connect", &id]));
            } else {
                // connmand knows a profile only after a scan found its network.
                run(&["scan", "wifi"]);
            }
        }
        if !self.pending.is_empty() {
            return Ok(true);
        }
        if let Some(pid) = self.connman.filter(|_| !self.ready) {
            std::fs::write(READY, pid.to_string()).map_err(|e| format!("cannot write {READY}: {e}"))?;
            self.ready = true;
        }
        if waits {
            if self.profiles.hold().map_err(text)? > 0 {
                log::info!("firewall: WiFi waits for the rules at the next start of the TV");
            }
        } else {
            self.profiles.release().map_err(text)?;
            log::info!("firewall: WiFi does not wait for the rules");
        }
        Ok(false)
    }

    /// Lets WiFi connect again when the user removes or turns off the firewall, because no service does it later. After a
    /// stop of the TV the profiles must wait for the rules.
    pub fn end(&self, removed: impl Fn() -> bool) {
        if self.profiles.held().is_empty() {
            return;
        }
        let end = Instant::now() + REMOVAL;
        while !removed() {
            if Instant::now() >= end {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        match self.profiles.release() {
            Ok(()) => log::info!("firewall: removed or off, so WiFi does not wait for the rules"),
            Err(e) => log::error!("firewall: cannot release the WiFi profiles: {e}"),
        }
        // connmand can write its own value to the file again.
        for id in &self.pending {
            run(&["config", id, "--autoconnect", "yes"]);
        }
    }
}

fn ready() -> Option<u32> {
    std::fs::read_to_string(READY).ok()?.parse().ok()
}

fn find(table: &Table) -> Option<u32> {
    let is_connman = |identity: &Identity| *identity == Identity::Program(CONNMAN.into());
    table.iter().find(|(_, identity)| identity.is_some_and(is_connman)).map(|(pid, _)| pid)
}

fn run(arguments: &[&str]) {
    let spawn =
        Command::new("/usr/bin/connmanctl").args(arguments).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn();
    let mut child = match spawn {
        Ok(child) => child,
        Err(e) => return log::error!("firewall: connmanctl: {e}"),
    };
    let start = Instant::now();
    while let Ok(None) = child.try_wait() {
        if start.elapsed() > LIMIT {
            log::error!("firewall: connmanctl {} does not end", arguments[0]);
            let _ = child.kill();
            let _ = child.wait();
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}
