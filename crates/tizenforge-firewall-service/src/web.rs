//! Gives the web services a `dns.lookup` that the firewall can assign to their app. The system partition is read-only, so a
//! changed copy of the start script lies over the stock one in the mount namespace of the web process.
use std::collections::BTreeSet;
use std::path::Path;
use std::process::Command;
use std::time::Duration;
use tizenforge_firewall_core::files;
use tizenforge_firewall_core::process::{Processes, Table};
use tizenforge_firewall_core::web::{SCRIPT, change, is_changed, path};

const FOLDER: &str = "/run";
const COPY: &str = "tizenforge-firewall.service_runner.js";
/// The TV starts a service with `auto-restart` again in about 3 s.
const RESTART: Duration = Duration::from_secs(8);

/// Without the firewall, the next web service starts with the stock script.
pub fn ensure(on: bool, processes: &Processes, table: &Table) -> Result<(), String> {
    let hosts = table.hosts();
    // The first process has the namespace, and its child runs the services.
    for &host in hosts.iter().filter(|&&host| processes.parent(host).is_none_or(|parent| !hosts.contains(&parent))) {
        let changed = is_changed(processes, host).map_err(|e| format!("cannot read {SCRIPT}: {e}"))?;
        if changed == on {
            continue;
        }
        if !on {
            enter(host, &["/usr/bin/umount", SCRIPT])?;
            log::info!("firewall: the web services have the stock script again");
            continue;
        }
        let script = path(processes, host);
        let text = std::fs::read_to_string(&script).map_err(|e| format!("cannot read {SCRIPT}: {e}"))?;
        files::place(Path::new(FOLDER), COPY, &change(&text), &script).map_err(|e| format!("cannot write {COPY}: {e}"))?;
        enter(host, &["/usr/bin/mount", "--bind", &format!("{FOLDER}/{COPY}"), SCRIPT])?;
        log::info!("firewall: the web services resolve names in their own threads");
        for &child in hosts.iter().filter(|&&child| processes.parent(child) == Some(host) && !table.apps(child).is_empty()) {
            restart(child, processes.web_services(table));
        }
    }
    Ok(())
}

/// A running service keeps the old script. The TV starts the process again, but only the services with `auto-restart`.
fn restart(process: u32, services: BTreeSet<String>) {
    log::info!("firewall: restart the web services: {}", services.iter().map(String::as_str).collect::<Vec<_>>().join(" "));
    // SAFETY: kill has no preconditions.
    if unsafe { libc::kill(process as libc::pid_t, libc::SIGTERM) } != 0 {
        return log::warn!("firewall: cannot stop the web process: {}", std::io::Error::last_os_error());
    }
    std::thread::spawn(move || {
        std::thread::sleep(RESTART);
        let processes = Processes::new("/proc");
        let mut table = Table::default();
        if let Err(e) = table.scan(&processes, true, std::time::Instant::now()) {
            return log::warn!("firewall: cannot read the processes: {e}");
        }
        for id in services.difference(&processes.web_services(&table)) {
            match Command::new("/usr/bin/app_launcher").args(["-s", id]).output() {
                Ok(_) => log::info!("firewall: start {id} again"),
                Err(e) => log::warn!("firewall: cannot start {id}: {e}"),
            }
        }
    });
}

fn enter(process: u32, command: &[&str]) -> Result<(), String> {
    let output = Command::new("/usr/bin/nsenter").args(["-t", &process.to_string(), "-m", "--"]).args(command).output();
    let output = output.map_err(|e| format!("nsenter: {e}"))?;
    if output.status.success() { Ok(()) } else { Err(format!("{}: {}", command[0], String::from_utf8_lossy(&output.stderr).trim())) }
}
