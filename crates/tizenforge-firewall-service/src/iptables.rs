//! Runs the `iptables` programs of the TV.
use std::io::Write;
use std::process::{Command, Stdio};
use tizenforge_firewall_core::attempts::{Counts, SLOTS};
use tizenforge_firewall_core::config::Mode;
use tizenforge_firewall_core::rules::{self, CHAIN, Family};

/// Makes the rules right for the mode if they are not.
pub fn ensure(active: Mode) -> Result<(), String> {
    // A failure of one family must not leave the other one open.
    let errors: Vec<String> = Family::ALL.into_iter().filter_map(|family| ensure_family(family, active).err()).collect();
    if errors.is_empty() { Ok(()) } else { Err(errors.join(", ")) }
}

fn ensure_family(family: Family, active: Mode) -> Result<(), String> {
    // One list of all chains, because the start of iptables is slow on the TV.
    let table = list(family, &["-S"])?;
    let jumps = rules::jumps(&table);
    let chain = rules::select(&table);
    if active == Mode::Off {
        return match chain {
            Some(_) => restore(family, &rules::remove(jumps.len())),
            None => Ok(()),
        };
    }
    let reject = active == Mode::On;
    if jumps == [1] && chain.is_some_and(|chain| rules::intact(family, reject, &chain)) {
        return Ok(());
    }
    log::info!("firewall: load the rules with {}", family.restore());
    restore(family, &rules::install(family, reject, jumps.len()))
}

/// The packets that the rules stopped.
pub fn stopped(active: Mode) -> u64 {
    if active == Mode::Off {
        return 0;
    }
    let count = |family| rules::stopped(&list(family, &["-nvxL", CHAIN]).ok()?);
    Family::ALL.into_iter().filter_map(count).sum()
}

/// The packets of each waiting package, for both families.
pub fn attempts() -> Result<Counts, String> {
    let mut counts = [0; SLOTS];
    for family in Family::ALL {
        rules::attempts(&list(family, &["-nvxL", CHAIN])?, &mut counts)
            .ok_or_else(|| format!("{}: a counter is missing", family.program()))?;
    }
    Ok(counts)
}

fn list(family: Family, arguments: &[&str]) -> Result<String, String> {
    let program = family.program();
    let output = Command::new(program).args(["-w", "2"]).args(arguments).output().map_err(|e| format!("{program}: {e}"))?;
    if !output.status.success() {
        return Err(format!("{program}: {}", String::from_utf8_lossy(&output.stderr).trim()));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn restore(family: Family, text: &str) -> Result<(), String> {
    let program = family.restore();
    let run = || {
        let mut child =
            Command::new(program).arg("--noflush").stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::piped()).spawn()?;
        // The write fails if the program ends early, and then its error text tells the reason.
        let _ = child.stdin.take().map(|mut input| input.write_all(text.as_bytes()));
        child.wait_with_output()
    };
    let output = run().map_err(|e| format!("{program}: {e}"))?;
    if !output.status.success() {
        return Err(format!("{program}: {}", String::from_utf8_lossy(&output.stderr).trim()));
    }
    Ok(())
}
