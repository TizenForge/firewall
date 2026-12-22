//! The script that starts the web services of the TV, with a `dns.lookup` that sends its queries from the thread of the service.
use crate::process::Processes;
use std::fs::File;
use std::io::Read;
use std::path::PathBuf;

/// The TV reads this script at the start of each web service.
pub const SCRIPT: &str = "/usr/share/wrt/app/service/service_runner.js";
const LOOKUP: &str = include_str!("lookup.js");
const END: &str = "// The end of the part of TizenForge Firewall.\n";

pub fn change(script: &str) -> String {
    let stock = script.split_once(END).map_or(script, |(_, stock)| stock);
    format!("{LOOKUP}{stock}")
}

/// The path of the script as a process sees it, because the web process has its own mount namespace.
pub fn path(processes: &Processes, pid: u32) -> PathBuf {
    processes.path().join(format!("{pid}/root{SCRIPT}"))
}

pub fn is_changed(processes: &Processes, pid: u32) -> std::io::Result<bool> {
    let mut start = Vec::new();
    File::open(path(processes, pid))?.take(LOOKUP.len() as u64).read_to_end(&mut start)?;
    Ok(start == LOOKUP.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::files::scratch;

    #[test]
    fn a_second_change_gives_the_same_script() {
        let changed = change("start();");
        assert!(LOOKUP.ends_with(END) && changed.ends_with("start();"));
        assert_eq!(change(&changed), changed);
        assert_eq!(change(&format!("old part\n{END}start();")), changed);
    }

    #[test]
    fn a_process_sees_its_own_script() {
        let proc = scratch("web");
        let processes = Processes::new(&proc);
        assert!(is_changed(&processes, 7).is_err());
        let file = path(&processes, 7);
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, "start();").unwrap();
        assert!(!is_changed(&processes, 7).unwrap());
        std::fs::write(&file, change("start();")).unwrap();
        assert!(is_changed(&processes, 7).unwrap());
        std::fs::remove_dir_all(proc).unwrap();
    }
}
