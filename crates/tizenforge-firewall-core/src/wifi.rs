//! The saved WiFi profiles of connman. connmand reads them only at its start, and it writes them when a property changes.
//! With `AutoConnect=false` in the file and `true` in the running connmand, WiFi waits only at the start of the TV.
use crate::files;
use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

const SETTINGS: &str = "settings";
/// The list of the profiles that the service changed. It is next to the profiles, so that it stays after a removal of the
/// package, and a new installation can release them.
const HELD: &str = "tizenforge-firewall.wifi";
/// The list of earlier builds. An update keeps the data folder, so the service still reads it.
const OLD_HELD: &str = "firewall.wifi";

pub struct Profiles {
    connman: PathBuf,
    folder: PathBuf,
}

impl Profiles {
    pub fn new(connman: impl Into<PathBuf>, folder: impl Into<PathBuf>) -> Profiles {
        Profiles { connman: connman.into(), folder: folder.into() }
    }

    pub fn held(&self) -> BTreeSet<String> {
        let read = |path: PathBuf| files::read(&path).unwrap_or_default();
        let text = read(self.connman.join(HELD)) + &read(self.folder.join(OLD_HELD));
        text.lines().filter(|id| valid(id)).map(String::from).collect()
    }

    /// `None` if the profile does not exist.
    pub fn connects(&self, id: &str) -> Option<bool> {
        auto_connect(&fs::read_to_string(self.connman.join(id).join(SETTINGS)).ok()?)
    }

    /// Writes `AutoConnect=false` to the profiles that connect automatically, and gives their number.
    pub fn hold(&self) -> io::Result<usize> {
        let mut held = self.held();
        let mut changed = Vec::new();
        for entry in fs::read_dir(&self.connman)?.flatten() {
            if let Some(id) = entry.file_name().to_str().filter(|id| valid(id))
                && self.connects(id) == Some(true)
            {
                changed.push(id.to_string());
            }
        }
        let known = held.len();
        held.extend(changed.iter().cloned());
        // The list comes first, so that a profile never stays off without an entry.
        if held.len() != known {
            self.save(&held)?;
        }
        for id in &changed {
            self.write(id, false)?;
        }
        Ok(changed.len())
    }

    pub fn release(&self) -> io::Result<()> {
        for id in self.held() {
            if self.connects(&id) == Some(false) {
                self.write(&id, true)?;
            }
        }
        remove(&self.connman.join(HELD))?;
        remove(&self.folder.join(OLD_HELD))
    }

    fn save(&self, held: &BTreeSet<String>) -> io::Result<()> {
        let text: String = held.iter().map(|id| format!("{id}\n")).collect();
        files::replace(&self.connman, HELD, &text, true)?;
        remove(&self.folder.join(OLD_HELD))
    }

    fn write(&self, id: &str, connect: bool) -> io::Result<()> {
        let folder = self.connman.join(id);
        let text = fs::read_to_string(folder.join(SETTINGS))?;
        let text: String = text
            .lines()
            .map(|line| if line.starts_with("AutoConnect=") { format!("AutoConnect={connect}\n") } else { format!("{line}\n") })
            .collect();
        files::rewrite(&folder, SETTINGS, &text)
    }
}

fn remove(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// The owner can write the data folder, so an ID must not be a path or an option.
fn valid(id: &str) -> bool {
    id.strip_prefix("wifi_").is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_'))
}

fn auto_connect(settings: &str) -> Option<bool> {
    settings.lines().find_map(|line| line.strip_prefix("AutoConnect="))?.trim().parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn hold_and_release_change_only_the_right_profiles() {
        let root = files::scratch("wifi");
        let (connman, data) = (root.join("connman"), root.join("data"));
        fs::create_dir_all(&data).unwrap();
        let profile = |id: &str, auto: bool| {
            let file = connman.join(id).join(SETTINGS);
            fs::create_dir_all(file.parent().unwrap()).unwrap();
            fs::write(&file, format!("[{id}]\nName=x\nAutoConnect={auto}\nPassphrase=p\n")).unwrap();
            fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
            file
        };
        let home = profile("wifi_a_psk", true);
        profile("wifi_b_psk", false);
        profile("ethernet_c_cable", true);
        let before = fs::read_to_string(&home).unwrap();
        let profiles = Profiles::new(&connman, &data);
        assert_eq!(profiles.hold().unwrap(), 1);
        assert_eq!(profiles.hold().unwrap(), 0);
        assert_eq!(profiles.held(), BTreeSet::from(["wifi_a_psk".into()]));
        // A new installation has an empty data folder.
        assert_eq!(Profiles::new(&connman, root.join("new")).held(), profiles.held());
        assert_eq!(profiles.connects("wifi_a_psk"), Some(false));
        assert_eq!(profiles.connects("ethernet_c_cable"), Some(true));
        assert_eq!(fs::metadata(&home).unwrap().permissions().mode() & 0o777, 0o600);
        profiles.release().unwrap();
        assert_eq!(fs::read_to_string(&home).unwrap(), before);
        assert_eq!(profiles.connects("wifi_b_psk"), Some(false));
        assert!(profiles.held().is_empty());
        fs::write(data.join(OLD_HELD), "../x\nwifi_/../x\n--help\n").unwrap();
        assert!(profiles.held().is_empty());
        fs::write(data.join(OLD_HELD), "wifi_b_psk\n").unwrap();
        assert_eq!(profiles.held(), BTreeSet::from(["wifi_b_psk".into()]));
        profile("wifi_d_psk", true);
        assert_eq!(profiles.hold().unwrap(), 2);
        assert!(!data.join(OLD_HELD).exists());
        assert_eq!(profiles.held(), ["wifi_a_psk", "wifi_b_psk", "wifi_d_psk"].map(String::from).into());
        fs::remove_dir_all(root).unwrap();
    }
}
