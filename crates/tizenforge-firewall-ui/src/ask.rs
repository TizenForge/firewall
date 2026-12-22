//! The question if a new app gets network access.
use crate::{icon, model};
use std::error::Error;
use std::path::{Path, PathBuf};
use tizenforge_app::Application;
use tizenforge_dialog::{Answer, Dialog, Sign, Wall};
use tizenforge_firewall_core::{config, files, question};
use tizenforge_packages::PackageManager;

pub fn run(app: &Application, folder: PathBuf) -> Result<(), Box<dyn Error>> {
    let id = files::read(&folder.join(question::FILE))?;
    let package = PackageManager::package(&id)?.ok_or("the package does not exist")?;
    let dialog = Dialog {
        sign: Sign::App(icon::load(&package.icon_path).ok().map(icon::logo)),
        question: "{} wants to connect",
        name: if package.label.trim().is_empty() { id.clone() } else { package.label },
        caller: String::new(),
        detail: model::reason(&id).unwrap_or(&id).into(),
        answers: vec!["Block", "Allow for 1 hour", "Allow"],
        wall: Some(Wall {
            note: "Blocked until you answer. If the app shows an error, open it again.".into(),
            back: "Decide later".into(),
        }),
    };
    // Without an answer, the next start of the new app asks again.
    if let Answer::Choice(answer) = dialog.run(app, || true)? {
        match save(&folder, &id, answer) {
            Ok(()) => log::info!("firewall: the user selected the answer {answer} for {id}"),
            Err(e) => log::error!("firewall: cannot save the answer: {e}"),
        }
    }
    Ok(())
}

fn save(folder: &Path, id: &str, answer: usize) -> Result<(), String> {
    // A damaged file stays, so that no choice is lost.
    let mut config = config::load(folder)?;
    match answer {
        1 => config.allow_for(id, config::HOUR),
        _ => config.set(id, answer == 2),
    }
    files::replace(folder, config::FILE, &config.text(), true).map_err(|e| e.to_string())
}
