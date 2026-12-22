//! The icons of the list.
use std::path::PathBuf;
pub use tizenforge_dialog::icon::{Logo, decode, letter, load, logo};

/// Loads the icons in a thread, because the decoder needs seconds for all apps.
pub fn load_all(paths: Vec<(String, PathBuf)>, send: impl Fn(String, Logo) -> bool + Send + 'static) {
    std::thread::spawn(move || {
        for (id, path) in paths {
            match load(&path) {
                Ok(icon) => {
                    if !send(id, logo(icon)) {
                        return;
                    }
                }
                Err(e) => log::debug!("firewall: {}: {e}", path.display()),
            }
        }
    });
}
