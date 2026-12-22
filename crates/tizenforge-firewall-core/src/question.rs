//! The question about a new app. The service writes the package ID, and the dialog writes the answer to the config.
//! Another app can start the dialog, but it cannot select the package.

pub const FILE: &str = "firewall.question";
/// The end of the app ID of the dialog, after the package ID.
pub const APP: &str = ".ask";
