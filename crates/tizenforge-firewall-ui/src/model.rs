//! The apps, the names of their rules, and what a choice changes in the rules.
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use tizenforge_firewall_core::config::{self, Config, Verdict};
use tizenforge_packages::ApplicationManager;

/// The IDs of the rows that are not apps. No package can have these IDs.
pub const PRELOADED: &str = "@preloaded";

/// The SSH packages of TizenForge. The services show them, and not the list of the apps.
const SSH: [&str; 2] = ["io.github.tizenforge.sshd.user", "io.github.tizenforge.sshd.root"];

/// The system programs and services with a name for the user, and their use.
const PROGRAMS: [(&str, &str, &str); 7] = [
    ("/usr/sbin/connmand", "Network connection", "Gets the network address of the TV"),
    ("/usr/sbin/vd-net-config", "Clock", "Sets the clock at the start"),
    ("/usr/bin/sc_init_instance", "Secure clock", "Sets the secure clock for protected videos"),
    ("/usr/sbin/sdbd", "Developer connection", "Runs the commands from sdb and tizenforge"),
    ("/usr/bin/muse-server", "Media player", "Plays the videos of some apps"),
    (SSH[0], "SSH (User)", "Runs the commands of SSH sessions without root"),
    (SSH[1], "SSH (Root)", "Runs the commands of SSH sessions with root"),
];

/// Why the apps of TizenForge use the network. Only the firewall gives a reason, because an app could give a false one.
const REASONS: [(&str, &str); 3] = [
    ("io.github.tizenforge.system", "It compares the clock with a time server when the TV has no root."),
    ("io.github.tizenforge.system.root", "It sets the clock. Without it, the time can be wrong."),
    ("io.github.tizenforge.launcher", "It loads the wallpapers that you add with a link."),
];

pub fn reason(id: &str) -> Option<&'static str> {
    REASONS.iter().find(|(known, _)| *known == id).map(|(_, reason)| *reason)
}

const STORE: &str = "com.samsung.tv.store";

/// The firmware apps that a person uses, with the names that the launcher gives them.
const TV_APPS: [(&str, &str); 5] = [
    (STORE, "Apps"),
    ("com.samsung.tv.cobalt-yt", "YouTube"),
    ("com.samsung.tv.mycontents", "My Contents"),
    ("org.tizen.emanual-app", "E-Manual"),
    ("com.samsung.tv.csfs", "Samsung Home"),
];

fn named(id: &str) -> Option<&'static str> {
    TV_APPS.iter().find(|(known, _)| *known == id).map(|(_, name)| *name)
}

/// The icons of the apps in the system image are pictures of the Tizen SDK. The icon of the store contains its name.
fn useless(id: &str, icon: &Path) -> bool {
    icon.starts_with("/usr/apps") || icon.starts_with("/usr/share/icons") || id == STORE
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    Allow(String),
    /// Allows for one hour.
    AllowHour(String),
    Block(String),
    /// Removes the rule with this name.
    Clear(String),
    BlockPreloaded(bool),
}

impl Action {
    pub fn apply(&self, config: &mut Config) {
        match self {
            Action::Allow(name) => config.set(name, true),
            Action::AllowHour(name) => config.allow_for(name, config::HOUR),
            Action::Block(name) => config.set(name, false),
            Action::Clear(name) => config.clear(name),
            Action::BlockPreloaded(block) => config.block_preloaded = *block,
        }
    }
}

pub struct Choice {
    pub text: String,
    pub note: String,
    pub action: Action,
    pub active: bool,
}

pub struct App {
    pub label: String,
    /// Empty when the app has no useful icon.
    pub icon: PathBuf,
    pub preloaded: bool,
    /// The app list of the TV shows the app.
    pub visible: bool,
}

/// The apps by package ID.
#[derive(Default)]
pub struct Apps {
    pub apps: BTreeMap<String, App>,
}

impl Apps {
    /// The installed apps without the firewall itself.
    pub fn load(own: &str) -> Result<Apps, String> {
        let mut apps: BTreeMap<String, App> = BTreeMap::new();
        for app in ApplicationManager::installed_applications().map_err(|e| e.to_string())? {
            let visible = !app.is_no_display;
            if app.package_id == own || apps.get(&app.package_id).is_some_and(|known| known.visible || !visible) {
                continue;
            }
            let label = if app.label.trim().is_empty() { app.package_id.clone() } else { app.label };
            let icon = if useless(&app.package_id, &app.icon_path) { PathBuf::new() } else { app.icon_path };
            apps.insert(app.package_id, App { label, icon, preloaded: app.is_preload, visible });
        }
        Ok(Apps { apps })
    }

    fn preloaded(&self, id: &str) -> bool {
        self.apps.get(id).is_some_and(|app| app.preloaded)
    }

    pub fn of_tv(&self, id: &str) -> bool {
        self.preloaded(id) || ["com.samsung.", "org.tizen."].iter().any(|start| id.starts_with(start))
    }

    /// The packages that did not come with the TV.
    pub fn own(&self) -> Vec<String> {
        let mut ids: Vec<String> = self.apps.keys().filter(|id| !SSH.contains(&id.as_str()) && !self.of_tv(id)).cloned().collect();
        ids.sort_by_cached_key(|id| (self.label(id).to_lowercase(), id.clone()));
        ids
    }

    /// The other packages.
    pub fn tv(&self) -> BTreeSet<&str> {
        self.apps.keys().map(String::as_str).filter(|id| self.of_tv(id)).collect()
    }

    /// The programs with a name first, then the ones that the firewall found.
    pub fn services(&self, config: &Config, seen: &BTreeSet<String>) -> Vec<String> {
        let known = PROGRAMS.iter().map(|(id, ..)| id.to_string()).filter(|id| !SSH.contains(&id.as_str()) || self.apps.contains_key(id));
        let mut ids: Vec<String> = known.collect();
        let other: BTreeSet<String> = config.programs.iter().chain(seen).filter(|id| id.starts_with('/')).cloned().collect();
        ids.extend(other.into_iter().filter(|id| !PROGRAMS.iter().any(|(known, ..)| known == id)));
        ids
    }

    pub fn label(&self, id: &str) -> String {
        if id == PRELOADED {
            return "All packages that came with the TV".into();
        }
        if let Some(name) = named(id).or_else(|| PROGRAMS.iter().find(|(path, ..)| *path == id).map(|(_, name, _)| *name)) {
            return name.into();
        }
        if id.starts_with('/') {
            return id.rsplit('/').next().unwrap_or(id).into();
        }
        self.apps.get(id).map_or(id, |app| &app.label).into()
    }

    /// The group that decides about an app without its own rule.
    fn group<'a>(&self, id: &str, config: &'a Config) -> Option<&'a str> {
        config.pattern_for(id).or_else(|| (config.block_preloaded && self.preloaded(id)).then_some(PRELOADED))
    }

    pub fn verdict(&self, id: &str, config: &Config) -> Verdict {
        if id.starts_with('/') {
            return if config.allows(id) { Verdict::Allow } else { Verdict::Block };
        }
        config.verdict(id, self.preloaded(id))
    }

    /// The label of a package below its ID, or nothing when the ID says the same.
    pub fn hint(&self, id: &str) -> String {
        if let Some((.., purpose)) = PROGRAMS.iter().find(|(known, ..)| *known == id) {
            return (*purpose).into();
        }
        let plain = |text: &str| -> String { text.chars().filter(|c| c.is_alphanumeric()).flat_map(char::to_lowercase).collect() };
        let label = self.label(id);
        let known = [plain(id), plain(id.rsplit(['.', '/']).next().unwrap_or(id))];
        if known.contains(&plain(&label)) { String::new() } else { label }
    }

    /// The text beside a package that cannot connect.
    pub fn note(&self, id: &str, config: &Config) -> &'static str {
        match (self.verdict(id, config), self.apps.get(id)) {
            (Verdict::Ask, Some(app)) if app.visible => "Asks first",
            // The service asks only about an app with a window.
            (Verdict::Ask, _) => "No rule",
            _ => "",
        }
    }

    /// The name of the rule that decides about a package or a pattern.
    pub fn decider<'a>(&self, id: &'a str, config: &'a Config) -> Option<&'a str> {
        if config.has_rule(id) { Some(id) } else { self.group(id, config) }
    }

    /// The installed packages of a pattern.
    pub fn covered<'a>(&'a self, pattern: &'a str) -> Vec<&'a str> {
        let ids = self.apps.keys().map(String::as_str);
        match pattern.strip_suffix('*') {
            _ if pattern == PRELOADED => ids.filter(|id| self.preloaded(id)).collect(),
            Some(start) => ids.filter(|id| id.starts_with(start)).collect(),
            None => vec![pattern],
        }
    }

    /// The names that a rule for this package can have, from the package itself to the widest one. A pattern for only
    /// one package is not useful without a rule.
    pub fn scopes(&self, id: &str, config: &Config) -> Vec<String> {
        let mut names = vec![id.to_string()];
        if id == PRELOADED || id.starts_with('/') {
            return names;
        }
        let patterns = config::patterns(id.trim_end_matches(".*")).into_iter();
        names.extend(patterns.filter(|name| config.has_rule(name) || self.covered(name).len() > 1));
        let covered = self.covered(id);
        if !covered.is_empty() && covered.iter().all(|id| self.preloaded(id)) {
            names.push(PRELOADED.into());
        }
        names
    }

    /// Gives an app or a program access, or takes the access away. A group that says the same makes a rule unnecessary.
    pub fn toggle(&self, id: &str, config: &Config) -> Action {
        let allow = self.verdict(id, config) != Verdict::Allow;
        let mut without = config.clone();
        without.clear(id);
        let same = self.verdict(id, &without) == if allow { Verdict::Allow } else { Verdict::Block };
        match (id.starts_with('/'), same, allow) {
            (false, true, _) => Action::Clear(id.into()),
            (.., true) => Action::Allow(id.into()),
            (.., false) => Action::Block(id.into()),
        }
    }

    /// The choices for a name: the text, a note, the action, and if the choice is active.
    pub fn choices(&self, id: &str, config: &Config) -> Vec<Choice> {
        let choice = |text: &str, action, active| Choice { text: text.into(), note: String::new(), action, active };
        if id == PRELOADED {
            return vec![
                choice("Block", Action::BlockPreloaded(true), config.block_preloaded),
                choice("Ask when I open one", Action::BlockPreloaded(false), !config.block_preloaded),
            ];
        }
        let (allowed, blocked) = (config.allowed.contains(id) || config.programs.contains(id), config.blocked.contains(id));
        let left = config.minutes(id);
        if id.starts_with('/') {
            return vec![choice("Allow", Action::Allow(id.into()), allowed), choice("Block", Action::Block(id.into()), !allowed)];
        }
        let mut without = config.clone();
        without.clear(id);
        let state = if self.verdict(id, &without) == Verdict::Allow { "allowed" } else { "blocked" };
        let note = match self.group(id, &without) {
            Some(PRELOADED) => format!("Follows the TV packages, {state}"),
            Some(group) => format!("Follows {group}, {state}"),
            None if self.apps.get(id).is_some_and(|app| !app.visible) => "Blocked, and the TV does not ask".into(),
            None => "The TV asks when you open the app".into(),
        };
        vec![
            choice("Allow", Action::Allow(id.into()), allowed && !blocked && left.is_none()),
            Choice {
                note: left.map(|left| format!("{left} min left")).unwrap_or_default(),
                ..choice("Allow for 1 hour", Action::AllowHour(id.into()), left.is_some())
            },
            choice("Block", Action::Block(id.into()), blocked && left.is_none()),
            Choice { note, ..choice("No own rule", Action::Clear(id.into()), !config.has_rule(id)) },
        ]
    }

    /// What the rule with this name says.
    pub fn rule(&self, id: &str, config: &Config) -> &'static str {
        match id {
            _ if config.timed.contains_key(id) => "Allow for 1 hour",
            PRELOADED if config.block_preloaded => "Block",
            PRELOADED => "Ask",
            _ if config.blocked.contains(id) => "Block",
            _ if config.has_rule(id) => "Allow",
            _ if id.starts_with('/') => "Block",
            _ => "No rule",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn apps() -> Apps {
        let app = |label: &str, preloaded, visible| App { label: label.into(), icon: PathBuf::new(), preloaded, visible };
        Apps {
            apps: BTreeMap::from([
                ("com.samsung.tv.cobalt-yt".into(), app("cobalt", true, true)),
                ("com.samsung.tv.internal".into(), app("App", true, true)),
                ("NetflixTv".into(), app("Netflix", true, true)),
                ("org.example.one".into(), app("One", false, true)),
                ("org.example.two".into(), app("alpha", false, true)),
                ("org.example.hidden".into(), app("Hidden", false, false)),
            ]),
        }
    }

    #[test]
    fn each_package_is_in_one_list() {
        let (apps, config) = (apps(), Config::default());
        assert_eq!(apps.own(), ["org.example.two", "org.example.hidden", "org.example.one"]);
        assert_eq!(apps.tv(), BTreeSet::from(["NetflixTv", "com.samsung.tv.cobalt-yt", "com.samsung.tv.internal"]));
        let seen = BTreeSet::from(["org.example.hidden".into(), "/usr/bin/x".into()]);
        assert_eq!(apps.services(&config, &seen).last().unwrap(), "/usr/bin/x");
        assert_eq!(apps.hint("com.samsung.tv.cobalt-yt"), "YouTube");
        assert_eq!(apps.hint("org.example.one"), "", "the ID says the same");
    }

    #[test]
    fn a_rule_can_be_wider_than_one_package() {
        let (apps, mut config) = (apps(), Config::default());
        assert_eq!(
            apps.scopes("com.samsung.tv.internal", &config),
            ["com.samsung.tv.internal", "com.samsung.tv.*", "com.samsung.*", PRELOADED]
        );
        assert_eq!(apps.scopes("com.samsung.tv.*", &config), ["com.samsung.tv.*", "com.samsung.*", PRELOADED]);
        assert_eq!(apps.scopes("org.example.one", &config), ["org.example.one", "org.example.*"]);
        assert_eq!(apps.scopes("NetflixTv", &config), ["NetflixTv", PRELOADED]);
        assert_eq!(apps.decider("com.samsung.tv.internal", &config), Some("com.samsung.*"));
        assert_eq!(apps.decider("NetflixTv", &config), Some(PRELOADED));
        assert_eq!(apps.decider("org.example.one", &config), None);
        config.set("com.samsung.tv.*", true);
        assert_eq!(apps.decider("com.samsung.tv.internal", &config), Some("com.samsung.tv.*"));
        assert_eq!(apps.verdict("com.samsung.tv.internal", &config), Verdict::Allow);
        assert_eq!(apps.covered("com.samsung.*").len(), 2);
    }

    #[test]
    fn a_toggle_makes_a_rule_only_when_the_group_says_something_else() {
        let (apps, mut config) = (apps(), Config::default());
        let id = "com.samsung.tv.cobalt-yt";
        assert_eq!(apps.verdict(id, &config), Verdict::Block);
        apps.toggle(id, &config).apply(&mut config);
        assert_eq!(apps.verdict(id, &config), Verdict::Allow);
        apps.toggle(id, &config).apply(&mut config);
        assert_eq!(config, Config::default(), "com.samsung.* blocks it again");
    }

    #[test]
    fn a_new_app_goes_from_ask_to_allow_to_block() {
        let (apps, mut config) = (apps(), Config::default());
        let id = "org.example.one";
        for state in [Verdict::Ask, Verdict::Allow, Verdict::Block, Verdict::Allow] {
            assert_eq!(apps.verdict(id, &config), state);
            apps.toggle(id, &config).apply(&mut config);
        }
    }

    #[test]
    fn only_an_app_with_a_window_asks() {
        let (apps, mut config) = (apps(), Config::default());
        assert_eq!(apps.note("org.example.one", &config), "Asks first");
        assert_eq!(apps.note("org.example.hidden", &config), "No rule");
        assert_eq!(apps.note("com.samsung.tv.cobalt-yt", &config), "");
        config.set("org.example.one", true);
        assert_eq!(apps.note("org.example.one", &config), "");
    }

    #[test]
    fn a_program_has_two_states() {
        let (apps, mut config) = (apps(), Config::default());
        let id = "/usr/sbin/sdbd";
        apps.toggle(id, &config).apply(&mut config);
        assert_eq!(apps.verdict(id, &config), Verdict::Block);
        apps.toggle(id, &config).apply(&mut config);
        assert_eq!(config, Config::default());
    }

    #[test]
    fn the_active_choice_follows_the_rules() {
        let (apps, mut config) = (apps(), Config::default());
        let active = |config: &Config, id: &str| apps.choices(id, config).iter().position(|choice| choice.active);
        assert_eq!(active(&config, "org.example.one"), Some(3));
        config.set("org.example.one", false);
        assert_eq!(active(&config, "org.example.one"), Some(2));
        Action::AllowHour("org.example.one".into()).apply(&mut config);
        assert_eq!(active(&config, "org.example.one"), Some(1));
        assert_eq!(apps.rule("org.example.one", &config), "Allow for 1 hour");
        assert_eq!(active(&config, "com.samsung.*"), Some(2));
        assert_eq!(active(&config, PRELOADED), Some(0));
        assert_eq!(active(&config, "/usr/sbin/sdbd"), Some(0));
        assert_eq!(apps.choices("com.samsung.tv.*", &config)[3].note, "Follows com.samsung.*, blocked");
        assert_eq!(apps.rule("com.samsung.*", &config), "Block");
        assert_eq!(apps.rule("com.samsung.tv.*", &config), "No rule");
    }
}
