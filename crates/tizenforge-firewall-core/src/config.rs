//! The choices of the user. The UI writes the file and the root service reads it.
use crate::{files, status};
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::Path;

pub const FILE: &str = "firewall.conf";
/// The time limit that the UI offers, in seconds.
pub const HOUR: u64 = 3600;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// No rules.
    Off,
    /// For a diagnosis: the rules count the traffic that `On` rejects. The UI does not offer this mode.
    Log,
    On,
}

impl Mode {
    pub fn text(self) -> &'static str {
        match self {
            Mode::Off => "off",
            Mode::Log => "log",
            Mode::On => "on",
        }
    }

    pub fn parse(text: &str) -> Option<Mode> {
        match text {
            "off" => Some(Mode::Off),
            "log" => Some(Mode::Log),
            "on" => Some(Mode::On),
            _ => None,
        }
    }
}

/// The end of an access with a time limit. The clock of the TV is wrong at the start, so the uptime counts, and a restart
/// of the TV also ends the access.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Limit {
    boot: String,
    uptime: u64,
}

/// The ID of this start of the TV. Empty if the kernel does not give it.
fn boot() -> String {
    std::fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap_or_default().trim().into()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub mode: Mode,
    /// The package IDs that have network access. An ID with `*` at the end stands for all IDs that start with the text.
    pub allowed: BTreeSet<String>,
    /// The package IDs without network access and without a question, in the same form.
    pub blocked: BTreeSet<String>,
    /// The package IDs that have network access for some time, in the same form. The other rules count again after it.
    pub timed: BTreeMap<String, Limit>,
    /// The packages that came with the TV have no network access without a rule for their ID.
    pub block_preloaded: bool,
    /// The absolute paths of the system programs that have network access.
    pub programs: BTreeSet<String>,
    /// WiFi stays off at the start of the TV until the rules exist.
    pub wifi_waits: bool,
}

/// What the rules say about a package.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Allow,
    Block,
    /// No rule matches. The package has no network access until the user decides.
    Ask,
}

/// The Samsung packages that the TV installs later do not count as preloaded.
const SAMSUNG: [&str; 2] = ["com.samsung.*", "org.tizen.*"];

/// The address, the network clock, the secure clock and the output of `tizenforge exec`. TLS fails without the correct time.
pub const PROGRAMS: [&str; 4] = ["/usr/sbin/connmand", "/usr/sbin/vd-net-config", "/usr/bin/sc_init_instance", "/usr/sbin/sdbd"];

impl Default for Config {
    fn default() -> Self {
        Config {
            mode: Mode::Off,
            allowed: BTreeSet::new(),
            blocked: SAMSUNG.map(String::from).into(),
            timed: BTreeMap::new(),
            block_preloaded: true,
            programs: PROGRAMS.map(String::from).into(),
            wifi_waits: false,
        }
    }
}

pub fn valid_package(id: &str) -> bool {
    (1..=128).contains(&id.len()) && id.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b'_'))
}

/// A package ID, or the start of one with `*` at the end.
fn valid_pattern(text: &str) -> bool {
    valid_package(text.strip_suffix('*').unwrap_or(text))
}

/// The patterns that the UI offers for an ID, the longest first. A pattern like `com.*` is too wide.
pub fn patterns(id: &str) -> Vec<String> {
    let dots: Vec<usize> = id.match_indices('.').map(|(at, _)| at).collect();
    dots.iter().skip(1).rev().map(|&at| format!("{}*", &id[..=at])).collect()
}

/// The length of the match. An exact ID is better than each pattern.
fn rank<'a>(rules: impl Iterator<Item = &'a String>, id: &str) -> Option<usize> {
    rules
        .filter_map(|rule| match rule.strip_suffix('*') {
            _ if rule == id => Some(usize::MAX),
            Some(start) if id.starts_with(start) => Some(start.len()),
            _ => None,
        })
        .max()
}

pub fn valid_program(path: &str) -> bool {
    path.starts_with('/') && path.len() <= 256 && !path.contains(|c: char| c.is_control())
}

/// Gives the default if the file does not exist. Leaves out the time limits that ended.
pub fn load(folder: &Path) -> Result<Config, String> {
    match files::read(&folder.join(FILE)) {
        Ok(text) => {
            let mut config = Config::parse(&text).map_err(|e| format!("{FILE}: {e}"))?;
            config.expire();
            Ok(config)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Config::default()),
        Err(e) => Err(format!("cannot read {FILE}: {e}")),
    }
}

impl Config {
    pub fn parse(text: &str) -> Result<Config, String> {
        let mut mode = None;
        let mut config = Config {
            mode: Mode::Log,
            allowed: BTreeSet::new(),
            blocked: BTreeSet::new(),
            timed: BTreeMap::new(),
            block_preloaded: false,
            programs: BTreeSet::new(),
            wifi_waits: false,
        };
        for (index, line) in text.lines().enumerate() {
            let invalid = || format!("line {} is not valid", index + 1);
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            match line.split_once(' ').ok_or_else(invalid)? {
                ("mode", value) if mode.is_none() => mode = Some(Mode::parse(value).ok_or_else(invalid)?),
                ("wifi", "waits") => config.wifi_waits = true,
                ("block", "preloaded") => config.block_preloaded = true,
                ("allow", id) if valid_pattern(id) => _ = config.allowed.insert(id.into()),
                ("block", id) if valid_pattern(id) => _ = config.blocked.insert(id.into()),
                ("until", value) => {
                    let parts: Vec<&str> = value.split(' ').collect();
                    let [boot, uptime, id] = parts[..] else { return Err(invalid()) };
                    let uptime = uptime.parse().map_err(|_| invalid())?;
                    if !valid_pattern(id) {
                        return Err(invalid());
                    }
                    config.timed.insert(id.into(), Limit { boot: boot.into(), uptime });
                }
                ("program", path) if valid_program(path) => _ = config.programs.insert(path.into()),
                _ => return Err(invalid()),
            }
        }
        config.mode = mode.ok_or("the mode is missing")?;
        Ok(config)
    }

    pub fn text(&self) -> String {
        let mut text = format!("mode {}\n", self.mode.text());
        if self.wifi_waits {
            text += "wifi waits\n";
        }
        for id in &self.allowed {
            text += &format!("allow {id}\n");
        }
        for id in &self.blocked {
            text += &format!("block {id}\n");
        }
        for (id, limit) in &self.timed {
            text += &format!("until {} {} {id}\n", limit.boot, limit.uptime);
        }
        if self.block_preloaded {
            text += "block preloaded\n";
        }
        for path in &self.programs {
            text += &format!("program {path}\n");
        }
        text
    }

    /// The longest match wins. Between equal matches, a rule with a time limit wins, and then `Block`.
    pub fn verdict(&self, id: &str, preloaded: bool) -> Verdict {
        let blocked = rank(self.blocked.iter(), id);
        if rank(self.timed.keys(), id).is_some_and(|timed| blocked.is_none_or(|blocked| timed >= blocked)) {
            return Verdict::Allow;
        }
        match (rank(self.allowed.iter(), id), blocked) {
            (Some(allow), block) if block.is_none_or(|block| allow > block) => Verdict::Allow,
            (_, Some(_)) => Verdict::Block,
            _ if preloaded && self.block_preloaded => Verdict::Block,
            _ => Verdict::Ask,
        }
    }

    /// `name` is a package ID, a pattern or the path of a program.
    pub fn allows(&self, name: &str) -> bool {
        self.programs.contains(name) || self.verdict(name, false) == Verdict::Allow
    }

    /// Replaces the rule for `name`. `name` is a package ID, a pattern or the path of a program.
    pub fn set(&mut self, name: &str, allow: bool) {
        if name.starts_with('/') {
            if !allow {
                self.programs.remove(name);
            } else if valid_program(name) {
                self.programs.insert(name.into());
            }
            return;
        }
        if !valid_pattern(name) {
            return;
        }
        self.clear(name);
        let rules = if allow { &mut self.allowed } else { &mut self.blocked };
        rules.insert(name.into());
    }

    /// Allows a package or a pattern for some time. After it, no rule with this name allows the package.
    pub fn allow_for(&mut self, name: &str, seconds: u64) {
        let boot = boot();
        if !valid_pattern(name) || boot.is_empty() {
            return;
        }
        self.timed.remove(name);
        self.allowed.remove(name);
        if self.verdict(name, false) == Verdict::Allow {
            self.blocked.insert(name.into());
        }
        self.timed.insert(name.into(), Limit { boot, uptime: status::uptime() + seconds });
    }

    /// The minutes until the end of a time limit.
    pub fn minutes(&self, name: &str) -> Option<u64> {
        self.timed.get(name).map(|limit| limit.uptime.saturating_sub(status::uptime()).div_ceil(60))
    }

    /// Removes the time limits that ended, and gives their names.
    pub fn expire(&mut self) -> Vec<String> {
        if self.timed.is_empty() {
            return Vec::new();
        }
        self.expire_at(&boot(), status::uptime())
    }

    fn expire_at(&mut self, boot: &str, uptime: u64) -> Vec<String> {
        let ended = |limit: &Limit| limit.boot != boot || limit.uptime <= uptime;
        let names: Vec<String> = self.timed.iter().filter(|(_, limit)| ended(limit)).map(|(name, _)| name.clone()).collect();
        self.timed.retain(|_, limit| !ended(limit));
        names
    }

    /// Removes the rule with this name. Another rule can still match.
    pub fn clear(&mut self, name: &str) {
        self.allowed.remove(name);
        self.blocked.remove(name);
        self.programs.remove(name);
        self.timed.remove(name);
    }

    pub fn has_rule(&self, name: &str) -> bool {
        self.timed.contains_key(name) || [&self.allowed, &self.blocked, &self.programs].iter().any(|rules| rules.contains(name))
    }

    /// The pattern that decides about a package without its own rule.
    pub fn pattern_for(&self, id: &str) -> Option<&str> {
        if self.has_rule(id) {
            return None;
        }
        self.allowed
            .iter()
            .chain(&self.blocked)
            .chain(self.timed.keys())
            .filter(|rule| rule.strip_suffix('*').is_some_and(|start| id.starts_with(start)))
            .max_by_key(|rule| rule.len())
            .map(String::as_str)
    }

    #[cfg(test)]
    pub fn toggle(&mut self, name: &str) {
        self.set(name, !self.allows(name));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_config_round_trips() {
        for mode in [Mode::Off, Mode::Log, Mode::On] {
            let mut config = Config { mode, ..Config::default() };
            config.toggle("org.example.app");
            config.wifi_waits = mode == Mode::On;
            assert!(config.allows("org.example.app") && config.allows("/usr/sbin/connmand"));
            assert_eq!(Config::parse(&config.text()), Ok(config));
        }
    }

    #[test]
    fn a_damaged_config_is_an_error() {
        for text in [
            "",
            "mode",
            "mode yes",
            "package a",
            "mode log\npackage a b",
            "mode log\nprogram bin/x",
            "mode log\nmode off",
            "mode log\nallow *",
            "mode log\nblock a*b",
            "mode log\nuntil boot a.b",
            "mode log\nuntil boot 1h a.b",
            "mode log\nuntil boot 60 a*b",
        ] {
            assert!(Config::parse(text).is_err(), "{text:?}");
        }
    }

    #[test]
    fn toggle_ignores_an_invalid_name() {
        let mut config = Config::default();
        config.toggle("a\nmode off");
        assert_eq!(config, Config::default());
    }

    #[test]
    fn the_longest_match_wins() {
        let config = Config::parse(
            "mode on\nallow org.forge.*\nblock org.forge.apk.*\nallow org.forge.apk.tube\nblock com.samsung.*\nblock preloaded\n",
        )
        .unwrap();
        for (id, preloaded, verdict) in [
            ("org.forge.games", false, Verdict::Allow),
            ("org.forge.games", true, Verdict::Allow),
            ("org.forge.apk.other", false, Verdict::Block),
            ("org.forge.apk.tube", false, Verdict::Allow),
            ("com.samsung.tv.store", false, Verdict::Block),
            ("netflix", true, Verdict::Block),
            ("netflix", false, Verdict::Ask),
            ("org.forge", false, Verdict::Ask),
        ] {
            assert_eq!(config.verdict(id, preloaded), verdict, "{id} {preloaded}");
        }
        let equal = Config::parse("mode log\nallow a.*\nblock a.*").unwrap();
        assert_eq!(equal.verdict("a.b", false), Verdict::Block);
    }

    #[test]
    fn a_time_limit_ends() {
        let text = "mode on\nblock a.b\nblock com.samsung.*\nuntil one 100 a.b\nuntil one 200 com.samsung.tv.*\nuntil one 200 new\n";
        let config = Config::parse(text).unwrap();
        assert_eq!(config.text(), text);
        let state = |config: &Config| ["a.b", "com.samsung.tv.x", "com.samsung.y", "new"].map(|id| config.verdict(id, false));
        assert_eq!(state(&config), [Verdict::Allow, Verdict::Allow, Verdict::Block, Verdict::Allow]);
        let mut later = config.clone();
        assert!(later.expire_at("one", 99).is_empty());
        assert_eq!(later.expire_at("one", 100), ["a.b"]);
        assert_eq!(state(&later), [Verdict::Block, Verdict::Allow, Verdict::Block, Verdict::Allow]);
        let mut restarted = config.clone();
        assert_eq!(restarted.expire_at("two", 5).len(), 3, "a restart ends all limits");
        assert_eq!(state(&restarted), [Verdict::Block, Verdict::Block, Verdict::Block, Verdict::Ask]);
    }

    #[test]
    fn a_time_limit_replaces_a_wider_access() {
        let mut config = Config::parse("mode on\nallow a.*\nallow b").unwrap();
        for name in ["a.b", "b", "c"] {
            config.allow_for(name, HOUR);
            assert_eq!(config.verdict(name, false), Verdict::Allow);
            assert_eq!(config.minutes(name), Some(60));
        }
        assert!(config.expire().is_empty());
        config.expire_at("other", 0);
        assert_eq!(["a.b", "b", "c"].map(|id| config.verdict(id, false)), [Verdict::Block, Verdict::Ask, Verdict::Ask]);
        config.allow_for("c", HOUR);
        config.set("c", false);
        assert_eq!(config.verdict("c", false), Verdict::Block, "a new choice removes the limit");
    }

    #[test]
    fn the_ui_offers_useful_patterns() {
        assert_eq!(patterns("io.github.forge.apk.tube"), ["io.github.forge.apk.*", "io.github.forge.*", "io.github.*"]);
        assert_eq!(patterns("com.samsung.store"), ["com.samsung.*"]);
        assert!(patterns("com.store").is_empty() && patterns("MoonfinApp").is_empty());
        let mut config = Config::parse("mode log\nallow a.*\nblock a.b.*\nallow a.b.c").unwrap();
        assert_eq!(config.pattern_for("a.b.d"), Some("a.b.*"));
        assert_eq!(config.pattern_for("a.b.c"), None);
        config.clear("a.b.c");
        assert_eq!(config.verdict("a.b.c", false), Verdict::Block);
    }

    #[test]
    fn a_choice_replaces_the_rule() {
        let mut config = Config::parse("mode log\nallow a.*").unwrap();
        let first = config.clone();
        config.toggle("a.b");
        assert_eq!(config.blocked, BTreeSet::from(["a.b".into()]));
        config.toggle("a.b");
        assert!(config.blocked.is_empty() && config.allowed.contains("a.b"));
        config.clear("a.b");
        assert_eq!(config, first);
        config.set("new", false);
        assert_eq!(config.verdict("new", false), Verdict::Block);
        config.toggle("a.*");
        assert_eq!(config.verdict("a.c", false), Verdict::Block);
    }
}
