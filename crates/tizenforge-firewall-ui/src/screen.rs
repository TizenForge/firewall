//! The state of the main window: the focus, the lists, the panel for a rule and the choices of the user.
use crate::card::{Art, card};
use crate::model::{self, Apps, Choice, PRELOADED};
use crate::tree::{self, Node, OTHERS, Open};
use crate::{AppWindow, ChoiceRow, Lane, RuleRow, Scope, controls};
use slint::{Model, ModelRc, Timer, TimerMode, VecModel};
use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::Duration;
use tizenforge_firewall_core::config::{self, Config, Mode, Verdict};
use tizenforge_firewall_core::files;
use tizenforge_firewall_core::status::{self, Status};
use tizenforge_system::UiSound;

/// The service writes the status every 2 s while this app runs.
const SILENCE: u64 = 10;
/// The same time as in the launcher.
pub const LONG_PRESS: Duration = Duration::from_millis(800);

/// The tabs.
const OWN: usize = 0;
const TV: usize = 1;
const TRIED: usize = 2;

/// The heights in the list, in pixels.
const ROW: i32 = 92;
const HEADING: i32 = 56;
/// The part of the list above the faded edge of the screen.
const VIEW: i32 = 9 * ROW;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Key {
    Up,
    Down,
    Left,
    Right,
    Ok,
    Back,
}

/// Slint uses the same numbers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Focus {
    /// The list, or the button when the firewall is off.
    Content = 0,
    Switch = 1,
    Gear = 2,
    Tabs = 3,
}

/// A row of the list, with a title above the first row of a part.
struct Line {
    node: Node,
    heading: &'static str,
}

/// The panel that makes a rule for a package or for all packages with the same start of the name.
struct Panel {
    /// The selected row.
    id: String,
    scopes: Vec<String>,
    scope: usize,
    choices: Vec<Choice>,
    index: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Press {
    Pending,
    Consumed,
}

pub struct Screen {
    ui: AppWindow,
    folder: PathBuf,
    apps: Apps,
    art: HashMap<String, Art>,
    config: Config,
    status: Status,
    error: String,
    focus: Focus,
    tab: usize,
    lines: Vec<Line>,
    /// The ID of the selected row in each tab, so that the selection survives a change of the list.
    selected: [String; 3],
    index: usize,
    scroll: i32,
    open: Open,
    /// The rows of the third tab. A package that gets access stays here until the user leaves the tab.
    tried: Vec<String>,
    /// The next change of the window has no animation, because the rows get another content.
    jump: bool,
    settings: bool,
    panel: Option<Panel>,
    rows: Rc<VecModel<Lane>>,
    ok: Option<Press>,
    long_press: Timer,
}

impl Screen {
    pub fn new(ui: AppWindow, folder: PathBuf, apps: Result<Apps, String>) -> Screen {
        let mut error = String::new();
        let apps = apps.unwrap_or_else(|e| {
            error = format!("Cannot read the list of the apps: {e}");
            Apps::default()
        });
        let config = config::load(&folder).unwrap_or_else(|e| {
            error = format!("The saved choices are damaged: {e}");
            // The service stays on with a damaged file, so the next choice must not open the network.
            Config { mode: Mode::On, ..Config::default() }
        });
        let mut screen = Screen {
            status: read_status(&folder),
            ui,
            folder,
            apps,
            art: HashMap::new(),
            config,
            error,
            focus: Focus::Content,
            tab: OWN,
            lines: Vec::new(),
            selected: Default::default(),
            index: 0,
            scroll: 0,
            open: Open::new(),
            tried: Vec::new(),
            jump: true,
            settings: false,
            panel: None,
            rows: Rc::default(),
            ok: None,
            long_press: Timer::default(),
        };
        screen.ui.set_rows(ModelRc::from(screen.rows.clone()));
        screen.refresh();
        screen
    }

    pub fn icon_paths(&self) -> Vec<(String, PathBuf)> {
        let icon = |id: &String| self.apps.apps.get(id).map(|app| app.icon.clone()).filter(|icon| !icon.as_os_str().is_empty());
        self.apps.own().iter().filter_map(|id| icon(id).map(|icon| (id.clone(), icon))).collect()
    }

    pub fn set_art(&mut self, id: String, art: Art) {
        self.art.insert(id, art);
        self.show();
    }

    /// Reads the files again. The dialog for a new app and the service also write them.
    pub fn refresh(&mut self) {
        self.reload();
        self.status = read_status(&self.folder);
        self.arrange();
        self.show();
    }

    /// The names that tried to connect and still have no access. The user's own apps come first.
    fn stopped(&self) -> Vec<String> {
        let blocked = |id: &&String| self.apps.verdict(id, &self.config) != Verdict::Allow;
        let mut ids: Vec<String> = self.status.seen.iter().filter(blocked).cloned().collect();
        let own = self.apps.own();
        ids.sort_by_key(|id| (own.iter().position(|own| own == id).unwrap_or(own.len()), id.starts_with('/'), id.to_lowercase()));
        ids
    }

    fn services(&self) -> Vec<String> {
        self.apps.services(&self.config, &self.status.seen)
    }

    /// Makes the rows of the tab. The selected row stays selected.
    fn arrange(&mut self) {
        let line = |node: Node| Line { node, heading: "" };
        let start = |id: &str| id.rfind(['.', '/']).map_or(0, |at| at + 1);
        let leaf = |id: &String| line(Node::leaf(id, 0, start(id)));
        self.lines = match self.tab {
            OWN => self.apps.own().iter().map(leaf).collect(),
            TV => {
                let mut packages: Vec<Line> = tree::rows(&self.apps.tv(), &self.open).into_iter().map(line).collect();
                let mut programs: Vec<Line> = self.services().iter().map(leaf).collect();
                if let Some(first) = packages.first_mut() {
                    first.heading = "Packages";
                }
                if let Some(first) = programs.first_mut() {
                    first.heading = "Programs";
                }
                packages.append(&mut programs);
                packages
            }
            _ => {
                for id in self.stopped() {
                    if !self.tried.contains(&id) {
                        self.tried.push(id);
                    }
                }
                self.tried.iter().map(leaf).collect()
            }
        };
        let known = self.lines.iter().position(|line| line.node.id == self.selected[self.tab]);
        self.select(known.unwrap_or(self.index));
    }

    fn select(&mut self, index: usize) {
        self.index = index.min(self.lines.len().saturating_sub(1));
        self.selected[self.tab] = self.current().map(|node| node.id.clone()).unwrap_or_default();
        let (top, end) = extent(&self.lines, self.index);
        self.scroll = self.scroll.min(top).max(end - VIEW).max(0);
    }

    fn current(&self) -> Option<&Node> {
        self.lines.get(self.index).map(|line| &line.node)
    }

    fn open_tab(&mut self, tab: usize) {
        self.tab = tab;
        self.tried.clear();
        (self.scroll, self.jump) = (0, true);
        // Each tab keeps its selected row.
        self.index = 0;
        self.arrange();
    }

    /// Opens or closes a name of the tree.
    fn set_open(&mut self, id: &str, open: bool) {
        self.jump = true;
        if open {
            let members = self.current().map(|node| node.members.clone()).unwrap_or_default();
            let important = |id: &String| self.status.seen.contains(id) || self.apps.verdict(id, &self.config) == Verdict::Allow;
            let first: BTreeSet<String> = members.into_iter().filter(important).collect();
            self.open.insert(id.into(), first);
        } else {
            self.open.remove(id);
        }
        self.arrange();
    }

    fn reload(&mut self) {
        if let Ok(config) = config::load(&self.folder) {
            self.config = config;
        }
    }

    fn on(&self) -> bool {
        self.config.mode != Mode::Off
    }

    fn change(&mut self, edit: impl FnOnce(&mut Config)) {
        self.reload();
        let mut config = self.config.clone();
        edit(&mut config);
        match files::replace(&self.folder, config::FILE, &config.text(), true) {
            Ok(()) => {
                self.config = config;
                self.error.clear();
            }
            Err(e) => {
                log::error!("firewall: cannot write the config: {e}");
                self.error = format!("Cannot save the choice: {e}");
            }
        }
    }

    pub fn key_down(&mut self, key: Key, repeat: bool) {
        if key != Key::Ok {
            if repeat && key == Key::Back {
                return;
            }
            self.long_press.stop();
            self.ok = self.ok.is_some().then_some(Press::Consumed);
            let before = self.place();
            self.move_focus(key);
            let moved = self.place() != before;
            self.show();
            controls::play(match key {
                Key::Back => UiSound::Back,
                _ if moved => UiSound::Move,
                _ => UiSound::Blocked,
            });
            return;
        }
        if repeat || self.ok.is_some() {
            return;
        }
        let row = self.panel.is_none() && !self.settings && self.on() && self.focus == Focus::Content && !self.lines.is_empty();
        if !row {
            self.ok = Some(Press::Consumed);
            self.press();
            return;
        }
        self.ok = Some(Press::Pending);
        self.long_press.start(TimerMode::SingleShot, LONG_PRESS, || {
            crate::with(|screen| {
                if screen.ok == Some(Press::Pending) {
                    screen.ok = Some(Press::Consumed);
                    screen.open_panel();
                    screen.show();
                    controls::play(UiSound::Select);
                }
            })
        });
    }

    pub fn key_up(&mut self, key: Key) {
        if key == Key::Ok {
            self.long_press.stop();
            if self.ok.take() == Some(Press::Pending) {
                self.press();
            }
        }
    }

    /// The window lost the keys, so the release of OK does not come.
    pub fn pause(&mut self) {
        self.long_press.stop();
        self.ok = None;
    }

    fn place(&self) -> impl PartialEq + use<> {
        let panel = self.panel.as_ref().map(|panel| (panel.scope, panel.index));
        (self.focus, self.tab, self.index, self.open.len(), self.settings, panel)
    }

    fn press(&mut self) {
        if let Some(panel) = self.panel.take() {
            if let Some(choice) = panel.choices.get(panel.index) {
                self.change(|config| choice.action.apply(config));
            }
        } else if self.settings {
            self.change(|config| config.wifi_waits = !config.wifi_waits);
        } else {
            match self.focus {
                Focus::Gear => self.settings = true,
                Focus::Tabs => self.focus = Focus::Content,
                Focus::Switch => {
                    self.change(|config| config.mode = Mode::Off);
                    self.focus = Focus::Content;
                }
                Focus::Content if !self.on() => {
                    self.change(|config| config.mode = Mode::On);
                    self.open_tab(OWN);
                }
                Focus::Content => {
                    if let Some(node) = self.current().cloned() {
                        // One press must not change many packages.
                        match node.is_group() {
                            true => self.set_open(&node.id, !node.open),
                            false => self.toggle(&node.id),
                        }
                    }
                }
            }
        }
        self.arrange();
        self.show();
        controls::play(UiSound::Select);
    }

    fn toggle(&mut self, id: &str) {
        self.reload();
        let action = self.apps.toggle(id, &self.config);
        self.change(|config| action.apply(config));
    }

    fn open_panel(&mut self) {
        self.reload();
        if let Some(node) = self.current() {
            let id = if node.id == OTHERS { PRELOADED.to_string() } else { node.id.clone() };
            let scopes = self.apps.scopes(&id, &self.config);
            self.panel = Some(Panel { id, scopes, scope: 0, choices: Vec::new(), index: 0 });
            self.set_scope(0);
        }
    }

    fn set_scope(&mut self, scope: usize) {
        if let Some(panel) = &mut self.panel {
            panel.scope = scope;
            panel.choices = self.apps.choices(&panel.scopes[scope], &self.config);
            panel.index = panel.choices.iter().position(|choice| choice.active).unwrap_or(0);
        }
    }

    fn move_focus(&mut self, key: Key) {
        if let Some(panel) = &mut self.panel {
            match key {
                Key::Up => panel.index = panel.index.saturating_sub(1),
                Key::Down => panel.index = (panel.index + 1).min(panel.choices.len().saturating_sub(1)),
                Key::Left if panel.scope > 0 => {
                    let scope = panel.scope - 1;
                    self.set_scope(scope);
                }
                Key::Right if panel.scope + 1 < panel.scopes.len() => {
                    let scope = panel.scope + 1;
                    self.set_scope(scope);
                }
                Key::Back => self.panel = None,
                _ => {}
            }
        } else if self.settings {
            self.settings = key != Key::Back;
        } else if self.focus != Focus::Content {
            match (self.focus, key) {
                (_, Key::Down | Key::Back) => self.focus = Focus::Content,
                (Focus::Tabs, Key::Left) if self.tab > 0 => self.open_tab(self.tab - 1),
                (Focus::Tabs, Key::Right) if self.tab < TRIED => self.open_tab(self.tab + 1),
                (Focus::Tabs, Key::Right) | (Focus::Gear, Key::Left) if self.on() => self.focus = Focus::Switch,
                (Focus::Switch, Key::Left) => self.focus = Focus::Tabs,
                (Focus::Switch, Key::Right) => self.focus = Focus::Gear,
                _ => {}
            }
        } else if key == Key::Back {
            let _ = slint::quit_event_loop();
        } else if !self.on() {
            if key == Key::Up {
                self.focus = Focus::Gear;
            }
        } else {
            match key {
                Key::Up if self.index == 0 => self.focus = Focus::Tabs,
                Key::Up => self.select(self.index - 1),
                Key::Down => self.select(self.index + 1),
                Key::Right => {
                    if let Some(node) = self.current().filter(|node| node.is_group() && !node.open) {
                        self.set_open(&node.id.clone(), true);
                    }
                }
                _ => match self.current().cloned() {
                    Some(node) if node.open => self.set_open(&node.id, false),
                    Some(node) if node.depth > 0 => {
                        let parent = self.lines[..self.index].iter().rposition(|line| line.node.depth < node.depth);
                        self.select(parent.unwrap_or(self.index));
                    }
                    _ => {}
                },
            }
        }
    }

    /// What is wrong, or an empty text.
    fn problem(&self) -> String {
        if !self.error.is_empty() {
            self.error.clone()
        } else if status::uptime().abs_diff(self.status.uptime) > SILENCE {
            "The firewall service does not answer".into()
        } else {
            self.status.error.clone()
        }
    }

    /// The minutes until the end of the access.
    fn left(&self, id: &str) -> Option<u64> {
        self.apps.decider(id, &self.config).and_then(|rule| self.config.minutes(rule))
    }

    fn lane(&self, line: &Line) -> Lane {
        let node = &line.node;
        let (id, config) = (&node.id, &self.config);
        let mut lane = Lane { depth: node.depth as i32, heading: line.heading.into(), ..Default::default() };
        if node.is_group() {
            self.fill_group(&mut lane, node);
            return lane;
        }
        let own = self.apps.apps.contains_key(id) && !self.apps.of_tv(id);
        let online = self.apps.verdict(id, config) == Verdict::Allow;
        let tried = !online && self.status.seen.contains(id);
        lane.state = if online { 1 } else { 0 };
        lane.tried = tried;
        let left = self.left(id).filter(|_| online);
        lane.left = left.map(|left| format!(", {left} min left")).unwrap_or_default().into();
        if own && (self.tab == OWN || self.apps.label(id) != *id) {
            let label = self.apps.label(id);
            lane.card = card(&label, self.art.get(id));
            (lane.name, lane.sub) = (label.into(), model::reason(id).unwrap_or(id).into());
        } else {
            let (before, name) = node.id.split_at(node.shared);
            lane.kind = 2;
            (lane.before, lane.name) = (before.into(), name.into());
            lane.sub = self.apps.hint(id).into();
        }
        lane.note = if tried { "Tried to connect" } else { self.apps.note(id, config) }.into();
        if self.tab == TRIED {
            lane.note = "".into();
            if tried && lane.kind == 2 {
                lane.sub = match self.apps.decider(id, config) {
                    Some(PRELOADED) => "Blocked like all TV packages".into(),
                    Some(rule) if rule != id => format!("Blocked by {rule}").into(),
                    Some(_) => "Blocked by its own rule".into(),
                    None => "Blocked, because it has no rule".into(),
                };
            }
        }
        lane
    }

    fn fill_group(&self, lane: &mut Lane, node: &Node) {
        let online = |id: &&String| self.apps.verdict(id, &self.config) == Verdict::Allow;
        let (on, off): (Vec<&String>, Vec<&String>) = node.members.iter().partition(online);
        let names = |ids: &[&String]| match ids.len() {
            1 | 2 => {
                let short: Vec<&str> = ids.iter().map(|id| id.rsplit('.').next().unwrap_or(id)).collect();
                format!(": {}", short.join(", "))
            }
            _ => String::new(),
        };
        let open = node.id != OTHERS && self.apps.verdict(&node.id, &self.config) == Verdict::Allow;
        lane.kind = 1;
        lane.count = node.members.len().to_string().into();
        lane.arrow = if node.open { 2 } else { 1 };
        if node.id == OTHERS {
            lane.name = "No shared name".into();
        } else {
            let (before, name) = node.id.split_at(node.shared);
            (lane.before, lane.name) = (before.into(), name.into());
        }
        (lane.state, lane.sub) = match (on.len(), off.len()) {
            (0, _) => (0, "All blocked".into()),
            (_, 0) => (1, "All online".into()),
            (_, count) if open => (1, format!("{count} blocked{}", names(&off)).into()),
            (count, _) => (2, format!("{count} online{}", names(&on)).into()),
        };
        let tried = off.iter().filter(|id| self.status.seen.contains(**id)).count();
        if tried > 0 && !node.open {
            (lane.important, lane.note) = (true, format!("{tried} tried to connect").into());
        }
    }

    /// What OK does with the selected row, and what a long press does.
    fn action(&self) -> (String, String) {
        let Some(node) = self.current() else { return Default::default() };
        if node.is_group() {
            let all = node.members.len();
            return (
                if node.open { "Close" } else { "Open" }.into(),
                match node.id == OTHERS {
                    true => "Hold OK for the rule of all TV packages".into(),
                    false => format!("Hold OK to decide for all {all}"),
                },
            );
        }
        let online = self.apps.verdict(&node.id, &self.config) == Verdict::Allow;
        let left = self.left(&node.id).filter(|_| online).map(|left| format!("{left} min left. "));
        (if online { "Block it" } else { "Let it through" }.into(), format!("{}Hold OK for more choices", left.unwrap_or_default()))
    }

    /// Brings the window up to date.
    fn show(&mut self) {
        let ui = &self.ui;
        ui.set_jump(std::mem::take(&mut self.jump));
        let mut lanes: Vec<Lane> = self.lines.iter().map(|line| self.lane(line)).collect();
        let mut y = 0;
        for lane in &mut lanes {
            y += if lane.heading.is_empty() { 0 } else { HEADING };
            lane.y = y;
            y += ROW;
        }
        update(&self.rows, lanes);
        let tried = self.stopped().len();
        let counts = [self.apps.own().len(), self.apps.tv().len() + self.services().len(), tried].map(|count| count as i32);
        ui.set_counts(ModelRc::from(counts));
        ui.set_on(self.on());
        ui.set_focus_area(self.focus as i32);
        ui.set_tab(self.tab as i32);
        ui.set_index(self.index as i32);
        ui.set_scroll(self.scroll);
        let (act, hint) = self.action();
        ui.set_act(act.into());
        ui.set_hint(hint.into());
        ui.set_end(y);
        ui.set_end_note(match (self.tab, self.lines.is_empty(), self.status.stopped) {
            (TRIED, true, _) => "No blocked app tried to connect.".into(),
            (TRIED, _, 1) => "1 packet stopped".into(),
            (TRIED, _, count) if count > 0 => format!("{} packets stopped", grouped(count)).into(),
            _ => "".into(),
        });
        ui.set_problem(self.problem().into());
        ui.set_wifi_waits(self.config.wifi_waits);
        ui.set_settings_open(self.settings);
        if let Some(panel) = &self.panel {
            self.show_panel(panel);
        }
        ui.set_panel_open(self.panel.is_some());
    }

    fn show_panel(&self, panel: &Panel) {
        let (ui, config) = (&self.ui, &self.config);
        let short = |id: &str| match id {
            PRELOADED => "All TV packages".to_string(),
            _ if id.ends_with('*') => id.into(),
            _ => id.rsplit(['.', '/']).next().unwrap_or(id).into(),
        };
        let size = |id: &str| match self.apps.covered(id).len() {
            1 if id.starts_with('/') => "1 program".to_string(),
            1 => "1 package".into(),
            count => format!("{count} packages"),
        };
        let scope = &panel.scopes[panel.scope];
        ui.set_rule_name(if scope == PRELOADED { short(scope) } else { scope.clone() }.into());
        let own = |id: &&str| self.apps.decider(id, config).is_some_and(|rule| rule != scope && narrower(rule, scope));
        let exceptions = self.apps.covered(scope).iter().filter(|id| **id != scope.as_str()).filter(|id| own(id)).count();
        ui.set_rule_note(match (scope.ends_with('*') || scope == PRELOADED, exceptions) {
            (false, _) => self.apps.hint(scope).into(),
            (true, 0) => format!("{}, and each new one with this name", size(scope)).into(),
            (true, count) => format!("{}, but {count} of them follow a narrower rule", size(scope)).into(),
        });
        if scope == PRELOADED && exceptions == 0 {
            ui.set_rule_note(size(scope).into());
        }
        let scopes: Vec<Scope> = panel.scopes.iter().map(|id| Scope { name: short(id).into(), size: size(id).into() }).collect();
        ui.set_scopes(ModelRc::from(Rc::new(VecModel::from(scopes))));
        ui.set_scope(panel.scope as i32);
        let choice =
            |choice: &Choice| ChoiceRow { label: choice.text.as_str().into(), note: choice.note.as_str().into(), active: choice.active };
        let choices: Vec<ChoiceRow> = panel.choices.iter().map(choice).collect();
        ui.set_choices(ModelRc::from(Rc::new(VecModel::from(choices))));
        ui.set_choice(panel.index as i32);
        // The program rules have no patterns, so there is nothing to compare.
        let decider = self.apps.decider(&panel.id, config);
        let mut rules: Vec<RuleRow> = Vec::new();
        for id in panel.scopes.iter().filter(|_| panel.scopes.len() > 1) {
            let rule = self.apps.rule(id, config);
            let name = if id == PRELOADED { self.apps.label(id) } else { id.clone() };
            let kind = match rule {
                "Allow" | "Allow for 1 hour" => 1,
                "Block" => 0,
                _ => 2,
            };
            rules.push(RuleRow { name: name.into(), rule: rule.into(), kind, wins: decider == Some(id) });
        }
        ui.set_rules(ModelRc::from(Rc::new(VecModel::from(rules))));
        ui.set_rules_title(format!("What decides for {} now", short(&panel.id)).into());
    }
}

/// If a rule covers fewer packages than the pattern.
fn narrower(rule: &str, pattern: &str) -> bool {
    rule != PRELOADED && (pattern == PRELOADED || rule.len() > pattern.len())
}

/// The top of a row with its title, and its end.
fn extent(lines: &[Line], index: usize) -> (i32, i32) {
    let height = |line: &Line| ROW + if line.heading.is_empty() { 0 } else { HEADING };
    let top = lines[..index.min(lines.len())].iter().map(height).sum();
    (top, top + lines.get(index).map_or(0, height))
}

/// A number with a space between each three digits.
fn grouped(number: u64) -> String {
    let digits = number.to_string();
    let mut out = String::new();
    for (i, digit) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(' ');
        }
        out.push(digit);
    }
    out
}

/// Changes only the rows that differ, so Slint keeps the elements and their animations.
fn update<T: Clone + PartialEq + 'static>(model: &VecModel<T>, items: Vec<T>) {
    let old = model.row_count();
    for i in (items.len()..old).rev() {
        model.remove(i);
    }
    for (i, item) in items.into_iter().enumerate() {
        if i >= old {
            model.push(item);
        } else if model.row_data(i).as_ref() != Some(&item) {
            model.set_row_data(i, item);
        }
    }
}

fn read_status(folder: &Path) -> Status {
    files::read(&folder.join(status::FILE)).map(|text| Status::parse(&text)).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_title_belongs_to_the_row_below_it() {
        let line = |heading| Line { node: Node::leaf("a", 0, 0), heading };
        let lines = [line("Packages"), line(""), line("Programs")];
        assert_eq!(extent(&lines, 0), (0, HEADING + ROW));
        assert_eq!(extent(&lines, 1), (HEADING + ROW, HEADING + 2 * ROW));
        assert_eq!(extent(&lines, 2), (HEADING + 2 * ROW, 2 * HEADING + 3 * ROW));
        assert_eq!(extent(&[], 0), (0, 0));
    }

    #[test]
    fn a_large_number_has_groups() {
        assert_eq!([0, 999, 1284, 1234567].map(grouped), ["0", "999", "1 284", "1 234 567"]);
    }
}
