//! Renders the screens of the firewall on the desktop. The real controller and the real interface run with fixture apps,
//! and each scene of a scene file gives one PNG file.
// The preview has no TV, so some functions of the screen have no caller here.
#![allow(dead_code)]

slint::include_modules!();

#[path = "../../crates/tizenforge-firewall-ui/src/icon.rs"]
mod icon;
#[path = "../../crates/tizenforge-firewall-ui/src/model.rs"]
mod model;
#[path = "../../crates/tizenforge-firewall-ui/src/screen.rs"]
mod screen;
#[path = "../../crates/tizenforge-firewall-ui/src/tree.rs"]
mod tree;
#[path = "../../crates/tizenforge-firewall-ui/src/card.rs"]
mod card;

mod controls {
    pub fn play(_: tizenforge_system::UiSound) {}
}

use model::{App, Apps};
use screen::{Key, LONG_PRESS, Screen};
use slint::{ComponentHandle, Timer, TimerMode};
use std::cell::RefCell;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use tizenforge_firewall_core::status::{self, Status};
use tizenforge_firewall_core::{config, files};

/// The rules of most scenes: some apps have access.
const RULES: &str = "allow io.github.tizenforge.*\nallow org.jellyfin.androidtv\nallow com.limelight\nallow org.schabi.newpipe\n\
allow org.smarttube.stable\nallow com.samsung.tv.cobalt\nblock org.fdroid.fdroid\nblock com.samsung.*\nblock org.tizen.*\n\
block preloaded\nprogram /usr/sbin/connmand\nprogram /usr/sbin/vd-net-config\nprogram /usr/bin/sc_init_instance\nprogram /usr/sbin/sdbd";

thread_local! {
    static SCREEN: RefCell<Option<Screen>> = const { RefCell::new(None) };
}

fn with(f: impl FnOnce(&mut Screen)) {
    SCREEN.with_borrow_mut(|screen| {
        if let Some(screen) = screen {
            f(screen);
        }
    });
}

/// The lines of `apps.txt`: the package ID, the label, the icon file or `-`, and `tv` for a firmware app.
fn apps(root: &Path, extra: bool) -> Apps {
    let text = std::fs::read_to_string(root.join("apps.txt")).unwrap();
    let mut apps = Apps::default();
    for line in text.lines() {
        let fields: Vec<&str> = line.split('\t').collect();
        let [id, label, icon, kind] = fields[..] else { panic!("the line needs four parts: {line}") };
        let icon = if icon == "-" { PathBuf::new() } else { root.join(icon) };
        apps.apps.insert(id.into(), App { label: label.into(), icon, preloaded: kind == "tv", visible: kind != "service" });
    }
    for i in (1..=20).filter(|_| extra) {
        let app = |label, preloaded| App { label, icon: PathBuf::new(), preloaded, visible: true };
        apps.apps.insert(format!("org.channels.extra{i}"), app(format!("Channel {i:02}"), false));
        apps.apps.insert(format!("com.samsung.tv.part{i}"), app(format!("Part {i:02}"), true));
    }
    apps
}

struct Scene {
    name: String,
    settings: Vec<String>,
    keys: Vec<String>,
}

impl Scene {
    fn start(&self, root: &Path, out: &Path) -> AppWindow {
        let scene = self;
        let has = |name: &str| scene.settings.iter().any(|line| line == name);
        let apps = apps(root, has("extra"));
        let data = out.join(".data").join(&scene.name);
        let _ = std::fs::remove_dir_all(&data);
        std::fs::create_dir_all(&data).unwrap();
        let lines = scene.settings.iter().filter(|line| !["extra", "silent"].contains(&line.as_str()));
        let conf: String = lines.map(|line| if line == "allow RULES" { format!("{RULES}\n") } else { format!("{line}\n") }).collect();
        if !conf.is_empty() {
            files::replace(&data, config::FILE, &conf, true).unwrap();
        }
        let uptime = if has("silent") { 0 } else { status::uptime() + 5 };
        let status = Status { active: "on".into(), stopped: 1284, uptime, seen: ["com.samsung.tv.aria-engine".into(), "org.tizen.ep-dataservice-app".into(), "cm.aptoidetv.pt".into(), "com.aurora.store".into()].into(), ..Status::default() };
        files::replace(&data, status::FILE, &status.text(), true).unwrap();
        let ui = AppWindow::new().unwrap();
        let logo = icon::decode(include_bytes!("../../icon.png"), (352, 352)).unwrap();
        ui.set_logo(slint::Image::from_rgba8(logo.pixels));
        let mut screen = Screen::new(ui.clone_strong(), data, Ok(apps));
        for (id, path) in screen.icon_paths() {
            if let Ok(icon) = icon::load(&path) {
                screen.set_art(id, card::Art::new(icon::logo(icon)));
            }
        }
        SCREEN.set(Some(screen));
        ui.show().unwrap();
        ui
    }
}

struct Run {
    scenes: Vec<Scene>,
    root: PathBuf,
    out: PathBuf,
    scene: usize,
    step: usize,
    shown: Option<AppWindow>,
    wait: Instant,
    held: bool,
}

impl Run {
    /// Does one step when the time of the step before it has passed.
    fn tick(&mut self) {
        if Instant::now() < self.wait {
            return;
        }
        let pause = |ms| Instant::now() + Duration::from_millis(ms);
        let Some(scene) = self.scenes.get(self.scene) else {
            slint::quit_event_loop().unwrap();
            return;
        };
        let Some(shown) = &self.shown else {
            self.shown = Some(scene.start(&self.root, &self.out));
            self.step = 0;
            self.wait = pause(500);
            return;
        };
        if std::mem::take(&mut self.held) {
            with(|screen| screen.key_up(Key::Ok));
            self.wait = pause(300);
            return;
        }
        let step = self.step;
        self.step += 1;
        if let Some(name) = scene.keys.get(step) {
            self.wait = pause(60);
            let key = match name.as_str() {
                "up" => Key::Up,
                "down" => Key::Down,
                "left" => Key::Left,
                "right" => Key::Right,
                "ok" | "hold" => Key::Ok,
                "back" => Key::Back,
                _ => panic!("the key {name} is unknown"),
            };
            with(|screen| screen.key_down(key, false));
            if name == "hold" {
                self.held = true;
                self.wait = pause(LONG_PRESS.as_millis() as u64 + 150);
            } else {
                with(|screen| screen.key_up(key));
            }
        } else if step == scene.keys.len() {
            // Wait for the animations.
            self.wait = pause(500);
        } else {
            let file = self.out.join(format!("{}.png", scene.name));
            let picture = shown.window().take_snapshot().unwrap();
            image::save_buffer(&file, picture.as_bytes(), picture.width(), picture.height(), image::ColorType::Rgba8).unwrap();
            println!("{}", file.display());
            shown.window().hide().unwrap();
            SCREEN.set(None);
            self.shown = None;
            self.scene += 1;
        }
    }
}

fn main() {
    let arguments: Vec<String> = std::env::args().collect();
    let [_, fixtures, scenes, out, only @ ..] = &arguments[..] else {
        eprintln!("use: firewall-preview <fixtures> <scene file> <out folder> [scene name...]");
        std::process::exit(2);
    };
    let words = |text: &str, split: fn(char) -> bool| -> Vec<String> {
        text.split(split).map(|word| word.trim().to_string()).filter(|word| !word.is_empty()).collect()
    };
    let scenes: Vec<Scene> = std::fs::read_to_string(scenes)
        .unwrap()
        .lines()
        .filter(|line| !line.starts_with('#') && !line.trim().is_empty())
        .map(|line| {
            let parts: Vec<&str> = line.split('|').map(str::trim).collect();
            let [name, settings, keys] = parts[..] else { panic!("the scene line needs three parts: {line}") };
            Scene { name: name.into(), settings: words(settings, |c| c == ';'), keys: words(keys, char::is_whitespace) }
        })
        .filter(|scene| only.is_empty() || only.contains(&scene.name))
        .collect();
    std::fs::create_dir_all(out).unwrap();
    let run = RefCell::new(Run {
        scenes,
        root: PathBuf::from(fixtures),
        out: PathBuf::from(out),
        scene: 0,
        step: 0,
        shown: None,
        wait: Instant::now(),
        held: false,
    });
    let timer = Timer::default();
    timer.start(TimerMode::Repeated, Duration::from_millis(20), move || run.borrow_mut().tick());
    slint::run_event_loop_until_quit().unwrap();
}
