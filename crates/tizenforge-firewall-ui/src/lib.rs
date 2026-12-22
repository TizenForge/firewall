//! The screen that shows the state of the firewall and writes the choices of the user.
use card::Art;
use model::Apps;
use screen::{Key, Screen};
use slint::platform::Key as SlintKey;
use slint::{ComponentHandle, Timer, TimerMode};
use std::cell::RefCell;
use std::error::Error;
use std::time::Duration;
use tizenforge_app::{Application, Event};
use tizenforge_firewall_core::question;

mod ask;
mod card;
mod controls;
mod icon;
mod model;
mod screen;
mod tree;

slint::include_modules!();
tizenforge_app::app_main!(main);

const FONTS: [&str; 2] = ["LexendDeca-Regular.ttf", "LexendDeca-SemiBold.ttf"];

thread_local! {
    static SCREEN: RefCell<Option<Screen>> = const { RefCell::new(None) };
}

/// Runs `f` with the screen on the thread of the event loop.
fn with(f: impl FnOnce(&mut Screen)) {
    SCREEN.with_borrow_mut(|screen| {
        if let Some(screen) = screen {
            f(screen);
        }
    });
}

fn key(text: &str) -> Option<Key> {
    let mut chars = text.chars();
    let (Some(c), None) = (chars.next(), chars.next()) else { return None };
    [
        (SlintKey::UpArrow, Key::Up),
        (SlintKey::DownArrow, Key::Down),
        (SlintKey::LeftArrow, Key::Left),
        (SlintKey::RightArrow, Key::Right),
        (SlintKey::Return, Key::Ok),
        (SlintKey::Escape, Key::Back),
    ]
    .into_iter()
    .find_map(|(k, key)| (char::from(k) == c).then_some(key))
}

fn logo() -> slint::Image {
    let icon = icon::decode(include_bytes!("../../../icon.png"), (352, 352));
    icon.map(|icon| slint::Image::from_rgba8(icon.pixels)).unwrap_or_default()
}

fn main(app: &Application) -> Result<(), Box<dyn Error>> {
    let directories = app.directory_info();
    let fonts = FONTS.map(|name| directories.resource.join("fonts").join(name).display().to_string());
    // SAFETY: no other thread of this process reads or writes the environment yet.
    unsafe { std::env::set_var("SLINT_FONT_PATH", fonts.join(":")) };
    let folder = directories.data;
    if app.application_id().ends_with(question::APP) {
        return ask::run(app, folder);
    }
    tizenforge_slint::init(app)?;
    let ui = AppWindow::new()?;
    ui.set_logo(logo());
    ui.on_key(|text, repeat| {
        if let Some(key) = key(&text) {
            with(|screen| screen.key_down(key, repeat));
        }
    });
    ui.on_key_up(|text| {
        if let Some(key) = key(&text) {
            with(|screen| screen.key_up(key));
        }
    });
    let screen = Screen::new(ui.clone_strong(), folder, Apps::load(app.package_id()));
    icon::load_all(screen.icon_paths(), |id, logo| {
        slint::invoke_from_event_loop(move || with(|screen| screen.set_art(id, Art::new(logo)))).is_ok()
    });
    SCREEN.set(Some(screen));
    tizenforge_slint::on_app_event(|event| {
        if matches!(event, Event::Pause) {
            with(Screen::pause);
        }
    });
    let timer = Timer::default();
    timer.start(TimerMode::Repeated, Duration::from_secs(1), || with(Screen::refresh));
    ui.run()?;
    SCREEN.set(None);
    Ok(())
}
