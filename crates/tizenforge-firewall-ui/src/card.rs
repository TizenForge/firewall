//! The icon of an app.
use crate::AppCard;
use crate::icon::{Logo, letter};
use slint::{Color, Image};

#[derive(Clone)]
pub struct Art {
    image: Image,
    face: Color,
    whole: bool,
}

impl Art {
    pub fn new(logo: Logo) -> Art {
        Art { image: Image::from_rgba8(logo.icon.pixels), face: logo.face, whole: logo.whole }
    }
}

pub fn card(label: &str, art: Option<&Art>) -> AppCard {
    let (face, letter) = letter(label);
    AppCard {
        label: label.into(),
        letter: letter.into(),
        icon: art.map(|art| art.image.clone()).unwrap_or_default(),
        has_icon: art.is_some(),
        face: art.map_or(face, |art| art.face),
        whole: art.is_some_and(|art| art.whole),
    }
}
