use eframe::egui::{self, Color32, Theme};

use crate::model::Origin;

pub fn setup(ctx: &egui::Context) {
    ctx.style_mut_of(Theme::Dark, |style| {
        style.visuals.override_text_color = Some(Color32::from_gray(230));
    });
    ctx.style_mut_of(Theme::Light, |style| {
        style.visuals.override_text_color = Some(Color32::from_gray(20));
    });
}

pub fn background(origin: Origin, dark: bool) -> Option<Color32> {
    let (light, night) = match origin {
        Origin::Fixed => return None,
        Origin::Auto => ((218, 234, 253), (28, 52, 82)),
        Origin::Suggested => ((255, 236, 179), (84, 64, 14)),
        Origin::Online => ((237, 223, 250), (66, 42, 84)),
        Origin::Analyst => ((217, 243, 224), (26, 68, 44)),
    };
    let (r, g, b) = if dark { night } else { light };
    Some(Color32::from_rgb(r, g, b))
}

pub fn error_color(dark: bool) -> Color32 {
    if dark {
        Color32::from_rgb(255, 140, 130)
    } else {
        Color32::from_rgb(165, 20, 20)
    }
}
