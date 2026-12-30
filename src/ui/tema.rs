use eframe::egui::{self, Color32, Theme};

use crate::modelo::Origen;

pub fn preparar(ctx: &egui::Context) {
    ctx.style_mut_of(Theme::Dark, |estilo| {
        estilo.visuals.override_text_color = Some(Color32::from_gray(230));
    });
    ctx.style_mut_of(Theme::Light, |estilo| {
        estilo.visuals.override_text_color = Some(Color32::from_gray(20));
    });
}

pub fn fondo(origen: Origen, oscuro: bool) -> Option<Color32> {
    let (claro, noche) = match origen {
        Origen::Fijo => return None,
        Origen::Auto => ((218, 234, 253), (28, 52, 82)),
        Origen::Sugerido => ((255, 236, 179), (84, 64, 14)),
        Origen::Online => ((237, 223, 250), (66, 42, 84)),
        Origen::Analista => ((217, 243, 224), (26, 68, 44)),
    };
    let (r, g, b) = if oscuro { noche } else { claro };
    Some(Color32::from_rgb(r, g, b))
}

pub fn color_error(oscuro: bool) -> Color32 {
    if oscuro {
        Color32::from_rgb(255, 140, 130)
    } else {
        Color32::from_rgb(165, 20, 20)
    }
}
