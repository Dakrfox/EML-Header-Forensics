use eframe::egui::{self, ThemePreference};

use super::app::Accion;
use super::estado::{Estado, permite_filas};
use super::tema;
use crate::modelo::Origen;

const LEYENDA: [(Origen, &str); 4] = [
    (Origen::Auto, "extraído"),
    (Origen::Sugerido, "sugerido (confirmar)"),
    (Origen::Online, "requiere consulta en línea"),
    (Origen::Analista, "lo decides tú"),
];

pub fn superior(ui: &mut egui::Ui, estado: &Estado, accion: &mut Option<Accion>) {
    ui.horizontal_wrapped(|ui| {
        if ui.button("Abrir .eml").clicked() {
            *accion = Some(Accion::PedirAbrir);
        }
        let hay_informe = estado.informe.is_some();
        ui.add_enabled_ui(hay_informe, |ui| {
            if ui.button("Exportar CSV").clicked() {
                *accion = Some(Accion::ExportarCsv);
            }
            if ui.button("Exportar JSON").clicked() {
                *accion = Some(Accion::ExportarJson);
            }
        });
        ui.separator();
        selector_tema(ui);
    });
    if let Some(informe) = &estado.informe {
        let marca = if estado.sin_exportar {
            " (cambios sin exportar)"
        } else {
            ""
        };
        ui.label(format!("{}{marca}", informe.archivo));
        leyenda(ui);
    }
}

fn selector_tema(ui: &mut egui::Ui) {
    let mut preferencia = ui.ctx().options(|o| o.theme_preference);
    ui.label("Tema:");
    ui.selectable_value(&mut preferencia, ThemePreference::System, "Sistema");
    ui.selectable_value(&mut preferencia, ThemePreference::Light, "Claro");
    ui.selectable_value(&mut preferencia, ThemePreference::Dark, "Oscuro");
    ui.ctx().set_theme(preferencia);
}

fn leyenda(ui: &mut egui::Ui) {
    let oscuro = ui.visuals().dark_mode;
    ui.horizontal_wrapped(|ui| {
        for (origen, texto) in LEYENDA {
            if let Some(color) = tema::fondo(origen, oscuro) {
                egui::Frame::new()
                    .fill(color)
                    .inner_margin(4)
                    .corner_radius(3)
                    .show(ui, |ui| ui.label(texto));
            }
        }
    });
}

pub fn pestanas(ui: &mut egui::Ui, estado: &Estado, accion: &mut Option<Accion>) {
    let Some(informe) = &estado.informe else {
        return;
    };
    egui::ScrollArea::horizontal().show(ui, |ui| {
        ui.horizontal(|ui| {
            for (i, tabla) in informe.tablas.iter().enumerate() {
                if ui
                    .selectable_label(i == estado.hoja, &tabla.nombre)
                    .clicked()
                {
                    *accion = Some(Accion::IrAHoja(i));
                }
            }
        });
    });
    let tabla = informe.tablas.get(estado.hoja);
    if tabla.is_some_and(permite_filas) && ui.button("Agregar fila").clicked() {
        *accion = Some(Accion::AgregarFila);
    }
}
