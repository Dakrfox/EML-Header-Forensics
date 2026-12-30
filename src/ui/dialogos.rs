use std::path::PathBuf;

use eframe::egui;

use crate::{exportar::nombre_seguro, modelo::Informe};

pub fn elegir_correo(marco: &eframe::Frame) -> Option<PathBuf> {
    rfd::FileDialog::new()
        .set_parent(marco)
        .add_filter("Correo (.eml)", &["eml"])
        .add_filter("Todos los archivos", &["*"])
        .pick_file()
}

pub fn elegir_carpeta(marco: &eframe::Frame) -> Option<PathBuf> {
    rfd::FileDialog::new().set_parent(marco).pick_folder()
}

pub fn elegir_json(marco: &eframe::Frame, informe: &Informe) -> Option<PathBuf> {
    let base = std::path::Path::new(&informe.archivo)
        .file_stem()
        .map(|s| nombre_seguro(&s.to_string_lossy()))
        .unwrap_or_else(|| "informe".to_owned());
    rfd::FileDialog::new()
        .set_parent(marco)
        .add_filter("JSON", &["json"])
        .set_file_name(format!("{base}.json"))
        .save_file()
}

pub fn confirmar(ctx: &egui::Context, pregunta: &str, aceptar: &str) -> Option<bool> {
    let mut respuesta = None;
    let ventana = egui::Modal::new(egui::Id::unique("confirmar")).show(ctx, |ui| {
        ui.set_max_width(360.0);
        ui.label(pregunta);
        ui.add_space(12.0);
        ui.horizontal(|ui| {
            if ui.button(aceptar).clicked() {
                respuesta = Some(true);
            }
            if ui.button("Cancelar").clicked() {
                respuesta = Some(false);
            }
        });
    });
    if respuesta.is_none() && ventana.should_close() {
        respuesta = Some(false);
    }
    respuesta
}
