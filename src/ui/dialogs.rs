use std::path::PathBuf;

use eframe::egui;

use crate::{export::safe_name, model::Report};

pub fn pick_email(frame: &eframe::Frame) -> Option<PathBuf> {
    rfd::FileDialog::new()
        .set_parent(frame)
        .add_filter("Email (.eml)", &["eml"])
        .add_filter("All files", &["*"])
        .pick_file()
}

pub fn pick_folder(frame: &eframe::Frame) -> Option<PathBuf> {
    rfd::FileDialog::new().set_parent(frame).pick_folder()
}

pub fn pick_json(frame: &eframe::Frame, report: &Report) -> Option<PathBuf> {
    let base = std::path::Path::new(&report.file)
        .file_stem()
        .map(|s| safe_name(&s.to_string_lossy()))
        .unwrap_or_else(|| "report".to_owned());
    rfd::FileDialog::new()
        .set_parent(frame)
        .add_filter("JSON", &["json"])
        .set_file_name(format!("{base}.json"))
        .save_file()
}

pub fn confirm(ctx: &egui::Context, question: &str, accept: &str) -> Option<bool> {
    let mut answer = None;
    let window = egui::Modal::new(egui::Id::unique("confirm")).show(ctx, |ui| {
        ui.set_max_width(360.0);
        ui.label(question);
        ui.add_space(12.0);
        ui.horizontal(|ui| {
            if ui.button(accept).clicked() {
                answer = Some(true);
            }
            if ui.button("Cancel").clicked() {
                answer = Some(false);
            }
        });
    });
    if answer.is_none() && window.should_close() {
        answer = Some(false);
    }
    answer
}
