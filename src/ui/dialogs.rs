use std::path::PathBuf;

use eframe::egui;

use crate::{
    analysis::{MAX_HOSTS, Targets},
    export::safe_name,
    model::Report,
};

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
    modal(ctx, accept, |ui| {
        ui.label(question);
    })
}

pub fn confirm_lookup(ctx: &egui::Context, targets: &Targets, accept: &str) -> Option<bool> {
    modal(ctx, accept, |ui| {
        ui.label(format!(
            "Look up CNAME records for {} host(s), and for the names they point to, \
             using this system's DNS servers?",
            targets.hosts.len()
        ));
        ui.label("Whoever controls the DNS of these domains may notice the lookup.");
        if targets.skipped > 0 {
            ui.label(format!(
                "Skipped: {} host(s) that contain the recipient's address.",
                targets.skipped
            ));
        }
        if targets.dropped > 0 {
            ui.label(format!(
                "Left out: {} host(s). At most {MAX_HOSTS} are queried.",
                targets.dropped
            ));
        }
        ui.add_space(6.0);
        egui::ScrollArea::vertical()
            .max_height(200.0)
            .show(ui, |ui| {
                for host in &targets.hosts {
                    ui.monospace(targets.show(host));
                }
            });
    })
}

fn modal(ctx: &egui::Context, accept: &str, body: impl FnOnce(&mut egui::Ui)) -> Option<bool> {
    let mut answer = None;
    let window = egui::Modal::new(egui::Id::unique("confirm")).show(ctx, |ui| {
        ui.set_max_width(360.0);
        body(ui);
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
