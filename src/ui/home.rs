use eframe::egui;

use super::app::Action;

pub fn show(ui: &mut egui::Ui, dragging: bool, action: &mut Option<Action>) {
    let stroke = if dragging {
        ui.visuals().selection.stroke
    } else {
        ui.visuals().widgets.noninteractive.bg_stroke
    };
    egui::Frame::new()
        .stroke(egui::Stroke::new(2.0, stroke.color))
        .corner_radius(10)
        .inner_margin(24)
        .show(ui, |ui| {
            ui.set_min_size(ui.available_size());
            ui.vertical_centered(|ui| {
                ui.add_space((ui.available_height() / 2.0 - 90.0).max(0.0));
                ui.heading("Analyze the headers of an email");
                ui.add_space(10.0);
                ui.label(if dragging {
                    "Drop the file to analyze it"
                } else {
                    "Drag an .eml file here"
                });
                ui.add_space(10.0);
                if ui.button("Open .eml").clicked() {
                    *action = Some(Action::RequestOpen);
                }
                ui.add_space(20.0);
                ui.label("The email is processed only on this computer: it is not sent or saved.");
                ui.label("The network is used only if you ask for a CNAME lookup and confirm it.");
            });
        });
}

pub fn busy(ui: &mut egui::Ui, message: &str) {
    ui.vertical_centered(|ui| {
        ui.add_space((ui.available_height() / 2.0 - 40.0).max(0.0));
        ui.spinner();
        ui.add_space(10.0);
        ui.label(message);
    });
}
