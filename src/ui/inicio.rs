use eframe::egui;

use super::app::Accion;

pub fn mostrar(ui: &mut egui::Ui, arrastrando: bool, accion: &mut Option<Accion>) {
    let trazo = if arrastrando {
        ui.visuals().selection.stroke
    } else {
        ui.visuals().widgets.noninteractive.bg_stroke
    };
    egui::Frame::new()
        .stroke(egui::Stroke::new(2.0, trazo.color))
        .corner_radius(10)
        .inner_margin(24)
        .show(ui, |ui| {
            ui.set_min_size(ui.available_size());
            ui.vertical_centered(|ui| {
                ui.add_space((ui.available_height() / 2.0 - 90.0).max(0.0));
                ui.heading("Analiza los encabezados de un correo");
                ui.add_space(10.0);
                ui.label(if arrastrando {
                    "Suelta el archivo para analizarlo"
                } else {
                    "Arrastra aquí un archivo .eml"
                });
                ui.add_space(10.0);
                if ui.button("Abrir .eml").clicked() {
                    *accion = Some(Accion::PedirAbrir);
                }
                ui.add_space(20.0);
                ui.label("El correo se procesa solo en este equipo: no se envía ni se guarda.");
            });
        });
}

pub fn analizando(ui: &mut egui::Ui) {
    ui.vertical_centered(|ui| {
        ui.add_space((ui.available_height() / 2.0 - 40.0).max(0.0));
        ui.spinner();
        ui.add_space(10.0);
        ui.label("Analizando el correo...");
    });
}
