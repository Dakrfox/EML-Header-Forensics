mod app;
mod barra;
mod dialogos;
mod estado;
mod inicio;
mod tabla;
mod tema;

#[cfg(test)]
mod pruebas;

pub fn iniciar() -> eframe::Result {
    let opciones = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_inner_size([1100.0, 700.0])
            .with_min_inner_size([640.0, 420.0])
            .with_drag_and_drop(true),
        ..Default::default()
    };
    eframe::run_native(
        "EML Header Forensics",
        opciones,
        Box::new(|cc| {
            tema::preparar(&cc.egui_ctx);
            Ok(Box::new(app::App::default()))
        }),
    )
}
