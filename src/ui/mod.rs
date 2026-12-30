mod app;
mod dialogs;
mod home;
mod state;
mod table;
mod theme;
mod toolbar;

#[cfg(test)]
mod tests;

pub fn start() -> eframe::Result {
    let options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_inner_size([1100.0, 700.0])
            .with_min_inner_size([640.0, 420.0])
            .with_drag_and_drop(true),
        ..Default::default()
    };
    eframe::run_native(
        "EML Header Forensics",
        options,
        Box::new(|cc| {
            theme::setup(&cc.egui_ctx);
            Ok(Box::new(app::App::default()))
        }),
    )
}
