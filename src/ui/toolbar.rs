use eframe::egui::{self, ThemePreference};

use super::app::Action;
use super::state::{State, allows_rows};
use super::theme;
use crate::model::Origin;

const LEGEND: [(Origin, &str); 4] = [
    (Origin::Auto, "extracted"),
    (Origin::Suggested, "suggested (confirm)"),
    (Origin::Online, "needs an online lookup"),
    (Origin::Analyst, "you decide"),
];

pub fn top(ui: &mut egui::Ui, state: &State, action: &mut Option<Action>) {
    ui.horizontal_wrapped(|ui| {
        if ui.button("Open .eml").clicked() {
            *action = Some(Action::RequestOpen);
        }
        let has_report = state.report.is_some();
        ui.add_enabled_ui(has_report, |ui| {
            if ui.button("Export CSV").clicked() {
                *action = Some(Action::ExportCsv);
            }
            if ui.button("Export JSON").clicked() {
                *action = Some(Action::ExportJson);
            }
        });
        ui.separator();
        theme_selector(ui);
    });
    if let Some(report) = &state.report {
        let mark = if state.unexported {
            " (unexported changes)"
        } else {
            ""
        };
        ui.label(format!("{}{mark}", report.file));
        legend(ui);
    }
}

fn theme_selector(ui: &mut egui::Ui) {
    let mut preference = ui.ctx().options(|o| o.theme_preference);
    ui.label("Theme:");
    ui.selectable_value(&mut preference, ThemePreference::System, "System");
    ui.selectable_value(&mut preference, ThemePreference::Light, "Light");
    ui.selectable_value(&mut preference, ThemePreference::Dark, "Dark");
    ui.ctx().set_theme(preference);
}

fn legend(ui: &mut egui::Ui) {
    let dark = ui.visuals().dark_mode;
    ui.horizontal_wrapped(|ui| {
        for (origin, text) in LEGEND {
            if let Some(color) = theme::background(origin, dark) {
                egui::Frame::new()
                    .fill(color)
                    .inner_margin(4)
                    .corner_radius(3)
                    .show(ui, |ui| ui.label(text));
            }
        }
    });
}

pub fn tabs(ui: &mut egui::Ui, state: &State, action: &mut Option<Action>) {
    let Some(report) = &state.report else {
        return;
    };
    egui::ScrollArea::horizontal().show(ui, |ui| {
        ui.horizontal(|ui| {
            for (i, table) in report.tables.iter().enumerate() {
                if ui.selectable_label(i == state.sheet, &table.name).clicked() {
                    *action = Some(Action::GoToSheet(i));
                }
            }
        });
    });
    let table = report.tables.get(state.sheet);
    if table.is_some_and(allows_rows) && ui.button("Add row").clicked() {
        *action = Some(Action::AddRow);
    }
}
