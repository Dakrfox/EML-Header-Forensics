use eframe::egui;
use egui_extras::{Column, TableBuilder};

use super::app::Action;
use super::state::{State, allows_rows};
use super::theme;
use crate::model::{Cell, Table};

const MIN_HEIGHT: f32 = 24.0;
const MAX_HEIGHT: f32 = 160.0;
const REMOVE_WIDTH: f32 = 60.0;

pub fn show(ui: &mut egui::Ui, state: &mut State, action: &mut Option<Action>) {
    let (sheet, generation) = (state.sheet, state.generation);
    let Some(table) = state.report.as_mut().and_then(|i| i.tables.get_mut(sheet)) else {
        ui.label("The report has no sheets.");
        return;
    };
    if table.rows.is_empty() {
        explain_empty(ui, table);
    }
    egui::ScrollArea::horizontal()
        .id_salt(("horizontal", sheet))
        .auto_shrink(false)
        .show(ui, |ui| {
            draw(ui, table, (sheet, generation), action);
        });
}

fn explain_empty(ui: &mut egui::Ui, table: &Table) {
    ui.label(format!(
        "The sheet “{}” has no rows: no data for it was found in this email. \
         You can fill it in by hand with “Add row”.",
        table.name
    ));
    ui.add_space(6.0);
}

fn draw(
    ui: &mut egui::Ui,
    table: &mut Table,
    (sheet, generation): (usize, u64),
    action: &mut Option<Action>,
) {
    let removable = allows_rows(table) && !table.rows.is_empty();
    let n = table.columns.len();
    let width = (ui.available_width() / n.max(1) as f32 - 20.0).clamp(160.0, 420.0);

    let mut builder = TableBuilder::new(ui)
        .id_salt(("sheet", sheet))
        .striped(true)
        .auto_shrink(false)
        .max_scroll_height(f32::INFINITY);
    if removable {
        builder = builder.column(Column::exact(REMOVE_WIDTH));
    }
    let column = Column::initial(width)
        .at_least(80.0)
        .clip(true)
        .resizable(true);
    let Table { columns, rows, .. } = table;

    builder
        .columns(column, n)
        .header(MIN_HEIGHT, |mut header| {
            if removable {
                header.col(|_| {});
            }
            for name in columns.iter() {
                header.col(|ui| {
                    ui.strong(name);
                });
            }
        })
        .body(|mut body| {
            let first = usize::from(removable);
            let widths = body.widths()[first..].to_vec();
            let heights: Vec<f32> = rows
                .iter()
                .map(|f| row_height(body.ui_mut(), f, &widths))
                .collect();
            body.heterogeneous_rows(heights.iter().copied(), |mut line| {
                let i = line.index();
                let height = heights.get(i).copied().unwrap_or(MIN_HEIGHT);
                if removable {
                    line.col(|ui| {
                        if ui.button("Remove").clicked() {
                            *action = Some(Action::RequestRemove(i));
                        }
                    });
                }
                let Some(row) = rows.get_mut(i) else { return };
                for (j, cell) in row.iter_mut().enumerate() {
                    line.col(|ui| {
                        ui.push_id((generation, i, j), |ui| {
                            if show_cell(ui, cell, height) {
                                *action = Some(Action::Edited);
                            }
                        });
                    });
                }
            });
        });
}

fn row_height(ui: &egui::Ui, row: &[Cell], widths: &[f32]) -> f32 {
    let font = egui::TextStyle::Body.resolve(ui.style());
    row.iter()
        .zip(widths)
        .map(|(cell, width)| {
            let sample: String = cell.value.chars().take(2000).collect();
            let text = ui.painter().layout(
                sample,
                font.clone(),
                egui::Color32::PLACEHOLDER,
                (width - 10.0).max(20.0),
            );
            text.size().y + 8.0
        })
        .fold(MIN_HEIGHT, f32::max)
        .min(MAX_HEIGHT)
}

fn show_cell(ui: &mut egui::Ui, cell: &mut Cell, height: f32) -> bool {
    if height < MAX_HEIGHT {
        return content(ui, cell);
    }
    egui::ScrollArea::vertical()
        .max_height(height)
        .show(ui, |ui| content(ui, cell))
        .inner
}

fn content(ui: &mut egui::Ui, cell: &mut Cell) -> bool {
    let background = theme::background(cell.origin, ui.visuals().dark_mode);
    let Some(background) = background.filter(|_| cell.editable()) else {
        ui.add(egui::Label::new(&cell.value).wrap());
        return false;
    };
    ui.add(
        egui::TextEdit::multiline(&mut cell.value)
            .desired_rows(1)
            .desired_width(f32::INFINITY)
            .background_color(background),
    )
    .changed()
}
