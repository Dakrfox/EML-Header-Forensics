use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, TryRecvError, channel};
use std::time::Duration;

use eframe::egui::{self, ViewportCommand};

use super::state::{State, read_email};
use super::{dialogs, home, table, theme, toolbar};
use crate::{analysis, export, model::Report};

pub enum Action {
    RequestOpen,
    ExportCsv,
    ExportJson,
    GoToSheet(usize),
    AddRow,
    RequestRemove(usize),
    Edited,
}

pub enum Question {
    Open(PathBuf),
    Close,
    Remove(usize),
}

pub struct Notice {
    pub text: String,
    pub is_error: bool,
}

#[derive(Default)]
pub struct App {
    pub state: State,
    pub question: Option<Question>,
    pub notice: Option<Notice>,
    close_confirmed: bool,
    analyzing: Option<Receiver<Result<Report, String>>>,
}

fn analyze_file(path: &Path) -> Result<Report, String> {
    let (name, bytes) = read_email(path)?;
    analysis::analyze(&name, &bytes).map_err(|e| e.to_string())
}

impl App {
    pub fn request_open(&mut self, path: PathBuf) {
        if self.busy() {
            return;
        }
        if self.state.unexported {
            self.question = Some(Question::Open(path));
        } else {
            self.open(path);
        }
    }

    pub fn busy(&self) -> bool {
        self.analyzing.is_some()
    }

    fn open(&mut self, path: PathBuf) {
        let (sender, receiver) = channel();
        std::thread::spawn(move || {
            let _ = sender.send(analyze_file(&path));
        });
        self.analyzing = Some(receiver);
        self.notice = None;
    }

    pub fn poll_analysis(&mut self) {
        let Some(receiver) = &self.analyzing else {
            return;
        };
        let result = match receiver.try_recv() {
            Ok(result) => result,
            Err(TryRecvError::Empty) => return,
            Err(TryRecvError::Disconnected) => Err("The analysis was interrupted.".to_owned()),
        };
        self.analyzing = None;
        match result {
            Ok(report) => self.state.load(report),
            Err(text) => self.notify(text, true),
        }
    }

    fn notify(&mut self, text: String, is_error: bool) {
        self.notice = Some(Notice { text, is_error });
    }

    fn run(&mut self, action: Action, frame: &eframe::Frame) {
        match action {
            Action::RequestOpen => {
                if let Some(path) = dialogs::pick_email(frame) {
                    self.request_open(path);
                }
            }
            Action::ExportCsv => self.export_csv(frame),
            Action::ExportJson => self.export_json(frame),
            Action::GoToSheet(sheet) => self.state.sheet = sheet,
            Action::AddRow => self.state.add_row(),
            Action::RequestRemove(row) => self.question = Some(Question::Remove(row)),
            Action::Edited => self.state.unexported = true,
        }
    }

    fn export_csv(&mut self, frame: &eframe::Frame) {
        if self.state.report.is_none() {
            return;
        }
        if let Some(folder) = dialogs::pick_folder(frame) {
            self.export_with("CSV export", |report| {
                let paths = export::to_csv(report, &folder)?;
                let target = paths.first().and_then(|r| r.parent()).unwrap_or(&folder);
                Ok(format!(
                    "Saved {} CSV files to {}",
                    paths.len(),
                    target.display()
                ))
            });
        }
    }

    fn export_json(&mut self, frame: &eframe::Frame) {
        let Some(report) = &self.state.report else {
            return;
        };
        if let Some(file) = dialogs::pick_json(frame, report) {
            self.export_with("JSON export", |report| {
                export::to_json(report, &file)?;
                Ok(format!("JSON saved to {}", file.display()))
            });
        }
    }

    pub fn export_with(
        &mut self,
        action: &str,
        save: impl FnOnce(&Report) -> std::io::Result<String>,
    ) {
        let Some(mut copy) = self.state.report.clone() else {
            return;
        };
        let sheets = copy.tables.len();
        analysis::audit_log::record(&mut copy, action, &format!("{sheets} sheets"));
        let result = save(&copy);
        if result.is_ok() {
            self.state.report = Some(copy);
        }
        self.finish_export(result);
    }

    pub fn finish_export(&mut self, result: std::io::Result<String>) {
        match result {
            Ok(text) => {
                self.state.unexported = false;
                self.notify(text, false);
            }
            Err(e) => self.notify(format!("Could not export: {e}"), true),
        }
    }

    pub fn watch_close(&mut self, ctx: &egui::Context) {
        let closing = ctx.input(|i| i.viewport().close_requested());
        if closing && self.state.unexported && !self.close_confirmed {
            ctx.send_viewport_cmd(ViewportCommand::CancelClose);
            ctx.send_viewport_cmd(ViewportCommand::Minimized(false));
            self.question = Some(Question::Close);
        }
    }

    pub fn handle_drop(&mut self, ctx: &egui::Context) {
        let path = ctx.input(|i| i.raw.dropped_files.first().map(|f| f.path().to_path_buf()));
        if let Some(path) = path.filter(|_| self.question.is_none()) {
            self.request_open(path);
        }
    }

    fn ask(&mut self, ctx: &egui::Context) {
        let (text, accept) = match &self.question {
            None => return,
            Some(Question::Open(_)) => (
                "There are unexported changes. They will be lost if you open another email.",
                "Open anyway",
            ),
            Some(Question::Close) => (
                "There are unexported changes. They will be lost if you close the application.",
                "Close without exporting",
            ),
            Some(Question::Remove(_)) => ("Remove this row?", "Remove row"),
        };
        match dialogs::confirm(ctx, text, accept) {
            Some(true) => self.confirmed(ctx),
            Some(false) => self.question = None,
            None => {}
        }
    }

    fn confirmed(&mut self, ctx: &egui::Context) {
        match self.question.take() {
            Some(Question::Open(path)) => self.open(path),
            Some(Question::Close) => {
                self.close_confirmed = true;
                ctx.send_viewport_cmd(ViewportCommand::Close);
            }
            Some(Question::Remove(row)) => self.state.remove_row(row),
            None => {}
        }
    }

    pub fn draw(&mut self, ui: &mut egui::Ui) -> Option<Action> {
        let mut action = None;
        egui::Panel::top("toolbar").show(ui, |ui| {
            ui.add_enabled_ui(!self.busy(), |ui| {
                toolbar::top(ui, &self.state, &mut action);
            });
            self.show_notice(ui);
        });
        if self.busy() {
            egui::CentralPanel::default().show(ui, home::analyzing);
            return action;
        }
        if self.state.report.is_some() {
            egui::Panel::bottom("tabs").show(ui, |ui| {
                toolbar::tabs(ui, &self.state, &mut action);
            });
        }
        egui::CentralPanel::default().show(ui, |ui| {
            let dragging = ui.input(|i| !i.raw.hovered_files.is_empty());
            if self.state.report.is_none() {
                home::show(ui, dragging, &mut action);
                return;
            }
            if dragging {
                ui.strong("Drop the file to open it");
            }
            table::show(ui, &mut self.state, &mut action);
        });
        action
    }

    fn show_notice(&mut self, ui: &mut egui::Ui) {
        let Some(notice) = &self.notice else { return };
        let mut close = false;
        ui.horizontal_wrapped(|ui| {
            if notice.is_error {
                let color = theme::error_color(ui.visuals().dark_mode);
                ui.colored_label(color, &notice.text);
            } else {
                ui.label(&notice.text);
            }
            close = ui.small_button("Hide").clicked();
        });
        if close {
            self.notice = None;
        }
    }
}

impl eframe::App for App {
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.watch_close(ctx);
    }

    fn ui(&mut self, ui: &mut egui::Ui, frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        self.poll_analysis();
        if self.busy() {
            ctx.request_repaint_after(Duration::from_millis(50));
        }
        self.handle_drop(&ctx);
        if let Some(action) = self.draw(ui) {
            self.run(action, frame);
            ctx.request_repaint();
        }
        self.ask(&ctx);
    }
}
