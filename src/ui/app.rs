use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::mpsc::{Receiver, TryRecvError, channel};
use std::time::Duration;

use eframe::egui::{self, ViewportCommand};

use super::state::{State, read_email};
use super::{dialogs, home, table, theme, toolbar};
use crate::{
    analysis::{self, Targets},
    export, lookup,
    model::Report,
};

pub enum Action {
    RequestOpen,
    ExportCsv,
    ExportJson,
    RequestLookup,
    GoToSheet(usize),
    AddRow,
    RequestRemove(usize),
    Edited,
}

pub enum Question {
    Open(PathBuf),
    Close,
    Remove(usize),
    Lookup,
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
    analyzing: Option<Receiver<Analysis>>,
    looking_up: Option<(Arc<Targets>, Receiver<LookupResult>)>,
}

type Analysis = Result<(Report, Targets), String>;
type LookupResult = Result<Vec<lookup::Step>, String>;

fn analyze_file(path: &Path) -> Analysis {
    let (name, bytes) = read_email(path)?;
    analysis::analyze_with_targets(&name, &bytes).map_err(|e| e.to_string())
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
        self.analyzing.is_some() || self.looking_up.is_some()
    }

    pub fn request_lookup(&mut self) {
        if !self.busy() && self.state.has_hosts() {
            self.question = Some(Question::Lookup);
        }
    }

    fn start_lookup(&mut self) {
        let Some(targets) = self.state.targets.clone() else {
            return;
        };
        let (sender, receiver) = channel();
        let queried = targets.clone();
        std::thread::spawn(move || {
            let _ = sender.send(lookup::run(queried));
        });
        self.looking_up = Some((targets, receiver));
        self.notice = None;
    }

    pub fn poll_lookup(&mut self) {
        let Some((_, receiver)) = &self.looking_up else {
            return;
        };
        let result = match receiver.try_recv() {
            Ok(result) => result,
            Err(TryRecvError::Empty) => return,
            Err(TryRecvError::Disconnected) => Err("The lookup was interrupted.".to_owned()),
        };
        if let Some((targets, _)) = self.looking_up.take() {
            self.finish_lookup(&targets, result);
        }
    }

    pub fn finish_lookup(&mut self, targets: &Arc<Targets>, result: LookupResult) {
        let current = self.state.targets.as_ref();
        if !current.is_some_and(|t| Arc::ptr_eq(t, targets)) {
            return;
        }
        let Some(report) = &mut self.state.report else {
            return;
        };
        match result {
            Ok(steps) => {
                lookup::record(report, &mut self.state.written, targets, &steps);
                self.state.generation += 1;
                self.notify(
                    "CNAME lookup finished: see the DNS sheet.".to_owned(),
                    false,
                );
            }
            Err(e) => {
                let text = format!("CNAME lookup failed: {}", targets.show(&e));
                analysis::audit_log::record(report, "CNAME lookup", &text);
                self.notify(text, true);
            }
        }
        self.state.unexported = true;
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
            Ok((report, targets)) => {
                self.state.load(report);
                self.state.targets = Some(Arc::new(targets));
            }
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
            Action::RequestLookup => self.request_lookup(),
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
            Some(Question::Lookup) => ("", "Look up"),
        };
        let answer = match (&self.question, &self.state.targets) {
            (Some(Question::Lookup), Some(targets)) => {
                dialogs::confirm_lookup(ctx, targets, accept)
            }
            _ => dialogs::confirm(ctx, text, accept),
        };
        match answer {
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
            Some(Question::Lookup) => self.start_lookup(),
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
            let message = match self.looking_up {
                Some(_) => "Looking up CNAMEs...",
                None => "Analyzing the email...",
            };
            egui::CentralPanel::default().show(ui, |ui| home::busy(ui, message));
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
        self.poll_lookup();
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
