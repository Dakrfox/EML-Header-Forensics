use eframe::egui;

use super::app::{Action, App, Question};
use super::state::{BYTE_LIMIT, State, allows_rows, read_email};
use crate::model::{Cell, Report, Table};

fn demo() -> Report {
    let mut fixed = Table::new("Summary", &["Field", "Value", "Verification"]);
    fixed.push(vec![
        Cell::fixed("Subject"),
        Cell::auto("Signal review señal ".repeat(200)),
        Cell::analyst(),
    ]);
    fixed.push(vec![
        Cell::fixed("Country"),
        Cell::suggested("Spain"),
        Cell::online(),
    ]);
    let mut free = Table::new("Links", &["URL", "Note"]);
    free.push(vec![Cell::auto("http://sample.invalid/x"), Cell::analyst()]);
    Report {
        file: "demo.eml".to_owned(),
        tables: vec![fixed, free, Table::new("Attachments", &["Name"])],
    }
}

fn state_with_demo() -> State {
    let mut state = State::default();
    state.load(demo());
    state
}

fn rows(state: &State) -> usize {
    state
        .report
        .as_ref()
        .map_or(0, |i| i.tables[state.sheet].rows.len())
}

#[test]
fn fixed_sheets_do_not_accept_rows() {
    let mut state = state_with_demo();
    state.add_row();
    state.remove_row(0);
    assert_eq!(rows(&state), 2);
    assert!(!state.unexported);
}

#[test]
fn adding_and_removing_mark_changes() {
    let mut state = state_with_demo();
    state.sheet = 2;
    state.add_row();
    assert_eq!(rows(&state), 1);
    assert!(state.unexported);
    state.unexported = false;
    state.remove_row(5);
    assert!(
        !state.unexported,
        "removing a row that does not exist changes nothing"
    );
    state.remove_row(0);
    assert_eq!(rows(&state), 0);
    assert!(state.unexported);
    assert!(state.report.is_some_and(|i| allows_rows(&i.tables[2])));
}

#[test]
fn loading_resets_the_state() {
    let mut state = state_with_demo();
    state.sheet = 1;
    state.unexported = true;
    state.load(demo());
    assert_eq!((state.sheet, state.unexported), (0, false));
}

#[test]
fn only_a_successful_export_clears_the_changes() {
    let mut app = App::default();
    app.state.unexported = true;
    app.finish_export(Err(std::io::Error::other("disk full")));
    assert!(app.state.unexported);
    assert!(app.notice.as_ref().is_some_and(|a| a.is_error));
    app.finish_export(Ok("done".to_owned()));
    assert!(!app.state.unexported);
}

#[test]
fn opening_with_changes_asks_for_confirmation() {
    let mut app = App::default();
    app.state.load(demo());
    app.state.unexported = true;
    app.request_open("other.eml".into());
    assert!(app.question.is_some());
    assert_eq!(app.state.report, Some(demo()));
}

#[test]
fn rejects_files_that_are_too_large_and_folders() {
    let path = std::env::temp_dir().join(format!("eml-ui-{}.eml", std::process::id()));
    let file = std::fs::File::create(&path).expect("create test file");
    file.set_len(BYTE_LIMIT + 1).expect("enlarge file");
    drop(file);
    let large = read_email(&path);
    let _ = std::fs::remove_file(&path);
    assert!(large.is_err_and(|e| e.contains("50 MB")));
    assert!(read_email(&std::env::temp_dir()).is_err());
}

#[test]
fn draws_every_screen() {
    let ctx = egui::Context::default();
    let mut app = App::default();
    let draw_frame = |app: &mut App| {
        run(&ctx, input(vec![]), |ui| {
            app.draw(ui);
        });
    };
    draw_frame(&mut app);
    app.state.load(demo());
    for sheet in 0..3 {
        app.state.sheet = sheet;
        draw_frame(&mut app);
        draw_frame(&mut app);
    }
    assert!(!app.state.unexported, "drawing must not mark changes");
}

fn input(events: Vec<egui::Event>) -> egui::RawInput {
    egui::RawInput {
        screen_rect: Some(egui::Rect::from_min_size(
            egui::Pos2::ZERO,
            egui::vec2(900.0, 600.0),
        )),
        events,
        ..Default::default()
    }
}

fn position_of(shape: &egui::Shape, text: &str) -> Option<egui::Pos2> {
    match shape {
        egui::Shape::Text(t) if t.galley.text() == text => Some(t.pos + egui::vec2(3.0, 3.0)),
        egui::Shape::Vec(shapes) => shapes.iter().find_map(|f| position_of(f, text)),
        _ => None,
    }
}

#[test]
fn typing_in_a_cell_reports_the_change() {
    let ctx = egui::Context::default();
    let mut app = App::default();
    app.state.load(demo());
    app.state.sheet = 1;
    let mut edited = false;
    let mut draw_frame = |app: &mut App, events| {
        let output = run(&ctx, input(events), |ui| {
            edited |= matches!(app.draw(ui), Some(Action::Edited));
        });
        output.shapes
    };
    draw_frame(&mut app, vec![]);
    let shapes = draw_frame(&mut app, vec![]);
    let point = shapes
        .iter()
        .find_map(|f| position_of(&f.shape, "http://sample.invalid/x"))
        .expect("the cell must be visible");
    let button = |pressed| egui::Event::PointerButton {
        pos: point,
        button: egui::PointerButton::Primary,
        pressed,
        modifiers: egui::Modifiers::NONE,
    };
    draw_frame(
        &mut app,
        vec![egui::Event::PointerMoved(point), button(true)],
    );
    draw_frame(&mut app, vec![button(false)]);
    draw_frame(&mut app, vec![egui::Event::Text("z".to_owned())]);
    assert!(edited);
    let value = &app.state.report.expect("report").tables[1].rows[0][0].value;
    assert!(value.contains('z'));
}

#[test]
fn closing_with_changes_asks_first() {
    let ctx = egui::Context::default();
    let mut app = App::default();
    let close_request = || {
        let mut e = input(vec![]);
        let view = e.viewports.entry(egui::ViewportId::ROOT).or_default();
        view.events.push(egui::ViewportEvent::Close);
        e
    };
    run(&ctx, close_request(), |ui| app.watch_close(ui.ctx()));
    assert!(
        app.question.is_none(),
        "without changes it closes without asking"
    );
    app.state.unexported = true;
    let output = run(&ctx, close_request(), |ui| app.watch_close(ui.ctx()));
    assert!(matches!(app.question, Some(Question::Close)));
    let commands = &output.viewport_output[&egui::ViewportId::ROOT].commands;
    assert!(commands.contains(&egui::ViewportCommand::CancelClose));
}

#[derive(Debug)]
struct Dropped(std::path::PathBuf);

impl egui::DroppedFile for Dropped {
    fn path(&self) -> &std::path::Path {
        &self.0
    }
    fn bytes(&self) -> Result<Vec<u8>, String> {
        Err("the app reads from the path".to_owned())
    }
}

#[test]
fn dropping_a_file_with_changes_asks_first() {
    let ctx = egui::Context::default();
    let mut app = App::default();
    app.state.unexported = true;
    let mut e = input(vec![]);
    e.dropped_files
        .push(std::sync::Arc::new(Dropped("other.eml".into())));
    run(&ctx, e, |ui| app.handle_drop(ui.ctx()));
    assert!(matches!(app.question, Some(Question::Open(_))));
}

fn run(
    ctx: &egui::Context,
    input: egui::RawInput,
    drawing: impl FnMut(&mut egui::Ui),
) -> egui::FullOutput {
    let mut output = ctx.run_ui(input, drawing);
    output.textures_delta.clear();
    output
}

#[test]
fn the_audit_log_records_only_successful_exports() {
    let mut app = App::default();
    let report = crate::analysis::analyze("p.eml", b"From: a@example.com\n").expect("email");
    app.state.load(report);
    let rows = |app: &App| {
        let report = app.state.report.as_ref().expect("report");
        report.tables.last().expect("audit log").rows.len()
    };
    let before = rows(&app);

    app.export_with("JSON export", |_| Err(std::io::Error::other("disk full")));
    assert_eq!(rows(&app), before);

    app.export_with("JSON export", |copy| {
        assert_eq!(
            copy.tables.last().expect("audit log").rows.len(),
            before + 1
        );
        Ok(String::new())
    });
    assert_eq!(rows(&app), before + 1);
}

fn wait(app: &mut App) {
    for _ in 0..500 {
        app.poll_analysis();
        if !app.busy() {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    panic!("the analysis did not finish");
}

#[test]
fn analyzes_in_the_background_and_keeps_the_report_on_failure() {
    let path = std::env::temp_dir().join(format!("eml-thread-{}.eml", std::process::id()));
    std::fs::write(&path, "From: a@example.com\n").expect("create test email");
    let mut app = App::default();
    app.request_open(path.clone());
    assert!(app.busy());
    let ctx = egui::Context::default();
    run(&ctx, input(vec![]), |ui| {
        app.draw(ui);
    });
    wait(&mut app);
    let _ = std::fs::remove_file(&path);
    let report = app.state.report.clone().expect("report");
    assert_eq!(report.tables.len(), 10);

    app.request_open(path);
    wait(&mut app);
    assert!(app.notice.as_ref().is_some_and(|a| a.is_error));
    assert_eq!(app.state.report, Some(report));
}

#[test]
fn the_lookup_asks_first_and_lands_only_in_its_report() {
    let analyzed =
        || crate::analysis::analyze_with_targets("p.eml", b"From: a@example.com\n").expect("email");
    let mut app = App::default();
    app.request_lookup();
    assert!(
        app.question.is_none(),
        "nothing to look up without a report"
    );

    let (report, targets) = analyzed();
    let targets = std::sync::Arc::new(targets);
    app.state.load(report.clone());
    app.state.targets = Some(targets.clone());
    app.request_lookup();
    assert!(matches!(app.question, Some(Question::Lookup)));
    assert!(!app.busy(), "nothing runs before the confirmation");
    let ctx = egui::Context::default();
    run(&ctx, input(vec![]), |ui| {
        app.draw(ui);
    });

    let stale = std::sync::Arc::new(analyzed().1);
    app.finish_lookup(&stale, Ok(Vec::new()));
    assert_eq!(app.state.report, Some(report.clone()));
    assert!(!app.state.unexported);

    app.finish_lookup(&targets, Ok(Vec::new()));
    assert_ne!(app.state.report, Some(report));
    assert!(app.state.unexported);

    app.state.load(demo());
    assert!(app.state.targets.is_none() && app.state.written.is_empty());
}
