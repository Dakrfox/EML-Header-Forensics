use eml_header_forensics::{
    analysis::analyze,
    export::{to_csv, to_json},
    model::{Cell, Report, Table},
};
use std::{fs, path::PathBuf};

struct TempFolder(PathBuf);

impl TempFolder {
    fn new(name: &str) -> Self {
        let unique = format!("eml-hf-{name}-{}", std::process::id());
        let path = std::env::temp_dir().join(unique);
        fs::create_dir_all(&path).expect("temporary folder");
        Self(path)
    }
}

impl Drop for TempFolder {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn one_csv_per_sheet_without_overwriting() {
    let dir = TempFolder::new("csv");
    let email = b"From: a@example.com\nSubject: =HYPERLINK(\"x\")\n";
    let report = analyze("..\\..\\bad:name?.eml", email).expect("email");
    let first = to_csv(&report, &dir.0).expect("exports");
    let second = to_csv(&report, &dir.0).expect("exports again");
    assert_eq!(first.len(), 10);
    assert_ne!(first[0].parent(), second[0].parent());
    let names: Vec<_> = first
        .iter()
        .filter_map(|r| r.file_name()?.to_str())
        .collect();
    assert_eq!(names[0], "01_Case.csv");
    assert_eq!(names[2], "03_Authentication.csv");
    assert_eq!(names[9], "10_Audit_log.csv");
    let folder = first[0].parent().expect("folder");
    assert_eq!(folder.parent(), Some(dir.0.as_path()));
    let base = folder.file_name().and_then(|n| n.to_str()).expect("name");
    assert!(base.starts_with("bad_name__"), "{base}");

    let case = fs::read(&first[0]).expect("reads");
    assert!(case.starts_with(b"\xEF\xBB\xBFField,Value,"));
    let text = String::from_utf8(case).expect("utf-8");
    assert!(
        text.contains("Subject,\"'=HYPERLINK(\"\"x\"\")\","),
        "{text}"
    );
}

#[test]
fn csv_escapes_formulas_and_special_characters() {
    let dir = TempFolder::new("escape");
    let values = ["=1", "+1", "-1", "@x", "\tx", "\rx", "a,\"b\"\nc\td"];
    let mut table = Table::new("Test", &["V"]);
    for v in values {
        table.push(vec![Cell::auto(v)]);
    }
    let report = Report {
        file: String::new(),
        tables: vec![table],
    };
    let paths = to_csv(&report, &dir.0).expect("exports");
    let mut reader = csv::Reader::from_path(&paths[0]).expect("valid CSV");
    let read_back: Vec<String> = reader
        .records()
        .map(|r| r.expect("row")[0].to_owned())
        .collect();
    assert_eq!(
        read_back,
        ["'=1", "'+1", "'-1", "'@x", "'\tx", "'\rx", "a,\"b\"\nc\td"]
    );
}

#[test]
fn json_is_the_serialized_report() {
    let dir = TempFolder::new("json");
    let report = analyze("p.eml", b"From: a@example.com\n").expect("email");
    let path = dir.0.join("report.json");
    to_json(&report, &path).expect("exports");
    let read_back: serde_json::Value =
        serde_json::from_slice(&fs::read(&path).expect("reads")).expect("JSON");
    assert_eq!(read_back, serde_json::to_value(&report).expect("value"));
    assert_eq!(read_back["tables"][0]["rows"][0][0]["origin"], "fixed");

    let other = analyze("q.eml", b"From: b@example.com\n").expect("email");
    to_json(&other, &path).expect("replaces");
    let read_back: serde_json::Value =
        serde_json::from_slice(&fs::read(&path).expect("reads")).expect("JSON");
    assert_eq!(read_back["file"], "q.eml");
}
