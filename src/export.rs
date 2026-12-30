use crate::model::{Report, Table};
use std::{
    borrow::Cow,
    fs::{self, File},
    io::{self, Write},
    path::{Path, PathBuf},
};

const BOM: &[u8] = b"\xEF\xBB\xBF";

pub fn to_csv(report: &Report, folder: &Path) -> io::Result<Vec<PathBuf>> {
    let target = new_folder(folder, &report.file)?;
    report
        .tables
        .iter()
        .enumerate()
        .map(|(i, table)| {
            let path = target.join(format!("{:02}_{}.csv", i + 1, safe_name(&table.name)));
            write_csv(table, &path)?;
            Ok(path)
        })
        .collect()
}

pub fn to_json(report: &Report, file: &Path) -> io::Result<()> {
    let text = serde_json::to_vec_pretty(report)?;
    fs::write(file, text)
}

fn new_folder(base: &Path, email: &str) -> io::Result<PathBuf> {
    fs::create_dir_all(base)?;
    let stem = email.rsplit_once('.').map_or(email, |(n, _)| n);
    let time = chrono::Utc::now().format("%Y%m%d-%H%M%SZ");
    let name = format!("{}_{time}", safe_name(stem));
    for n in 1..1000 {
        let path = match n {
            1 => base.join(&name),
            _ => base.join(format!("{name}_{n}")),
        };
        match fs::create_dir(&path) {
            Ok(()) => return Ok(path),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
    }
    Err(io::ErrorKind::AlreadyExists.into())
}

const RESERVED: &[&str] = &["CON", "PRN", "AUX", "NUL", "CONIN_", "CONOUT_"];

pub(crate) fn safe_name(text: &str) -> String {
    let cleaned: String = text
        .chars()
        .map(|c| match c {
            'á' => 'a',
            'é' => 'e',
            'í' => 'i',
            'ó' => 'o',
            'ú' => 'u',
            'ñ' => 'n',
            c if c.is_ascii_alphanumeric() || c == '-' => c,
            _ => '_',
        })
        .take(60)
        .collect();
    let uppercase = cleaned.to_ascii_uppercase();
    let is_port = ["COM", "LPT"].iter().any(|p| {
        uppercase
            .strip_prefix(p)
            .is_some_and(|n| n.len() == 1 && n.bytes().all(|b| b.is_ascii_digit()))
    });
    if cleaned.is_empty() {
        "email".to_owned()
    } else if is_port || RESERVED.contains(&uppercase.as_str()) {
        format!("{cleaned}_")
    } else {
        cleaned
    }
}

fn is_sign(c: char) -> bool {
    matches!(c, '=' | '+' | '-' | '@' | '＝' | '＋' | '－' | '＠')
}

fn is_filler(c: char) -> bool {
    c.is_whitespace()
        || c.is_control()
        || matches!(c, '"' | '\u{AD}' | '\u{180E}' | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{2064}' | '\u{2066}'..='\u{2069}'
            | '\u{FEFF}')
}

fn opens_formula(rest: &str) -> bool {
    rest.chars().find(|c| !is_filler(*c)).is_some_and(is_sign)
}

fn without_formula(value: &str) -> Cow<'_, str> {
    let at_start = value.starts_with(['\t', '\r', '\n']) || opens_formula(value);
    let cuts: Vec<usize> = value
        .match_indices([';', '\t', '\r', '\n'])
        .map(|(i, _)| i + 1)
        .filter(|i| starts_formula(&value[*i..]))
        .collect();
    if !at_start && cuts.is_empty() {
        return Cow::Borrowed(value);
    }
    let mut out = String::with_capacity(value.len() + cuts.len() + 1);
    if at_start {
        out.push('\'');
    }
    let mut previous = 0;
    for i in cuts {
        out.push_str(&value[previous..i]);
        out.push('\'');
        previous = i;
    }
    out.push_str(&value[previous..]);
    Cow::Owned(out)
}

fn starts_formula(rest: &str) -> bool {
    rest.chars()
        .find(|c| matches!(c, ';' | '\t' | '\r' | '\n') || !is_filler(*c))
        .is_some_and(is_sign)
}

fn write_csv(table: &Table, path: &Path) -> io::Result<()> {
    let mut file = File::create_new(path)?;
    file.write_all(BOM)?;
    let mut csv = csv::WriterBuilder::new()
        .terminator(csv::Terminator::CRLF)
        .from_writer(file);
    csv.write_record(&table.columns).map_err(io::Error::other)?;
    for row in &table.rows {
        csv.write_record(row.iter().map(|c| without_formula(&c.value).into_owned()))
            .map_err(io::Error::other)?;
    }
    csv.flush()
}
