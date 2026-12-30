use super::{Warning, dates, headers::Headers, privacy::Censor};
use crate::model::{Cell, Table};

pub fn table(
    h: &Headers,
    censor: &Censor,
    name: &str,
    size: usize,
    sha256: &str,
    warnings: &mut Vec<Warning>,
) -> Table {
    let accounts: Vec<&str> = h.all("delivered-to").collect();
    let subject = h.text("subject").unwrap_or_default();
    let date = h.first("date").unwrap_or("");
    if date.is_empty() {
        warnings.push(Warning::new("The Date header is missing"));
    } else if dates::parse(date).is_none() {
        warnings.push(Warning::error("The Date header is not a valid date"));
    }

    let rows = [
        (
            "Case ID",
            Cell::analyst(),
            "You assign it, for example CASE-001",
        ),
        ("Analyst", Cell::analyst(), "Your name"),
        (
            "Analysis start (UTC)",
            Cell::auto(dates::now()),
            "Time you start, always in UTC",
        ),
        (
            "Receiving account",
            Cell::auto(censor.clean(&accounts.join("; "))),
            "Delivered-To header. Sanitize before publishing",
        ),
        (
            "How it was exported",
            Cell::analyst(),
            "E.g.: Gmail > Show original > Download original",
        ),
        ("File name", Cell::auto(name), "Name of the .eml"),
        (
            "Size (bytes)",
            Cell::auto(size.to_string()),
            "File properties",
        ),
        (
            "SHA-256",
            Cell::auto(sha256),
            "PowerShell: Get-FileHash .\\file.eml -Algorithm SHA256",
        ),
        (
            "Hash verified again",
            Cell::analyst(),
            "Repeat the hash when you finish and note the date",
        ),
        (
            "Subject",
            Cell::auto(censor.clean(&subject)),
            "Subject header (decodes =?utf-8?q?...?=)",
        ),
        (
            "Email date (Date)",
            Cell::auto(censor.clean(date)),
            "Date header. Set by the sender: not reliable",
        ),
        ("Email type", Cell::analyst(), "Decided at the end"),
        (
            "Final verdict",
            Cell::analyst(),
            "One sentence, with the main evidence",
        ),
        ("Verdict confidence", Cell::analyst(), "High, medium or low"),
    ];

    let mut table = Table::new("Case", &["Field", "Value", "Where it comes from"]);
    for (field, value, source) in rows {
        table.push(vec![Cell::fixed(field), value, Cell::fixed(source)]);
    }
    table
}
