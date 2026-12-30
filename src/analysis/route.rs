use super::{Warning, dates, defang, privacy::Censor, received::Hop};
use crate::model::{Cell, Table};
use chrono::{DateTime, Utc};

const COLUMNS: &[&str] = &[
    "Hop",
    "Receiver (by)",
    "Declared sender (from / HELO)",
    "Sender IP",
    "rDNS / PTR of the IP",
    "Original time (with zone)",
    "UTC time",
    "Delta vs. previous hop",
    "TLS / protocol",
    "Trusted?",
    "Notes",
];
const FIRST_HOP_NOTE: &str = "The oldest one: the bottom-most Received";

pub fn deltas(hops: &[Hop]) -> Vec<Option<i64>> {
    let mut previous: Option<DateTime<Utc>> = None;
    hops.iter()
        .map(|s| {
            let current: Option<DateTime<Utc>> = dates::parse(&s.date).map(|f| f.utc);
            let delta: Option<i64> = current.zip(previous).map(|(a, b)| (a - b).num_seconds());
            previous = current;
            delta
        })
        .collect()
}

pub fn table(hops: &[Hop], censor: &Censor, warnings: &mut Vec<Warning>) -> Table {
    let mut table = Table::new("Route", COLUMNS);
    let mut with_named_zone = Vec::new();
    for ((i, hop), delta) in hops.iter().enumerate().zip(deltas(hops)) {
        let number = i + 1;
        let utc = utc_time(hop, number, censor, &mut with_named_zone, warnings);
        let note = match i {
            0 => Cell::fixed(FIRST_HOP_NOTE),
            _ => Cell::analyst(),
        };
        table.push(vec![
            Cell::auto(number.to_string()),
            Cell::auto(censor.clean(&hop.by)),
            Cell::auto(censor.clean(&hop.from)),
            Cell::auto(hop.ip.as_ref().map(defang::defang_ip).unwrap_or_default()),
            Cell::online(),
            Cell::auto(censor.clean(&hop.date)),
            Cell::auto(utc),
            Cell::auto(delta.map(format_delta).unwrap_or_default()),
            Cell::auto(censor.clean(&hop.protocol)),
            Cell::analyst(),
            note,
        ]);
    }
    if !with_named_zone.is_empty() {
        warnings.push(Warning::new(format!(
            "Zone without numeric offset in: {}",
            with_named_zone.join(", ")
        )));
    }
    table
}

fn utc_time(
    hop: &Hop,
    number: usize,
    censor: &Censor,
    with_named_zone: &mut Vec<String>,
    warnings: &mut Vec<Warning>,
) -> String {
    if hop.date.is_empty() {
        warnings.push(Warning::error(format!("Hop {number} has no date")));
        return String::new();
    }
    let Some(date) = dates::parse(&hop.date) else {
        warnings.push(Warning::error(format!("Hop {number}: invalid date")));
        return format!("INVALID DATE: {}", censor.clean(&hop.date));
    };
    if let Some(zone) = date.named_zone {
        with_named_zone.push(format!("hop {number} ({zone})"));
    }
    if date.unknown_zone {
        warnings.push(Warning::new(format!("Hop {number}: unknown time zone")));
        return format!("{} (unknown zone)", dates::iso(date.utc));
    }
    dates::iso(date.utc)
}

fn format_delta(seconds: i64) -> String {
    let sign = if seconds < 0 { '-' } else { '+' };
    let s = seconds.unsigned_abs();
    format!("{sign}{:02}:{:02}:{:02}", s / 3600, s / 60 % 60, s % 60)
}
