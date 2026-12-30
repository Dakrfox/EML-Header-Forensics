use chrono::{DateTime, NaiveDate, Utc};

pub struct Date {
    pub utc: DateTime<Utc>,
    pub named_zone: Option<String>,
    pub unknown_zone: bool,
}

pub fn now() -> String {
    Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string()
}

pub fn iso(utc: DateTime<Utc>) -> String {
    utc.format("%Y-%m-%dT%H:%M:%SZ").to_string()
}

pub fn parse(text: &str) -> Option<Date> {
    let without_comment = text.split('(').next()?;
    let without_weekday = without_comment
        .split_once(',')
        .map_or(without_comment, |(_, r)| r);
    let mut parts = without_weekday.split_whitespace();
    let day: u32 = parts.next()?.parse().ok()?;
    let month = month(parts.next()?)?;
    let year = year(parts.next()?)?;
    let mut clock = parts.next()?.split(':').map(|n| n.parse::<u32>().ok());
    let (hour, minute) = (clock.next()??, clock.next()??);
    let second = clock.next().unwrap_or(Some(0))?.min(59);
    let local = NaiveDate::from_ymd_opt(year, month, day)?.and_hms_opt(hour, minute, second)?;

    let zone = parts.next().unwrap_or("");
    let numeric = numeric_offset(zone);
    let named = named_offset(zone);
    let minutes = numeric.or(named).unwrap_or(0);
    let utc = local.checked_sub_signed(chrono::TimeDelta::minutes(minutes))?;
    Some(Date {
        utc: utc.and_utc(),
        named_zone: named.map(|_| zone.to_owned()),
        unknown_zone: zone == "-0000" || (numeric.is_none() && named.is_none()),
    })
}

fn month(text: &str) -> Option<u32> {
    const MONTHS: [&str; 12] = [
        "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
    ];
    let short = text.get(..3)?.to_ascii_lowercase();
    MONTHS
        .iter()
        .position(|m| *m == short)
        .map(|i| i as u32 + 1)
}

fn year(text: &str) -> Option<i32> {
    let n: i32 = text.parse().ok()?;
    let n = match text.len() {
        2 if n < 50 => n + 2000,
        2 => n + 1900,
        4 => n,
        _ => return None,
    };
    Some(n)
}

fn numeric_offset(zone: &str) -> Option<i64> {
    let sign = match zone.as_bytes().first()? {
        b'+' => 1,
        b'-' => -1,
        _ => return None,
    };
    let digits = zone.get(1..)?;
    if digits.len() != 4 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let n: i64 = digits.parse().ok()?;
    Some(sign * (n / 100 * 60 + n % 100))
}

fn named_offset(zone: &str) -> Option<i64> {
    let hours = match zone.to_ascii_uppercase().as_str() {
        "UT" | "UTC" | "GMT" | "Z" => 0,
        "EDT" => -4,
        "EST" | "CDT" => -5,
        "CST" | "MDT" => -6,
        "MST" | "PDT" => -7,
        "PST" => -8,
        _ => return None,
    };
    Some(hours * 60)
}
