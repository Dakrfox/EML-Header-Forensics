mod addresses;
pub mod audit_log;
mod authentication;
mod case;
pub(crate) mod dates;
mod defang;
mod dns;
mod domain;
mod domains;
mod encoded;
mod findings;
mod hashes;
mod headers;
mod html;
mod identities;
mod iocs;
mod ips;
mod links;
mod mime;
mod privacy;
mod received;
mod rfc2047;
mod route;
mod targets;
mod urls;

use crate::model::{Report, Table};
pub use targets::{MAX_HOSTS, Targets};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnalysisError {
    Empty,
    NotAnEmail,
}

impl std::fmt::Display for AnalysisError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Empty => "The file is empty.",
            Self::NotAnEmail => {
                "The file does not look like an email: it has no recognizable headers."
            }
        })
    }
}

impl std::error::Error for AnalysisError {}

pub fn analyze(file_name: &str, bytes: &[u8]) -> Result<Report, AnalysisError> {
    analyze_with_targets(file_name, bytes).map(|(report, _)| report)
}

pub fn analyze_with_targets(
    file_name: &str,
    bytes: &[u8],
) -> Result<(Report, Targets), AnalysisError> {
    if bytes.is_empty() {
        return Err(AnalysisError::Empty);
    }
    let headers = headers::Headers::parse(bytes).ok_or(AnalysisError::NotAnEmail)?;

    let mut warnings = headers.warnings();
    let mut censor = privacy::Censor::new(&headers);
    let hops = received::parse(&headers);
    let auth = authentication::parse(&headers, &hops, &mut warnings);
    let body = mime::parse(bytes, &mut censor, &mut warnings);
    let identity = identities::parse(&headers, &hops, &mut warnings);

    let name = censor.censor(base_name(file_name));
    let sha256 = hashes::sha256(bytes);

    let ips = ips::collect(&headers, &hops, auth.topmost);
    let domains = domains::collect(&identity, &auth, &hops, &body);

    let mut tables = vec![
        case::table(
            &headers,
            &censor,
            &name,
            bytes.len(),
            &sha256,
            &mut warnings,
        ),
        route::table(&hops, &censor, &mut warnings),
        authentication::table(&auth, identity.sender_domain(), &censor),
        identities::table(&identity, &censor),
        dns::table(),
        ips::table(&ips),
        domains::table(&domains, &censor),
        iocs::table(&ips, &domains, &identity, &body, &censor),
        findings::table(&identity, &hops, &auth, &body, &censor),
        audit_log::table(),
    ];

    apply_limits(&mut tables, &mut warnings);
    if warnings.len() > MAX_ROWS - 3 {
        let left_over = warnings.len() - (MAX_ROWS - 3);
        warnings.truncate(MAX_ROWS - 3);
        warnings.push(Warning::new(format!("{left_over} more warnings not shown")));
    }

    let mut report = Report { file: name, tables };
    audit_log::record(&mut report, "File load", &format!("{} bytes", bytes.len()));
    audit_log::record_with_hash(&mut report, "SHA-256 calculation", "Calculated", &sha256);
    for warning in warnings {
        audit_log::record(&mut report, warning.action, &censor.clean(&warning.detail));
    }
    Ok((report, Targets::new(&domains, censor)))
}

struct Warning {
    action: &'static str,
    detail: String,
}

impl Warning {
    fn new(detail: impl Into<String>) -> Self {
        Self {
            action: "Analysis warning",
            detail: detail.into(),
        }
    }

    fn error(detail: impl Into<String>) -> Self {
        Self {
            action: "Parse error",
            detail: detail.into(),
        }
    }
}

fn base_name(path: &str) -> &str {
    path.rsplit(['/', '\\']).next().unwrap_or(path)
}

fn truncate(text: &str, max_bytes: usize) -> &str {
    &text[..text.floor_char_boundary(max_bytes)]
}

const MAX_CELL: usize = 8 * 1024;
const MAX_ROWS: usize = 1_000;
const TRUNCATION_MARK: &str = "… [truncated]";

fn truncate_cell(mut value: String, force: bool) -> String {
    if force || value.len() > MAX_CELL {
        let length = truncate(&value, MAX_CELL - TRUNCATION_MARK.len()).len();
        value.truncate(length);
        value.push_str(TRUNCATION_MARK);
    }
    value
}

fn apply_limits(tables: &mut [Table], warnings: &mut Vec<Warning>) {
    for table in tables {
        if table.rows.len() > MAX_ROWS {
            table.rows.truncate(MAX_ROWS);
            warnings.push(Warning::new(format!(
                "Sheet {}: only {MAX_ROWS} rows are shown",
                table.name
            )));
        }
        for cell in table.rows.iter_mut().flatten() {
            if cell.value.len() > MAX_CELL {
                cell.value = truncate_cell(std::mem::take(&mut cell.value), false);
            }
        }
    }
}
