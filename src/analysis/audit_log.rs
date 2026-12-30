use super::dates;
use crate::model::{Cell, Report, Table};

const NAME: &str = "Audit log";
const TOOL: &str = concat!("EML Header Forensics ", env!("CARGO_PKG_VERSION"));

pub(super) fn table() -> Table {
    Table::new(
        NAME,
        &[
            "Time (UTC)",
            "Action",
            "Tool",
            "Result",
            "Hash after (if applicable)",
        ],
    )
}

pub fn record(report: &mut Report, action: &str, result: &str) {
    record_with_hash(report, action, result, "");
}

pub(super) fn record_with_hash(report: &mut Report, action: &str, result: &str, hash: &str) {
    if let Some(t) = report.tables.iter_mut().find(|t| t.name == NAME) {
        t.push(
            [&dates::now(), action, TOOL, result, hash]
                .into_iter()
                .map(Cell::auto)
                .collect(),
        );
    }
}
