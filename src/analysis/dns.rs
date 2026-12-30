use crate::model::Table;

pub fn table() -> Table {
    Table::new(
        "DNS",
        &[
            "Queried name",
            "Type",
            "Answer value",
            "TTL",
            "Queried (UTC)",
            "Command or tool",
            "Purpose",
            "Notes",
        ],
    )
}
