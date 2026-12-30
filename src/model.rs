use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Origin {
    Fixed,
    Auto,
    Suggested,
    Online,
    Analyst,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Cell {
    pub value: String,
    pub origin: Origin,
}

impl Cell {
    pub fn new(value: impl Into<String>, origin: Origin) -> Self {
        Self {
            value: value.into(),
            origin,
        }
    }
    pub fn fixed(value: impl Into<String>) -> Self {
        Self::new(value, Origin::Fixed)
    }
    pub fn auto(value: impl Into<String>) -> Self {
        Self::new(value, Origin::Auto)
    }
    pub fn suggested(value: impl Into<String>) -> Self {
        Self::new(value, Origin::Suggested)
    }
    pub fn online() -> Self {
        Self::new("", Origin::Online)
    }
    pub fn analyst() -> Self {
        Self::new("", Origin::Analyst)
    }
    pub fn editable(&self) -> bool {
        self.origin != Origin::Fixed
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Table {
    pub name: String,
    pub columns: Vec<String>,
    pub rows: Vec<Vec<Cell>>,
}

impl Table {
    pub fn new(name: &str, columns: &[&str]) -> Self {
        Self {
            name: name.to_owned(),
            columns: columns.iter().map(|c| (*c).to_owned()).collect(),
            rows: Vec::new(),
        }
    }
    pub fn push(&mut self, row: Vec<Cell>) {
        debug_assert_eq!(
            row.len(),
            self.columns.len(),
            "malformed row in {}",
            self.name
        );
        self.rows.push(row);
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Report {
    pub file: String,
    pub tables: Vec<Table>,
}
