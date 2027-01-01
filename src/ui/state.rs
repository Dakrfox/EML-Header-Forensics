use std::path::Path;
use std::sync::Arc;

use crate::{
    analysis::Targets,
    lookup::Written,
    model::{Cell, Report, Table},
};

pub const BYTE_LIMIT: u64 = 50 * 1024 * 1024;

#[derive(Default)]
pub struct State {
    pub report: Option<Report>,
    pub sheet: usize,
    pub unexported: bool,
    pub generation: u64,
    pub targets: Option<Arc<Targets>>,
    pub written: Vec<Written>,
}

impl State {
    pub fn load(&mut self, report: Report) {
        self.report = Some(report);
        self.sheet = 0;
        self.unexported = false;
        self.generation += 1;
        self.targets = None;
        self.written.clear();
    }

    pub fn has_hosts(&self) -> bool {
        self.targets.as_ref().is_some_and(|t| !t.hosts.is_empty())
    }

    fn current_table_mut(&mut self) -> Option<&mut Table> {
        self.report.as_mut()?.tables.get_mut(self.sheet)
    }

    pub fn add_row(&mut self) {
        let Some(table) = self.current_table_mut() else {
            return;
        };
        if !allows_rows(table) {
            return;
        }
        let row = vec![Cell::analyst(); table.columns.len()];
        table.push(row);
        self.unexported = true;
    }

    pub fn remove_row(&mut self, row: usize) {
        let Some(table) = self.current_table_mut() else {
            return;
        };
        if !allows_rows(table) || row >= table.rows.len() {
            return;
        }
        table.rows.remove(row);
        self.unexported = true;
        self.generation += 1;
    }
}

pub fn allows_rows(table: &Table) -> bool {
    !table.columns.is_empty()
        && table
            .rows
            .iter()
            .all(|row| row.first().is_some_and(Cell::editable))
}

fn check_size(bytes: u64) -> Result<(), String> {
    if bytes > BYTE_LIMIT {
        return Err(format!(
            "The file is {:.1} MB and the maximum is 50 MB.",
            bytes as f64 / (1024.0 * 1024.0)
        ));
    }
    Ok(())
}

pub fn read_email(path: &Path) -> Result<(String, Vec<u8>), String> {
    let error = |e: std::io::Error| format!("Could not read the file: {e}");
    let metadata = std::fs::metadata(path).map_err(error)?;
    if !metadata.is_file() {
        return Err("That is not a file. Choose an .eml email.".to_owned());
    }
    check_size(metadata.len())?;
    let bytes = std::fs::read(path).map_err(error)?;
    check_size(bytes.len() as u64)?;
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    Ok((name, bytes))
}
