use std::path::Path;

use crate::modelo::{Celda, Informe, Tabla};

pub const LIMITE_BYTES: u64 = 50 * 1024 * 1024;

#[derive(Default)]
pub struct Estado {
    pub informe: Option<Informe>,
    pub hoja: usize,
    pub sin_exportar: bool,
    pub generacion: u64,
}

impl Estado {
    pub fn cargar(&mut self, informe: Informe) {
        self.informe = Some(informe);
        self.hoja = 0;
        self.sin_exportar = false;
        self.generacion += 1;
    }

    fn tabla_actual_mut(&mut self) -> Option<&mut Tabla> {
        self.informe.as_mut()?.tablas.get_mut(self.hoja)
    }

    pub fn agregar_fila(&mut self) {
        let Some(tabla) = self.tabla_actual_mut() else {
            return;
        };
        if !permite_filas(tabla) {
            return;
        }
        let fila = vec![Celda::analista(); tabla.columnas.len()];
        tabla.agregar(fila);
        self.sin_exportar = true;
    }

    pub fn quitar_fila(&mut self, fila: usize) {
        let Some(tabla) = self.tabla_actual_mut() else {
            return;
        };
        if !permite_filas(tabla) || fila >= tabla.filas.len() {
            return;
        }
        tabla.filas.remove(fila);
        self.sin_exportar = true;
        self.generacion += 1;
    }
}

pub fn permite_filas(tabla: &Tabla) -> bool {
    !tabla.columnas.is_empty()
        && tabla
            .filas
            .iter()
            .all(|fila| fila.first().is_some_and(Celda::editable))
}

fn validar_tamano(bytes: u64) -> Result<(), String> {
    if bytes > LIMITE_BYTES {
        return Err(format!(
            "El archivo pesa {:.1} MB y el máximo es 50 MB.",
            bytes as f64 / (1024.0 * 1024.0)
        ));
    }
    Ok(())
}

pub fn leer_correo(ruta: &Path) -> Result<(String, Vec<u8>), String> {
    let error = |e: std::io::Error| format!("No se pudo leer el archivo: {e}");
    let datos = std::fs::metadata(ruta).map_err(error)?;
    if !datos.is_file() {
        return Err("Eso no es un archivo. Elige un correo .eml.".to_owned());
    }
    validar_tamano(datos.len())?;
    let bytes = std::fs::read(ruta).map_err(error)?;
    validar_tamano(bytes.len() as u64)?;
    let nombre = ruta
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    Ok((nombre, bytes))
}
