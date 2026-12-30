use super::fechas;
use crate::modelo::{Celda, Informe, Tabla};

const NOMBRE: &str = "Bitácora";
const HERRAMIENTA: &str = concat!("EML Header Forensics ", env!("CARGO_PKG_VERSION"));

pub(super) fn tabla() -> Tabla {
    Tabla::nueva(
        NOMBRE,
        &[
            "Hora (UTC)",
            "Acción",
            "Herramienta",
            "Resultado",
            "Hash después (si aplica)",
        ],
    )
}

pub fn registrar(informe: &mut Informe, accion: &str, resultado: &str) {
    registrar_con_hash(informe, accion, resultado, "");
}

pub(super) fn registrar_con_hash(informe: &mut Informe, accion: &str, resultado: &str, hash: &str) {
    if let Some(t) = informe.tablas.iter_mut().find(|t| t.nombre == NOMBRE) {
        t.agregar(
            [&fechas::ahora(), accion, HERRAMIENTA, resultado, hash]
                .into_iter()
                .map(Celda::auto)
                .collect(),
        );
    }
}
