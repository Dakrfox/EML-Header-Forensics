use super::{Aviso, fechas, headers::Cabeceras, privacidad::Censor};
use crate::modelo::{Celda, Tabla};

pub fn tabla(
    c: &Cabeceras,
    censor: &Censor,
    nombre: &str,
    tamano: usize,
    sha256: &str,
    avisos: &mut Vec<Aviso>,
) -> Tabla {
    let cuentas: Vec<&str> = c.todos("delivered-to").collect();
    let asunto = c.texto("subject").unwrap_or_default();
    let fecha = c.primero("date").unwrap_or("");
    if fecha.is_empty() {
        avisos.push(Aviso::nuevo("Falta el header Date"));
    } else if fechas::leer(fecha).is_none() {
        avisos.push(Aviso::error("El header Date no es una fecha válida"));
    }

    let filas = [
        (
            "ID del caso",
            Celda::analista(),
            "Lo asignas tú, por ejemplo CASO-001",
        ),
        ("Analista", Celda::analista(), "Tu nombre"),
        (
            "Inicio del análisis (UTC)",
            Celda::auto(fechas::ahora()),
            "Hora en que empiezas, siempre en UTC",
        ),
        (
            "Cuenta receptora",
            Celda::auto(censor.limpiar(&cuentas.join("; "))),
            "Header Delivered-To. Sanitizar antes de publicar",
        ),
        (
            "Cómo se exportó",
            Celda::analista(),
            "Ej.: Gmail > Mostrar original > Descargar original",
        ),
        ("Nombre del archivo", Celda::auto(nombre), "Nombre del .eml"),
        (
            "Tamaño (bytes)",
            Celda::auto(tamano.to_string()),
            "Propiedades del archivo",
        ),
        (
            "SHA-256",
            Celda::auto(sha256),
            "PowerShell: Get-FileHash .\\archivo.eml -Algorithm SHA256",
        ),
        (
            "Hash verificado de nuevo",
            Celda::analista(),
            "Repite el hash al terminar y anota la fecha",
        ),
        (
            "Asunto",
            Celda::auto(censor.limpiar(&asunto)),
            "Header Subject (decodifica =?utf-8?q?...?=)",
        ),
        (
            "Fecha del correo (Date)",
            Celda::auto(censor.limpiar(fecha)),
            "Header Date. La pone el remitente: no es confiable",
        ),
        ("Tipo de correo", Celda::analista(), "Se decide al final"),
        (
            "Veredicto final",
            Celda::analista(),
            "Una frase, con la evidencia principal",
        ),
        (
            "Confianza del veredicto",
            Celda::analista(),
            "Alta, media o baja",
        ),
    ];

    let mut tabla = Tabla::nueva("Caso", &["Campo", "Valor", "De dónde sale"]);
    for (campo, valor, origen) in filas {
        tabla.agregar(vec![Celda::fijo(campo), valor, Celda::fijo(origen)]);
    }
    tabla
}
