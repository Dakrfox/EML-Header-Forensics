use super::{Aviso, defang, fechas, privacidad::Censor, recibidos::Salto};
use crate::modelo::{Celda, Tabla};
use chrono::{DateTime, Utc};

const COLUMNAS: &[&str] = &[
    "Salto",
    "Receptor (by)",
    "Emisor declarado (from / HELO)",
    "IP del emisor",
    "rDNS / PTR de la IP",
    "Hora original (con zona)",
    "Hora UTC",
    "Delta vs. salto anterior",
    "TLS / protocolo",
    "¿Confiable?",
    "Notas",
];
const NOTA_PRIMER_SALTO: &str = "El más antiguo: el Received de más abajo";

pub fn deltas(saltos: &[Salto]) -> Vec<Option<i64>> {
    let mut anterior: Option<DateTime<Utc>> = None;
    saltos
        .iter()
        .map(|s| {
            let actual: Option<DateTime<Utc>> = fechas::leer(&s.fecha).map(|f| f.utc);
            let delta: Option<i64> = actual.zip(anterior).map(|(a, b)| (a - b).num_seconds());
            anterior = actual;
            delta
        })
        .collect()
}

pub fn tabla(saltos: &[Salto], censor: &Censor, avisos: &mut Vec<Aviso>) -> Tabla {
    let mut tabla = Tabla::nueva("Ruta", COLUMNAS);
    let mut con_nombre = Vec::new();
    for ((i, salto), delta) in saltos.iter().enumerate().zip(deltas(saltos)) {
        let numero = i + 1;
        let utc = hora_utc(salto, numero, censor, &mut con_nombre, avisos);
        let nota = match i {
            0 => Celda::fijo(NOTA_PRIMER_SALTO),
            _ => Celda::analista(),
        };
        tabla.agregar(vec![
            Celda::auto(numero.to_string()),
            Celda::auto(censor.limpiar(&salto.by)),
            Celda::auto(censor.limpiar(&salto.from)),
            Celda::auto(salto.ip.as_ref().map(defang::defang_ip).unwrap_or_default()),
            Celda::online(),
            Celda::auto(censor.limpiar(&salto.fecha)),
            Celda::auto(utc),
            Celda::auto(delta.map(formatear_delta).unwrap_or_default()),
            Celda::auto(censor.limpiar(&salto.protocolo)),
            Celda::analista(),
            nota,
        ]);
    }
    if !con_nombre.is_empty() {
        avisos.push(Aviso::nuevo(format!(
            "Zona sin offset numérico en: {}",
            con_nombre.join(", ")
        )));
    }
    tabla
}

fn hora_utc(
    salto: &Salto,
    numero: usize,
    censor: &Censor,
    con_nombre: &mut Vec<String>,
    avisos: &mut Vec<Aviso>,
) -> String {
    if salto.fecha.is_empty() {
        avisos.push(Aviso::error(format!("Salto {numero} sin fecha")));
        return String::new();
    }
    let Some(fecha) = fechas::leer(&salto.fecha) else {
        avisos.push(Aviso::error(format!("Salto {numero}: fecha inválida")));
        let texto = &salto.fecha;
        return format!("FECHA INVÁLIDA: {}", censor.limpiar(texto));
    };
    if let Some(zona) = fecha.zona_con_nombre {
        con_nombre.push(format!("salto {numero} ({zona})"));
    }
    if fecha.zona_desconocida {
        avisos.push(Aviso::nuevo(format!(
            "Salto {numero}: zona horaria desconocida"
        )));
        return format!("{} (zona desconocida)", fechas::iso(fecha.utc));
    }
    fechas::iso(fecha.utc)
}

fn formatear_delta(segundos: i64) -> String {
    let signo = if segundos < 0 { '-' } else { '+' };
    let s = segundos.unsigned_abs();
    format!("{signo}{:02}:{:02}:{:02}", s / 3600, s / 60 % 60, s % 60)
}
