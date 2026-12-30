use chrono::{DateTime, NaiveDate, Utc};

pub struct Fecha {
    pub utc: DateTime<Utc>,
    pub zona_con_nombre: Option<String>,
    pub zona_desconocida: bool,
}

pub fn ahora() -> String {
    Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string()
}

pub fn iso(utc: DateTime<Utc>) -> String {
    utc.format("%Y-%m-%dT%H:%M:%SZ").to_string()
}

pub fn leer(texto: &str) -> Option<Fecha> {
    let sin_comentario = texto.split('(').next()?;
    let sin_dia = sin_comentario
        .split_once(',')
        .map_or(sin_comentario, |(_, r)| r);
    let mut partes = sin_dia.split_whitespace();
    let dia: u32 = partes.next()?.parse().ok()?;
    let mes = mes(partes.next()?)?;
    let anio = anio(partes.next()?)?;
    let mut reloj = partes.next()?.split(':').map(|n| n.parse::<u32>().ok());
    let (hora, minuto) = (reloj.next()??, reloj.next()??);
    let segundo = reloj.next().unwrap_or(Some(0))?.min(59);
    let local = NaiveDate::from_ymd_opt(anio, mes, dia)?.and_hms_opt(hora, minuto, segundo)?;

    let zona = partes.next().unwrap_or("");
    let numerica = offset_numerico(zona);
    let nombrada = offset_con_nombre(zona);
    let minutos = numerica.or(nombrada).unwrap_or(0);
    let utc = local.checked_sub_signed(chrono::TimeDelta::minutes(minutos))?;
    Some(Fecha {
        utc: utc.and_utc(),
        zona_con_nombre: nombrada.map(|_| zona.to_owned()),
        zona_desconocida: zona == "-0000" || (numerica.is_none() && nombrada.is_none()),
    })
}

fn mes(texto: &str) -> Option<u32> {
    const MESES: [&str; 12] = [
        "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
    ];
    let corto = texto.get(..3)?.to_ascii_lowercase();
    MESES.iter().position(|m| *m == corto).map(|i| i as u32 + 1)
}

fn anio(texto: &str) -> Option<i32> {
    let n: i32 = texto.parse().ok()?;
    let n = match texto.len() {
        2 if n < 50 => n + 2000,
        2 => n + 1900,
        4 => n,
        _ => return None,
    };
    Some(n)
}

fn offset_numerico(zona: &str) -> Option<i64> {
    let signo = match zona.as_bytes().first()? {
        b'+' => 1,
        b'-' => -1,
        _ => return None,
    };
    let digitos = zona.get(1..)?;
    if digitos.len() != 4 || !digitos.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let n: i64 = digitos.parse().ok()?;
    Some(signo * (n / 100 * 60 + n % 100))
}

fn offset_con_nombre(zona: &str) -> Option<i64> {
    let horas = match zona.to_ascii_uppercase().as_str() {
        "UT" | "UTC" | "GMT" | "Z" => 0,
        "EDT" => -4,
        "EST" | "CDT" => -5,
        "CST" | "MDT" => -6,
        "MST" | "PDT" => -7,
        "PST" => -8,
        _ => return None,
    };
    Some(horas * 60)
}
