use crate::modelo::{Informe, Tabla};
use std::{
    borrow::Cow,
    fs::{self, File},
    io::{self, Write},
    path::{Path, PathBuf},
};

const BOM: &[u8] = b"\xEF\xBB\xBF";

pub fn a_csv(informe: &Informe, carpeta: &Path) -> io::Result<Vec<PathBuf>> {
    let destino = carpeta_nueva(carpeta, &informe.archivo)?;
    informe
        .tablas
        .iter()
        .enumerate()
        .map(|(i, tabla)| {
            let ruta = destino.join(format!("{:02}_{}.csv", i + 1, nombre_seguro(&tabla.nombre)));
            escribir_csv(tabla, &ruta)?;
            Ok(ruta)
        })
        .collect()
}

pub fn a_json(informe: &Informe, archivo: &Path) -> io::Result<()> {
    let texto = serde_json::to_vec_pretty(informe)?;
    fs::write(archivo, texto)
}

fn carpeta_nueva(base: &Path, correo: &str) -> io::Result<PathBuf> {
    fs::create_dir_all(base)?;
    let sin_extension = correo.rsplit_once('.').map_or(correo, |(n, _)| n);
    let hora = chrono::Utc::now().format("%Y%m%d-%H%M%SZ");
    let nombre = format!("{}_{hora}", nombre_seguro(sin_extension));
    for n in 1..1000 {
        let ruta = match n {
            1 => base.join(&nombre),
            _ => base.join(format!("{nombre}_{n}")),
        };
        match fs::create_dir(&ruta) {
            Ok(()) => return Ok(ruta),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
    }
    Err(io::ErrorKind::AlreadyExists.into())
}

const RESERVADOS: &[&str] = &["CON", "PRN", "AUX", "NUL", "CONIN_", "CONOUT_"];

pub(crate) fn nombre_seguro(texto: &str) -> String {
    let limpio: String = texto
        .chars()
        .map(|c| match c {
            'á' => 'a',
            'é' => 'e',
            'í' => 'i',
            'ó' => 'o',
            'ú' => 'u',
            'ñ' => 'n',
            c if c.is_ascii_alphanumeric() || c == '-' => c,
            _ => '_',
        })
        .take(60)
        .collect();
    let mayusculas = limpio.to_ascii_uppercase();
    let puerto = ["COM", "LPT"].iter().any(|p| {
        mayusculas
            .strip_prefix(p)
            .is_some_and(|n| n.len() == 1 && n.bytes().all(|b| b.is_ascii_digit()))
    });
    if limpio.is_empty() {
        "correo".to_owned()
    } else if puerto || RESERVADOS.contains(&mayusculas.as_str()) {
        format!("{limpio}_")
    } else {
        limpio
    }
}

fn es_signo(c: char) -> bool {
    matches!(c, '=' | '+' | '-' | '@' | '＝' | '＋' | '－' | '＠')
}

fn es_relleno(c: char) -> bool {
    c.is_whitespace()
        || c.is_control()
        || matches!(c, '"' | '\u{AD}' | '\u{180E}' | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{2064}' | '\u{2066}'..='\u{2069}'
            | '\u{FEFF}')
}

fn abre_formula(resto: &str) -> bool {
    resto
        .chars()
        .find(|c| !es_relleno(*c))
        .is_some_and(es_signo)
}

fn sin_formula(valor: &str) -> Cow<'_, str> {
    let al_inicio = valor.starts_with(['\t', '\r', '\n']) || abre_formula(valor);
    let cortes: Vec<usize> = valor
        .match_indices([';', '\t', '\r', '\n'])
        .map(|(i, _)| i + 1)
        .filter(|i| empieza_formula(&valor[*i..]))
        .collect();
    if !al_inicio && cortes.is_empty() {
        return Cow::Borrowed(valor);
    }
    let mut salida = String::with_capacity(valor.len() + cortes.len() + 1);
    if al_inicio {
        salida.push('\'');
    }
    let mut previo = 0;
    for i in cortes {
        salida.push_str(&valor[previo..i]);
        salida.push('\'');
        previo = i;
    }
    salida.push_str(&valor[previo..]);
    Cow::Owned(salida)
}

fn empieza_formula(resto: &str) -> bool {
    resto
        .chars()
        .find(|c| matches!(c, ';' | '\t' | '\r' | '\n') || !es_relleno(*c))
        .is_some_and(es_signo)
}

fn escribir_csv(tabla: &Tabla, ruta: &Path) -> io::Result<()> {
    let mut archivo = File::create_new(ruta)?;
    archivo.write_all(BOM)?;
    let mut csv = csv::WriterBuilder::new()
        .terminator(csv::Terminator::CRLF)
        .from_writer(archivo);
    csv.write_record(&tabla.columnas)
        .map_err(io::Error::other)?;
    for fila in &tabla.filas {
        csv.write_record(fila.iter().map(|c| sin_formula(&c.valor).into_owned()))
            .map_err(io::Error::other)?;
    }
    csv.flush()
}
