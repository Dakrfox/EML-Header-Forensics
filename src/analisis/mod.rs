mod autenticacion;
pub mod bitacora;
mod caso;
mod codificado;
mod defang;
mod direcciones;
mod dns;
mod dominio;
mod dominios;
mod enlaces;
mod fechas;
mod hallazgos;
mod hashes;
mod headers;
mod html;
mod identidades;
mod iocs;
mod ips;
mod mime;
mod privacidad;
mod recibidos;
mod rfc2047;
mod ruta;
mod urls;

use crate::modelo::{Informe, Tabla};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ErrorAnalisis {
    Vacio,
    NoEsCorreo,
}

impl std::fmt::Display for ErrorAnalisis {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Vacio => "El archivo está vacío.",
            Self::NoEsCorreo => "El archivo no parece un correo: no tiene headers reconocibles.",
        })
    }
}

impl std::error::Error for ErrorAnalisis {}

pub fn analizar(nombre_archivo: &str, bytes: &[u8]) -> Result<Informe, ErrorAnalisis> {
    if bytes.is_empty() {
        return Err(ErrorAnalisis::Vacio);
    }
    let cabeceras = headers::Cabeceras::leer(bytes).ok_or(ErrorAnalisis::NoEsCorreo)?;

    let mut avisos = cabeceras.avisos();
    let mut censor = privacidad::Censor::nuevo(&cabeceras);
    let saltos = recibidos::leer(&cabeceras);
    let auth = autenticacion::leer(&cabeceras, &saltos, &mut avisos);
    let cuerpo = mime::leer(bytes, &mut censor, &mut avisos);
    let identidad = identidades::leer(&cabeceras, &saltos, &mut avisos);

    let nombre = censor.censurar(nombre_base(nombre_archivo));
    let sha256 = hashes::sha256(bytes);

    let ips = ips::reunir(&cabeceras, &saltos, auth.superior);
    let dominios = dominios::reunir(&identidad, &auth, &saltos, &cuerpo);

    let mut tablas = vec![
        caso::tabla(
            &cabeceras,
            &censor,
            &nombre,
            bytes.len(),
            &sha256,
            &mut avisos,
        ),
        ruta::tabla(&saltos, &censor, &mut avisos),
        autenticacion::tabla(&auth, identidad.dominio_from(), &censor),
        identidades::tabla(&identidad, &censor),
        dns::tabla(),
        ips::tabla(&ips),
        dominios::tabla(&dominios, &censor),
        iocs::tabla(&ips, &dominios, &identidad, &cuerpo, &censor),
        hallazgos::tabla(&identidad, &saltos, &auth, &cuerpo, &censor),
        bitacora::tabla(),
    ];

    aplicar_limites(&mut tablas, &mut avisos);
    if avisos.len() > MAX_FILAS - 3 {
        let sobran = avisos.len() - (MAX_FILAS - 3);
        avisos.truncate(MAX_FILAS - 3);
        avisos.push(Aviso::nuevo(format!("{sobran} avisos más sin mostrar")));
    }

    let mut informe = Informe {
        archivo: nombre,
        tablas,
    };
    bitacora::registrar(
        &mut informe,
        "Carga de archivo",
        &format!("{} bytes", bytes.len()),
    );
    bitacora::registrar_con_hash(&mut informe, "Cálculo SHA-256", "Calculado", &sha256);
    for aviso in avisos {
        bitacora::registrar(&mut informe, aviso.accion, &censor.limpiar(&aviso.detalle));
    }
    Ok(informe)
}

struct Aviso {
    accion: &'static str,
    detalle: String,
}

impl Aviso {
    fn nuevo(detalle: impl Into<String>) -> Self {
        Self {
            accion: "Aviso de análisis",
            detalle: detalle.into(),
        }
    }

    fn error(detalle: impl Into<String>) -> Self {
        Self {
            accion: "Error de parseo",
            detalle: detalle.into(),
        }
    }
}

fn nombre_base(ruta: &str) -> &str {
    ruta.rsplit(['/', '\\']).next().unwrap_or(ruta)
}

fn recortar(texto: &str, max_bytes: usize) -> &str {
    &texto[..texto.floor_char_boundary(max_bytes)]
}

const MAX_CELDA: usize = 8 * 1024;
const MAX_FILAS: usize = 1_000;
const MARCA_RECORTE: &str = "… [recortado]";

fn recortar_celda(mut valor: String, forzar: bool) -> String {
    if forzar || valor.len() > MAX_CELDA {
        let largo = recortar(&valor, MAX_CELDA - MARCA_RECORTE.len()).len();
        valor.truncate(largo);
        valor.push_str(MARCA_RECORTE);
    }
    valor
}

fn aplicar_limites(tablas: &mut [Tabla], avisos: &mut Vec<Aviso>) {
    for tabla in tablas {
        if tabla.filas.len() > MAX_FILAS {
            tabla.filas.truncate(MAX_FILAS);
            avisos.push(Aviso::nuevo(format!(
                "Hoja {}: solo se muestran {MAX_FILAS} filas",
                tabla.nombre
            )));
        }
        for celda in tabla.filas.iter_mut().flatten() {
            if celda.valor.len() > MAX_CELDA {
                celda.valor = recortar_celda(std::mem::take(&mut celda.valor), false);
            }
        }
    }
}
