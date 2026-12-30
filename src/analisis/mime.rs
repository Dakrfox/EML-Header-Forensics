use super::{Aviso, enlaces, hashes, privacidad::Censor};
use mail_parser::MessageParser;

const PRESUPUESTO: usize = 200 * 1024 * 1024;

pub struct Adjunto {
    pub nombre: String,
    pub md5: String,
    pub sha1: String,
    pub sha256: String,
}

#[derive(Default)]
pub struct Cuerpo {
    pub adjuntos: Vec<Adjunto>,
    pub contenido: enlaces::Contenido,
}

pub fn leer(bytes: &[u8], censor: &mut Censor, avisos: &mut Vec<Aviso>) -> Cuerpo {
    let mut cuerpo = Cuerpo::default();
    let parser = MessageParser::new().max_header_size(usize::MAX);
    let Some(mensaje) = parser.parse(bytes) else {
        avisos.push(Aviso::error("No se pudo leer el cuerpo MIME"));
        return cuerpo;
    };
    let mut gastado = 0usize;
    for parte in mensaje.parts() {
        if parte.is_multipart() {
            continue;
        }
        let es_adjunto = parte.is_attachment() || parte.attachment_name().is_some();
        if !es_adjunto && !parte.is_text() {
            continue;
        }
        gastado = gastado.saturating_add(parte.raw_body().len());
        if gastado > PRESUPUESTO {
            avisos.push(Aviso::nuevo(
                "Cuerpo demasiado grande: hay partes sin analizar",
            ));
            break;
        }
        let origen = if es_adjunto {
            let datos = parte.decoded();
            cuerpo.adjuntos.push(Adjunto {
                nombre: parte.attachment_name().unwrap_or("").to_owned(),
                md5: hashes::md5(&datos),
                sha1: hashes::sha1(&datos),
                sha256: hashes::sha256(&datos),
            });
            Some(cuerpo.adjuntos.len())
        } else {
            None
        };
        if let Some(texto) = parte.text() {
            censor.aprender(&texto);
            let es_html = parte.is_content_type("text", "html");
            cuerpo.contenido.analizar(&texto, es_html, origen);
        }
    }
    if cuerpo.contenido.recortado {
        avisos.push(Aviso::nuevo("Demasiados enlaces: lista recortada"));
    }
    cuerpo
}
