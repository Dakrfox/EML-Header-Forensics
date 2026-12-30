use super::{
    codificado::Buscador, defang, direcciones, dominio, headers::Cabeceras, recibidos, recortar,
    recortar_celda, rfc2047, urls,
};
use std::collections::HashSet;

const DESTINATARIOS: &[&str] = &[
    "to",
    "delivered-to",
    "cc",
    "bcc",
    "x-original-to",
    "x-delivered-to",
    "envelope-to",
    "x-envelope-to",
];
const MAX_LOCAL: usize = 128;

pub struct Censor {
    direcciones: HashSet<String>,
    codificadas: Buscador,
}

impl Censor {
    pub fn nuevo(cabeceras: &Cabeceras) -> Self {
        let de_headers = DESTINATARIOS
            .iter()
            .flat_map(|n| cabeceras.todos(n))
            .flat_map(direcciones::lista)
            .map(|d| d.direccion);
        let de_received = cabeceras
            .todos("received")
            .filter_map(recibidos::destinatario);
        let direcciones: HashSet<String> = de_headers
            .chain(de_received)
            .filter(|d| d.contains('@'))
            .map(|d| d.to_ascii_lowercase())
            .collect();
        let mut censor = Self {
            codificadas: Buscador::nuevo(&direcciones),
            direcciones,
        };
        for h in cabeceras.iter() {
            censor.aprender(&h.valor);
            censor.aprender(&rfc2047::decodificar(&h.valor).texto);
        }
        censor
    }

    pub fn aprender(&mut self, texto: &str) {
        self.codificadas.aprender(texto);
    }

    pub fn es_destinatario(&self, direccion: &str) -> bool {
        self.direcciones.contains(&direccion.to_ascii_lowercase())
    }

    pub fn limpiar(&self, texto: &str) -> String {
        let (texto, cortado) = ventana(texto);
        let limpio = defang::defang(&self.censurar(&urls::sanear_en_texto(texto)));
        recortar_celda(limpio, cortado)
    }

    pub fn censurar(&self, texto: &str) -> String {
        self.enmascarar_visibles(&self.codificadas.sustituir(texto))
    }

    fn enmascarar_visibles(&self, texto: &str) -> String {
        if self.direcciones.is_empty() {
            return texto.to_owned();
        }
        let bytes = texto.as_bytes();
        let mut salida = String::with_capacity(texto.len());
        let (mut copiado, mut i) = (0, 0);
        while i < bytes.len() {
            let ancho = match bytes[i] {
                b'@' | b'=' => 1,
                b'%' if bytes.get(i + 1..i + 3) == Some(b"40") => 3,
                _ => {
                    i += 1;
                    continue;
                }
            };
            match self.coincidencia(texto, i, ancho) {
                Some((inicio, fin, mascara)) if inicio >= copiado => {
                    salida.push_str(&texto[copiado..inicio]);
                    salida.push_str(&mascara);
                    copiado = fin;
                    i = fin;
                }
                _ => i += ancho,
            }
        }
        salida.push_str(&texto[copiado..]);
        salida
    }

    fn coincidencia(
        &self,
        texto: &str,
        sep: usize,
        ancho: usize,
    ) -> Option<(usize, usize, String)> {
        let bytes = texto.as_bytes();
        let desde = sep.saturating_sub(MAX_LOCAL);
        let mut inicio = sep;
        while inicio > desde && es_local(bytes[inicio - 1]) {
            inicio -= 1;
        }
        let resto = &bytes[sep + ancho..];
        let largo = resto
            .iter()
            .take(255)
            .take_while(|b| es_dominio(**b))
            .count();
        let fin = sep + ancho + largo;
        let dom = texto.get(sep + ancho..fin)?.trim_end_matches(['.', '-']);
        (inicio..sep)
            .filter(|s| *s == inicio || !bytes[s - 1].is_ascii_alphanumeric())
            .find_map(|s| {
                let local = texto.get(s..sep)?;
                let direccion = format!("{local}@{dom}");
                self.es_destinatario(&direccion)
                    .then(|| (s, sep + ancho + dom.len(), enmascarar(local, dom)))
            })
    }
}

fn es_local(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"._+-'".contains(&b) || !b.is_ascii()
}

fn es_dominio(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || !b.is_ascii()
}

fn enmascarar(local: &str, dom: &str) -> String {
    let visibles = if local.chars().count() > 2 { 2 } else { 1 };
    let inicio: String = local.chars().take(visibles).collect();
    let dom = dom.to_ascii_lowercase();
    let sufijo = dominio::sufijo(&dom);
    let nombre = dom
        .strip_suffix(sufijo)
        .unwrap_or(&dom)
        .trim_end_matches('.');
    let cola: String = nombre
        .chars()
        .skip(nombre.chars().count().saturating_sub(2))
        .collect();
    defang::defang(&format!("{inicio}***@***{cola}.{sufijo}"))
}

const VENTANA: usize = 4 * super::MAX_CELDA;

fn ventana(texto: &str) -> (&str, bool) {
    if texto.len() <= VENTANA {
        return (texto, false);
    }
    let separador = |c: char| c.is_whitespace() || ";,<>".contains(c);
    match recortar(texto, VENTANA).rfind(separador) {
        Some(i) if i > 0 => (&texto[..i], true),
        _ => (texto, false),
    }
}
