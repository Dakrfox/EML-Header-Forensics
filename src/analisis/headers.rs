use super::{Aviso, rfc2047};
use std::collections::HashMap;

const MAX_HEADERS: usize = 10_000;

const CONOCIDOS: &[&str] = &[
    "from",
    "to",
    "date",
    "subject",
    "received",
    "message-id",
    "return-path",
    "delivered-to",
    "mime-version",
    "content-type",
    "dkim-signature",
    "authentication-results",
    "reply-to",
    "sender",
];

pub struct Cabecera {
    pub nombre: String,
    pub valor: String,
}

pub struct Cabeceras {
    lista: Vec<Cabecera>,
    indice: HashMap<String, Vec<usize>>,
    mal_formadas: usize,
    truncado: bool,
}

impl Cabeceras {
    pub fn leer(bytes: &[u8]) -> Option<Self> {
        let bytes = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes);
        let mut lineas = bytes
            .split(|b| *b == b'\n')
            .map(|l| l.strip_suffix(b"\r").unwrap_or(l))
            .skip_while(|l| l.is_empty())
            .peekable();
        lineas.next_if(|l| l.starts_with(b"From "));
        partir(lineas.peek()?)?;

        let mut lista: Vec<Cabecera> = Vec::new();
        let (mut mal_formadas, mut truncado) = (0, false);
        let mut abierta = false;
        for linea in lineas.take_while(|l| !l.is_empty()) {
            if matches!(linea.first(), Some(b' ' | b'\t')) {
                if let (true, Some(ultima)) = (abierta, lista.last_mut()) {
                    ultima.valor.push(' ');
                    ultima.valor.push_str(String::from_utf8_lossy(linea).trim());
                }
                continue;
            }
            abierta = false;
            match partir(linea) {
                Some(_) if lista.len() >= MAX_HEADERS => truncado = true,
                Some((nombre, valor)) => {
                    lista.push(Cabecera {
                        nombre: String::from_utf8_lossy(nombre).into_owned(),
                        valor: String::from_utf8_lossy(valor).trim().to_owned(),
                    });
                    abierta = true;
                }
                None => mal_formadas += 1,
            }
        }

        let mut indice: HashMap<String, Vec<usize>> = HashMap::new();
        for (i, c) in lista.iter().enumerate() {
            indice
                .entry(c.nombre.to_ascii_lowercase())
                .or_default()
                .push(i);
        }
        CONOCIDOS
            .iter()
            .any(|n| indice.contains_key(*n))
            .then_some(Self {
                lista,
                indice,
                mal_formadas,
                truncado,
            })
    }

    pub fn iter(&self) -> impl Iterator<Item = &Cabecera> {
        self.lista.iter()
    }

    pub fn todos<'a>(&'a self, nombre: &str) -> impl DoubleEndedIterator<Item = &'a str> + 'a {
        self.indice
            .get(nombre)
            .into_iter()
            .flatten()
            .map(|i| self.lista[*i].valor.as_str())
    }

    pub fn posiciones<'a>(&'a self, nombre: &str) -> impl Iterator<Item = (usize, &'a str)> + 'a {
        self.indice
            .get(nombre)
            .into_iter()
            .flatten()
            .map(|i| (*i, self.lista[*i].valor.as_str()))
    }

    pub fn primero(&self, nombre: &str) -> Option<&str> {
        self.todos(nombre).next()
    }

    pub fn texto(&self, nombre: &str) -> Option<String> {
        self.primero(nombre).map(|v| rfc2047::decodificar(v).texto)
    }

    pub fn avisos(&self) -> Vec<Aviso> {
        let mut avisos = Vec::new();
        if self.mal_formadas > 0 {
            avisos.push(Aviso::error(format!(
                "{} líneas de header mal formadas, ignoradas",
                self.mal_formadas
            )));
        }
        if self.truncado {
            avisos.push(Aviso::nuevo(format!(
                "Solo se leyeron {MAX_HEADERS} headers"
            )));
        }
        for nombre in ["From", "Date", "Subject", "Message-ID", "Return-Path"] {
            let n = self.todos(&nombre.to_ascii_lowercase()).count();
            if n > 1 {
                avisos.push(Aviso::nuevo(format!(
                    "Header {nombre} repetido {n} veces: se usa el primero"
                )));
            }
        }
        if self.primero("from").is_none() {
            avisos.push(Aviso::nuevo("Falta el header From"));
        }
        avisos
    }
}

fn partir(linea: &[u8]) -> Option<(&[u8], &[u8])> {
    let dos_puntos = linea.iter().position(|b| *b == b':')?;
    let nombre = linea[..dos_puntos].trim_ascii_end();
    let valido = !nombre.is_empty() && nombre.iter().all(u8::is_ascii_graphic);
    valido.then(|| (nombre, &linea[dos_puntos + 1..]))
}
