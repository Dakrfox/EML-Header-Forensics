use std::collections::HashSet;

pub const MARCA: &str = "[codificado: contiene la dirección del receptor]";
const MAX_LARGOS: usize = 48;

pub struct Buscador {
    direcciones: HashSet<String>,
    largos_local: Vec<usize>,
    largos_dominio: Vec<usize>,
    vistos: HashSet<String>,
}

impl Buscador {
    pub fn nuevo(direcciones: &HashSet<String>) -> Self {
        let largos = |parte: fn((&str, &str)) -> usize| {
            let mut v: Vec<usize> = direcciones
                .iter()
                .filter_map(|d| d.rsplit_once('@'))
                .map(parte)
                .collect();
            v.sort_unstable();
            v.dedup();
            v.truncate(MAX_LARGOS);
            v
        };
        Self {
            largos_local: largos(|(l, _)| l.len()),
            largos_dominio: largos(|(_, d)| d.len()),
            direcciones: direcciones.clone(),
            vistos: HashSet::new(),
        }
    }

    pub fn aprender(&mut self, texto: &str) {
        let nuevos: Vec<String> = self
            .rangos(texto)
            .into_iter()
            .map(|(i, f)| clave(&texto[i..f]))
            .collect();
        self.vistos.extend(nuevos);
    }

    pub fn sustituir(&self, texto: &str) -> String {
        let mut salida = String::with_capacity(texto.len());
        let mut previo = 0;
        for (inicio, fin) in self.rangos(texto) {
            if inicio >= previo {
                salida.push_str(&texto[previo..inicio]);
                salida.push_str(MARCA);
                previo = fin;
            } else {
                previo = previo.max(fin);
            }
        }
        salida.push_str(&texto[previo..]);
        salida
    }

    fn rangos(&self, texto: &str) -> Vec<(usize, usize)> {
        if self.direcciones.is_empty() {
            return Vec::new();
        }
        let mut salida = Vec::new();
        for (inicio, t) in tramos(texto, |c| {
            !c.is_whitespace() && !"<>\"'()[]{},;/?&=#:".contains(c)
        }) {
            if t.contains('%') && self.contiene(&porciento(t)) {
                salida.push((inicio, inicio + t.len()));
            }
        }
        let base64 = |c: char| c.is_ascii_alphanumeric() || "+/_-".contains(c);
        for (inicio, corrida) in tramos(texto, base64) {
            self.revisar_corrida(texto, inicio, corrida, &mut salida);
        }
        salida.sort_unstable();
        salida
    }

    fn revisar_corrida(
        &self,
        texto: &str,
        inicio: usize,
        corrida: &str,
        salida: &mut Vec<(usize, usize)>,
    ) {
        let con_relleno = |fin: usize| {
            fin + texto[fin..]
                .bytes()
                .take(2)
                .take_while(|b| *b == b'=')
                .count()
        };
        let mut hallado = false;
        let mut desde = inicio;
        for segmento in corrida.split('/') {
            if self.esconde(segmento) {
                salida.push((desde, con_relleno(desde + segmento.len())));
                hallado = true;
            }
            desde += segmento.len() + 1;
        }
        if !hallado && corrida.contains('/') && self.esconde(corrida) {
            salida.push((inicio, con_relleno(inicio + corrida.len())));
        }
    }

    fn esconde(&self, token: &str) -> bool {
        if token.len() < 6 {
            return false;
        }
        if self.vistos.contains(&clave(token)) {
            return true;
        }
        (0..4).any(|d| token.get(d..).is_some_and(|t| self.contiene(&base64(t))))
            || tramos(token, |c| c.is_ascii_hexdigit())
                .any(|(_, h)| (0..2).any(|d| h.get(d..).is_some_and(|h| self.contiene(&hex(h)))))
    }

    fn contiene(&self, bytes: &[u8]) -> bool {
        let bytes = bytes.to_ascii_lowercase();
        let arrobas = bytes.iter().enumerate().filter(|(_, b)| **b == b'@');
        arrobas.into_iter().any(|(i, _)| {
            self.largos_dominio.iter().any(|d| {
                bytes.get(..i + 1 + d).is_some_and(|hasta| {
                    self.largos_local.iter().any(|l| {
                        i.checked_sub(*l)
                            .and_then(|desde| std::str::from_utf8(&hasta[desde..]).ok())
                            .is_some_and(|direccion| self.direcciones.contains(direccion))
                    })
                })
            })
        })
    }
}

fn clave(token: &str) -> String {
    token.trim_end_matches('=').to_ascii_lowercase()
}

fn tramos(texto: &str, vale: impl Fn(char) -> bool) -> impl Iterator<Item = (usize, &str)> {
    let mut resto = texto;
    std::iter::from_fn(move || {
        let desde = resto.find(&vale)?;
        let cola = &resto[desde..];
        let largo = cola.find(|c| !vale(c)).unwrap_or(cola.len());
        let inicio = texto.len() - cola.len();
        resto = &cola[largo..];
        Some((inicio, &cola[..largo]))
    })
}

pub fn base64(texto: &str) -> Vec<u8> {
    let mut salida = Vec::with_capacity(texto.len() * 3 / 4);
    let (mut acumulado, mut bits) = (0u32, 0);
    for c in texto.bytes() {
        let valor = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => continue,
        };
        acumulado = (acumulado << 6) | u32::from(valor);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            salida.push((acumulado >> bits) as u8);
        }
    }
    salida
}

fn hex(texto: &str) -> Vec<u8> {
    let (pares, _) = texto.as_bytes().as_chunks::<2>();
    pares
        .iter()
        .filter_map(|p| u8::from_str_radix(std::str::from_utf8(p).ok()?, 16).ok())
        .collect()
}

fn porciento(texto: &str) -> Vec<u8> {
    let bytes = texto.as_bytes();
    let mut salida = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let codigo = (bytes[i] == b'%')
            .then(|| bytes.get(i + 1..i + 3))
            .flatten()
            .and_then(|h| hex(std::str::from_utf8(h).ok()?).first().copied());
        salida.push(codigo.unwrap_or(bytes[i]));
        i += if codigo.is_some() { 3 } else { 1 };
    }
    salida
}
