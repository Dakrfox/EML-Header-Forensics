use super::headers::Cabeceras;
use std::net::IpAddr;

#[derive(Default)]
pub struct Salto {
    pub by: String,
    pub from: String,
    pub ip: Option<IpAddr>,
    pub fecha: String,
    pub protocolo: String,
    pub envelope_from: Option<String>,
}

enum Pieza<'a> {
    Palabra(&'a str),
    Comentario(&'a str),
}

#[derive(Clone, Copy, PartialEq)]
enum Clausula {
    Ninguna,
    From,
    By,
    With,
    Otra,
}

pub fn leer(cabeceras: &Cabeceras) -> Vec<Salto> {
    cabeceras.todos("received").rev().map(leer_uno).collect()
}

pub fn destinatario(valor: &str) -> Option<String> {
    let mut palabras = piezas(valor).into_iter().filter_map(|p| match p {
        Pieza::Palabra(w) => Some(w),
        Pieza::Comentario(_) => None,
    });
    palabras.find(|w| w.eq_ignore_ascii_case("for"))?;
    let w = palabras.next()?;
    Some(w.trim_matches(['<', '>', ';', '"']).to_owned())
}

fn leer_uno(valor: &str) -> Salto {
    let (cuerpo, fecha) = valor.rsplit_once(';').unwrap_or((valor, ""));
    let mut salto = Salto {
        fecha: fecha.trim().to_owned(),
        ..Salto::default()
    };
    let mut clausula = Clausula::Ninguna;
    let mut protocolo: Vec<&str> = Vec::new();
    let mut emisor = Emisor::default();
    for pieza in piezas(cuerpo) {
        match pieza {
            Pieza::Palabra(w) => match palabra_clave(w) {
                Some(nueva) => clausula = nueva,
                None => match clausula {
                    Clausula::From => {
                        emisor.declarada = emisor.declarada.or_else(|| ip_entre_corchetes(w));
                        if salto.from.is_empty() {
                            salto.from = w.to_owned();
                        }
                    }
                    Clausula::By if salto.by.is_empty() => salto.by = w.to_owned(),
                    Clausula::With if protocolo.len() < 4 => protocolo.push(w),
                    _ => {}
                },
            },
            Pieza::Comentario(c) => {
                salto.envelope_from = salto.envelope_from.or_else(|| envelope_from(c));
                if clausula == Clausula::From {
                    emisor.leer_comentario(c);
                }
                if clausula == Clausula::With {
                    clausula = Clausula::Otra;
                }
            }
        }
    }
    salto.ip = emisor.ip();
    if let Some(helo) = emisor.helo {
        salto.from = format!("{} ({helo})", salto.from);
    }
    salto.envelope_from = salto.envelope_from.or_else(|| envelope_from(cuerpo));
    salto.protocolo = protocolo.join(" ");
    if let Some(tls) = version_tls(cuerpo) {
        if !salto.protocolo.is_empty() {
            salto.protocolo.push(' ');
        }
        salto.protocolo.push_str(&format!("({tls})"));
    }
    salto
}

#[derive(Default)]
struct Emisor<'a> {
    declarada: Option<IpAddr>,
    primera: Option<IpAddr>,
    ultima: Option<IpAddr>,
    estilo_qmail: bool,
    helo: Option<&'a str>,
}

impl<'a> Emisor<'a> {
    fn leer_comentario(&mut self, c: &'a str) {
        let mut palabras = c.split_whitespace().peekable();
        let es_helo = palabras
            .peek()
            .is_some_and(|w| w.eq_ignore_ascii_case("helo") || w.eq_ignore_ascii_case("ehlo"));
        if self.helo.is_none() && (es_helo || c.to_ascii_lowercase().contains("helo=")) {
            self.helo = Some(c);
        }
        if es_helo {
            self.estilo_qmail = true;
            return;
        }
        if let Some(ip) = ip_del_receptor(c) {
            self.primera = self.primera.or(Some(ip));
            self.ultima = Some(ip);
        }
    }

    fn ip(&self) -> Option<IpAddr> {
        let comentario = if self.estilo_qmail {
            self.ultima
        } else {
            self.primera
        };
        comentario.or(self.declarada)
    }
}

fn ip_del_receptor(c: &str) -> Option<IpAddr> {
    let palabras = || {
        c.split_whitespace().filter(|w| {
            let w = w.to_ascii_lowercase();
            !["helo=", "ehlo=", "ident="]
                .iter()
                .any(|p| w.starts_with(p))
        })
    };
    palabras()
        .find_map(ip_entre_corchetes)
        .or_else(|| palabras().find_map(|w| leer_ip(w.rsplit('@').next().unwrap_or(w))))
}

fn palabra_clave(w: &str) -> Option<Clausula> {
    Some(match w.to_ascii_lowercase().as_str() {
        "from" => Clausula::From,
        "by" => Clausula::By,
        "with" => Clausula::With,
        "id" | "for" | "via" => Clausula::Otra,
        _ => return None,
    })
}

fn piezas(texto: &str) -> Vec<Pieza<'_>> {
    let mut salida = Vec::new();
    let (mut nivel, mut inicio) = (0u32, 0);
    for (i, c) in texto.char_indices() {
        let corta = match c {
            '(' => {
                nivel += 1;
                nivel == 1
            }
            ')' if nivel > 0 => {
                nivel -= 1;
                if nivel == 0 {
                    salida.push(Pieza::Comentario(&texto[inicio..i]));
                    inicio = i + 1;
                }
                continue;
            }
            _ => nivel == 0 && c.is_whitespace(),
        };
        if corta {
            if i > inicio {
                salida.push(Pieza::Palabra(&texto[inicio..i]));
            }
            inicio = i + c.len_utf8();
        }
    }
    if let Some(resto) = texto.get(inicio..).filter(|r| !r.is_empty()) {
        salida.push(match nivel {
            0 => Pieza::Palabra(resto),
            _ => Pieza::Comentario(resto),
        });
    }
    salida
}

pub fn leer_ip(texto: &str) -> Option<IpAddr> {
    let t = texto.trim_matches(['[', ']', '(', ')', ';', ',', '"', ' ']);
    let sin_prefijo = match t.get(..5) {
        Some(p) if p.eq_ignore_ascii_case("ipv6:") => &t[5..],
        _ => t,
    };
    sin_prefijo.parse().ok()
}

fn ip_entre_corchetes(texto: &str) -> Option<IpAddr> {
    texto
        .split('[')
        .skip(1)
        .filter_map(|trozo| trozo.split_once(']'))
        .find_map(|(dentro, _)| leer_ip(dentro))
}

fn envelope_from(texto: &str) -> Option<String> {
    let minusculas = texto.to_ascii_lowercase();
    let i = minusculas.find("envelope-from")? + "envelope-from".len();
    let resto = texto[i..].trim_start_matches([' ', '=', ':']);
    let valor = resto.split([' ', ';', ')']).next()?;
    let valor = valor.trim_matches(['"', '\'']);
    (!valor.is_empty()).then(|| valor.to_owned())
}

fn version_tls(texto: &str) -> Option<&str> {
    texto
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '.' || c == '_'))
        .find(|w| {
            let resto = w.strip_prefix("TLS").map(|r| r.trim_start_matches('v'));
            resto.is_some_and(|r| r.is_empty() || r.starts_with(|c: char| c.is_ascii_digit()))
        })
}
