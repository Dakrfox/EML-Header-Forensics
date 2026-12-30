use super::recortar;

pub enum Pieza<'a> {
    Texto(usize, &'a str),
    Abre(Etiqueta<'a>),
    Cierra(String),
}

pub struct Etiqueta<'a> {
    pub nombre: String,
    resto: &'a str,
}

impl<'a> Etiqueta<'a> {
    pub fn atributos(&self) -> impl Iterator<Item = (&'a str, &'a str)> + use<'a> {
        let mut resto = self.resto;
        std::iter::from_fn(move || {
            let (atributo, sigue) = leer_atributo(resto)?;
            resto = sigue;
            Some(atributo)
        })
    }

    pub fn atributo(&self, nombre: &str) -> Option<&'a str> {
        self.atributos()
            .find(|(n, _)| n.eq_ignore_ascii_case(nombre))
            .map(|(_, v)| v)
    }
}

fn espacio(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\r' | '\x0c')
}

fn leer_atributo(texto: &str) -> Option<((&str, &str), &str)> {
    let texto = texto.trim_start_matches(|c| espacio(c) || c == '/');
    if texto.is_empty() || texto.starts_with('>') {
        return None;
    }
    let primero = texto.chars().next()?.len_utf8();
    let fin = texto[primero..]
        .find(|c| espacio(c) || "/>=".contains(c))
        .map_or(texto.len(), |i| i + primero);
    let (nombre, cola) = texto.split_at(fin);
    let Some(valor) = cola.trim_start_matches(espacio).strip_prefix('=') else {
        return Some(((nombre, ""), cola));
    };
    let valor = valor.trim_start_matches(espacio);
    for comilla in ['"', '\''] {
        if let Some(dentro) = valor.strip_prefix(comilla) {
            let (v, sigue) = dentro.split_once(comilla)?;
            return Some(((nombre, v), sigue));
        }
    }
    let fin = valor
        .find(|c| espacio(c) || c == '>')
        .unwrap_or(valor.len());
    let (v, sigue) = valor.split_at(fin);
    Some(((nombre, v), sigue))
}

fn largo_etiqueta(texto: &str, desde: usize) -> Option<usize> {
    let mut resto = &texto[desde..];
    while let Some((_, sigue)) = leer_atributo(resto) {
        resto = sigue;
    }
    let tras = resto.trim_start_matches(|c| espacio(c) || c == '/');
    if !tras.starts_with('>') {
        return None;
    }
    Some(texto.len() - tras.len() + 1)
}

fn largo_comentario(texto: &str) -> usize {
    let cuerpo = &texto[4..];
    for corto in [">", "->"] {
        if cuerpo.starts_with(corto) {
            return 4 + corto.len();
        }
    }
    let mut desde = 0;
    while let Some(i) = cuerpo[desde..].find("--") {
        let tras = &cuerpo[desde + i + 2..];
        for fin in [">", "!>"] {
            if tras.starts_with(fin) {
                return texto.len() - tras.len() + fin.len();
            }
        }
        desde += i + 1;
    }
    texto.len()
}

fn es_texto_crudo(nombre: &str) -> bool {
    matches!(
        nombre,
        "script" | "style" | "title" | "textarea" | "xmp" | "iframe" | "noembed" | "noframes"
    )
}

fn cierre_crudo(texto: &str, nombre: &str) -> usize {
    texto
        .match_indices("</")
        .map(|(i, _)| i)
        .find(|i| {
            let tras = &texto.as_bytes()[i + 2..];
            tras.get(..nombre.len())
                .is_some_and(|n| n.eq_ignore_ascii_case(nombre.as_bytes()))
                && tras
                    .get(nombre.len())
                    .is_none_or(|b| b" \t\r\n\x0c/>".contains(b))
        })
        .unwrap_or(texto.len())
}

pub fn piezas(html: &str) -> impl Iterator<Item = Pieza<'_>> {
    let mut pos = 0;
    let mut crudo: Option<String> = None;
    std::iter::from_fn(move || {
        loop {
            let resto = html.get(pos..).filter(|r| !r.is_empty())?;
            if let Some(nombre) = crudo.take() {
                pos += cierre_crudo(resto, &nombre);
                continue;
            }
            let bytes = resto.as_bytes();
            let abre = |i: usize| bytes.get(i).is_some_and(u8::is_ascii_alphabetic);
            if bytes[0] != b'<' {
                let largo = resto.find('<').unwrap_or(resto.len());
                let inicio = pos;
                pos += largo;
                return Some(Pieza::Texto(inicio, &resto[..largo]));
            }
            if resto.starts_with("<!--") {
                pos += largo_comentario(resto);
                continue;
            }
            let es_cierre = bytes.get(1) == Some(&b'/');
            let desde = if es_cierre { 2 } else { 1 };
            if abre(desde) {
                let fin_nombre = resto[desde..]
                    .find(|c| espacio(c) || c == '/' || c == '>')
                    .map_or(resto.len(), |i| desde + i);
                let Some(largo) = largo_etiqueta(resto, fin_nombre) else {
                    pos = html.len();
                    return None;
                };
                pos += largo;
                let nombre = recortar(&resto[desde..fin_nombre], 32).to_ascii_lowercase();
                if es_cierre {
                    return Some(Pieza::Cierra(nombre));
                }
                if es_texto_crudo(&nombre) {
                    crudo = Some(nombre.clone());
                }
                let resto = &resto[fin_nombre..largo - 1];
                return Some(Pieza::Abre(Etiqueta { nombre, resto }));
            }
            if es_cierre || matches!(bytes.get(1), Some(b'!' | b'?')) {
                pos += resto.find('>').map_or(resto.len(), |i| i + 1);
                continue;
            }
            let inicio = pos;
            pos += 1;
            return Some(Pieza::Texto(inicio, "<"));
        }
    })
}

pub fn entidades(texto: &str) -> String {
    let mut salida = String::with_capacity(texto.len());
    let mut resto = texto;
    while let Some(i) = resto.find('&') {
        salida.push_str(&resto[..i]);
        resto = &resto[i..];
        let (c, largo) = entidad(resto).unwrap_or(('&', 1));
        salida.push(c);
        resto = &resto[largo..];
    }
    salida.push_str(resto);
    salida
}

fn entidad(texto: &str) -> Option<(char, usize)> {
    let cuerpo = &texto[1..];
    if let Some(numero) = cuerpo.strip_prefix('#') {
        let (base, digitos, prefijo) = match numero.strip_prefix(['x', 'X']) {
            Some(hex) => (16, hex, 3),
            None => (10, numero, 2),
        };
        let largo = digitos
            .bytes()
            .take_while(|b| char::from(*b).is_digit(base))
            .count();
        if largo == 0 {
            return None;
        }
        let codigo = digitos[..largo].chars().fold(0u32, |n, d| {
            n.saturating_mul(base)
                .saturating_add(d.to_digit(base).unwrap_or(0))
        });
        let punto_y_coma = usize::from(digitos[largo..].starts_with(';'));
        let c = char::from_u32(codigo).unwrap_or('\u{FFFD}');
        return Some((c, prefijo + largo + punto_y_coma));
    }
    let ventana = recortar(cuerpo, 10);
    if let Some((nombre, _)) = ventana.split_once(';')
        && let Some(c) = con_nombre(nombre)
    {
        return Some((c, nombre.len() + 2));
    }
    ["amp", "lt", "gt", "quot", "nbsp"]
        .iter()
        .find(|n| cuerpo.starts_with(**n))
        .and_then(|n| Some((con_nombre(n)?, n.len() + 1)))
}

fn con_nombre(nombre: &str) -> Option<char> {
    Some(match nombre {
        "amp" | "AMP" => '&',
        "lt" | "LT" => '<',
        "gt" | "GT" => '>',
        "quot" | "QUOT" => '"',
        "apos" => '\'',
        "nbsp" => '\u{A0}',
        "shy" => '\u{AD}',
        "colon" => ':',
        "sol" => '/',
        "bsol" => '\\',
        "period" => '.',
        "comma" => ',',
        "semi" => ';',
        "quest" => '?',
        "num" => '#',
        "equals" => '=',
        "percnt" => '%',
        "commat" => '@',
        "lowbar" => '_',
        "hyphen" => '‐',
        "dollar" => '$',
        "excl" => '!',
        "plus" => '+',
        "ast" => '*',
        "lpar" => '(',
        "rpar" => ')',
        "lsqb" => '[',
        "rsqb" => ']',
        "Tab" => '\t',
        "NewLine" => '\n',
        _ => return None,
    })
}
