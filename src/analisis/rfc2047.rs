use super::codificado;

const MAX_PALABRA: usize = 500;

pub struct Decodificado {
    pub texto: String,
    pub charsets_desconocidos: Vec<String>,
}

struct Palabra {
    charset: String,
    bytes: Vec<u8>,
    largo: usize,
}

pub fn decodificar(entrada: &str) -> Decodificado {
    let mut salida = String::with_capacity(entrada.len());
    let mut desconocidos = Vec::new();
    let mut pendiente: Option<(String, Vec<u8>)> = None;
    let mut resto = entrada;
    while let Some(inicio) = resto.find("=?") {
        let (antes, desde) = resto.split_at(inicio);
        let solo_espacio = pendiente.is_some() && antes.trim().is_empty();
        let palabra = leer_palabra(desde);
        if !solo_espacio || palabra.is_none() {
            volcar(&mut pendiente, &mut salida);
            salida.push_str(antes);
        }
        let Some(p) = palabra else {
            salida.push_str("=?");
            resto = &desde[2..];
            continue;
        };
        if !conocido(&p.charset) {
            volcar(&mut pendiente, &mut salida);
            salida.push_str(&desde[..p.largo]);
            salida.push_str(" [charset desconocido]");
            desconocidos.push(p.charset);
        } else {
            match &mut pendiente {
                Some((cs, bytes)) if *cs == p.charset => bytes.extend(p.bytes),
                _ => {
                    volcar(&mut pendiente, &mut salida);
                    pendiente = Some((p.charset, p.bytes));
                }
            }
        }
        resto = &desde[p.largo..];
    }
    volcar(&mut pendiente, &mut salida);
    salida.push_str(resto);
    Decodificado {
        texto: salida,
        charsets_desconocidos: desconocidos,
    }
}

fn leer_palabra(desde: &str) -> Option<Palabra> {
    let ventana = super::recortar(desde, MAX_PALABRA);
    let cuerpo = ventana.strip_prefix("=?")?;
    let (charset, cuerpo) = cuerpo.split_once('?')?;
    let (codificacion, cuerpo) = cuerpo.split_once('?')?;
    if !matches!(codificacion, "B" | "b" | "Q" | "q") {
        return None;
    }
    let fin = cuerpo.find("?=")?;
    let texto = &cuerpo[..fin];
    let bytes = match codificacion {
        "B" | "b" => codificado::base64(texto),
        "Q" | "q" => q(texto),
        _ => return None,
    };
    let charset = charset.split('*').next().unwrap_or(charset);
    Some(Palabra {
        largo: ventana.len() - cuerpo.len() + fin + 2,
        charset: charset.to_ascii_lowercase(),
        bytes,
    })
}

fn conocido(charset: &str) -> bool {
    matches!(
        charset,
        "utf-8" | "us-ascii" | "iso-8859-1" | "windows-1252"
    )
}

fn volcar(pendiente: &mut Option<(String, Vec<u8>)>, salida: &mut String) {
    let Some((charset, bytes)) = pendiente.take() else {
        return;
    };
    match charset.as_str() {
        "iso-8859-1" => salida.extend(bytes.iter().map(|b| char::from(*b))),
        "windows-1252" => salida.extend(bytes.iter().map(|b| cp1252(*b))),
        _ => salida.push_str(&String::from_utf8_lossy(&bytes)),
    }
}

fn cp1252(b: u8) -> char {
    const ALTOS: [char; 32] = [
        '€', '\u{81}', '‚', 'ƒ', '„', '…', '†', '‡', 'ˆ', '‰', 'Š', '‹', 'Œ', '\u{8d}', 'Ž',
        '\u{8f}', '\u{90}', '‘', '’', '“', '”', '•', '–', '—', '˜', '™', 'š', '›', 'œ', '\u{9d}',
        'ž', 'Ÿ',
    ];
    match b {
        0x80..=0x9F => ALTOS[usize::from(b - 0x80)],
        _ => char::from(b),
    }
}

fn q(texto: &str) -> Vec<u8> {
    let bytes = texto.as_bytes();
    let mut salida = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let hex = bytes
            .get(i + 1..i + 3)
            .and_then(|h| std::str::from_utf8(h).ok())
            .and_then(|h| u8::from_str_radix(h, 16).ok());
        match (bytes[i], hex) {
            (b'=', Some(valor)) => {
                salida.push(valor);
                i += 3;
                continue;
            }
            (b'_', _) => salida.push(b' '),
            (b, _) => salida.push(b),
        }
        i += 1;
    }
    salida
}
