use super::encoded;

const MAX_WORD: usize = 500;

pub struct Decoded {
    pub text: String,
    pub unknown_charsets: Vec<String>,
}

struct Word {
    charset: String,
    bytes: Vec<u8>,
    length: usize,
}

pub fn decode(input: &str) -> Decoded {
    let mut out = String::with_capacity(input.len());
    let mut unknown = Vec::new();
    let mut pending: Option<(String, Vec<u8>)> = None;
    let mut rest = input;
    while let Some(start) = rest.find("=?") {
        let (before, from) = rest.split_at(start);
        let only_space = pending.is_some() && before.trim().is_empty();
        let word = read_word(from);
        if !only_space || word.is_none() {
            flush(&mut pending, &mut out);
            out.push_str(before);
        }
        let Some(p) = word else {
            out.push_str("=?");
            rest = &from[2..];
            continue;
        };
        if !is_known(&p.charset) {
            flush(&mut pending, &mut out);
            out.push_str(&from[..p.length]);
            out.push_str(" [unknown charset]");
            unknown.push(p.charset);
        } else {
            match &mut pending {
                Some((cs, bytes)) if *cs == p.charset => bytes.extend(p.bytes),
                _ => {
                    flush(&mut pending, &mut out);
                    pending = Some((p.charset, p.bytes));
                }
            }
        }
        rest = &from[p.length..];
    }
    flush(&mut pending, &mut out);
    out.push_str(rest);
    Decoded {
        text: out,
        unknown_charsets: unknown,
    }
}

fn read_word(from: &str) -> Option<Word> {
    let window = super::truncate(from, MAX_WORD);
    let body = window.strip_prefix("=?")?;
    let (charset, body) = body.split_once('?')?;
    let (encoding, body) = body.split_once('?')?;
    if !matches!(encoding, "B" | "b" | "Q" | "q") {
        return None;
    }
    let end = body.find("?=")?;
    let text = &body[..end];
    let bytes = match encoding {
        "B" | "b" => encoded::base64(text),
        "Q" | "q" => q(text),
        _ => return None,
    };
    let charset = charset.split('*').next().unwrap_or(charset);
    Some(Word {
        length: window.len() - body.len() + end + 2,
        charset: charset.to_ascii_lowercase(),
        bytes,
    })
}

fn is_known(charset: &str) -> bool {
    matches!(
        charset,
        "utf-8" | "us-ascii" | "iso-8859-1" | "windows-1252"
    )
}

fn flush(pending: &mut Option<(String, Vec<u8>)>, out: &mut String) {
    let Some((charset, bytes)) = pending.take() else {
        return;
    };
    match charset.as_str() {
        "iso-8859-1" => out.extend(bytes.iter().map(|b| char::from(*b))),
        "windows-1252" => out.extend(bytes.iter().map(|b| cp1252(*b))),
        _ => out.push_str(&String::from_utf8_lossy(&bytes)),
    }
}

fn cp1252(b: u8) -> char {
    const HIGH: [char; 32] = [
        '€', '\u{81}', '‚', 'ƒ', '„', '…', '†', '‡', 'ˆ', '‰', 'Š', '‹', 'Œ', '\u{8d}', 'Ž',
        '\u{8f}', '\u{90}', '‘', '’', '“', '”', '•', '–', '—', '˜', '™', 'š', '›', 'œ', '\u{9d}',
        'ž', 'Ÿ',
    ];
    match b {
        0x80..=0x9F => HIGH[usize::from(b - 0x80)],
        _ => char::from(b),
    }
}

fn q(text: &str) -> Vec<u8> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let hex = bytes
            .get(i + 1..i + 3)
            .and_then(|h| std::str::from_utf8(h).ok())
            .and_then(|h| u8::from_str_radix(h, 16).ok());
        match (bytes[i], hex) {
            (b'=', Some(value)) => {
                out.push(value);
                i += 3;
                continue;
            }
            (b'_', _) => out.push(b' '),
            (b, _) => out.push(b),
        }
        i += 1;
    }
    out
}
