use super::truncate;

pub enum Piece<'a> {
    Text(usize, &'a str),
    Open(Tag<'a>),
    Close(String),
}

pub struct Tag<'a> {
    pub name: String,
    rest: &'a str,
}

impl<'a> Tag<'a> {
    pub fn attributes(&self) -> impl Iterator<Item = (&'a str, &'a str)> + use<'a> {
        let mut rest = self.rest;
        std::iter::from_fn(move || {
            let (attribute, next) = read_attribute(rest)?;
            rest = next;
            Some(attribute)
        })
    }

    pub fn attribute(&self, name: &str) -> Option<&'a str> {
        self.attributes()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v)
    }
}

fn is_space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\r' | '\x0c')
}

fn read_attribute(text: &str) -> Option<((&str, &str), &str)> {
    let text = text.trim_start_matches(|c| is_space(c) || c == '/');
    if text.is_empty() || text.starts_with('>') {
        return None;
    }
    let first = text.chars().next()?.len_utf8();
    let end = text[first..]
        .find(|c| is_space(c) || "/>=".contains(c))
        .map_or(text.len(), |i| i + first);
    let (name, tail) = text.split_at(end);
    let Some(value) = tail.trim_start_matches(is_space).strip_prefix('=') else {
        return Some(((name, ""), tail));
    };
    let value = value.trim_start_matches(is_space);
    for quote in ['"', '\''] {
        if let Some(inside) = value.strip_prefix(quote) {
            let (v, next) = inside.split_once(quote)?;
            return Some(((name, v), next));
        }
    }
    let end = value
        .find(|c| is_space(c) || c == '>')
        .unwrap_or(value.len());
    let (v, next) = value.split_at(end);
    Some(((name, v), next))
}

fn tag_length(text: &str, from: usize) -> Option<usize> {
    let mut rest = &text[from..];
    while let Some((_, next)) = read_attribute(rest) {
        rest = next;
    }
    let after = rest.trim_start_matches(|c| is_space(c) || c == '/');
    if !after.starts_with('>') {
        return None;
    }
    Some(text.len() - after.len() + 1)
}

fn comment_length(text: &str) -> usize {
    let body = &text[4..];
    for short in [">", "->"] {
        if body.starts_with(short) {
            return 4 + short.len();
        }
    }
    let mut from = 0;
    while let Some(i) = body[from..].find("--") {
        let after = &body[from + i + 2..];
        for end in [">", "!>"] {
            if after.starts_with(end) {
                return text.len() - after.len() + end.len();
            }
        }
        from += i + 1;
    }
    text.len()
}

fn is_raw_text(name: &str) -> bool {
    matches!(
        name,
        "script" | "style" | "title" | "textarea" | "xmp" | "iframe" | "noembed" | "noframes"
    )
}

fn raw_close(text: &str, name: &str) -> usize {
    text.match_indices("</")
        .map(|(i, _)| i)
        .find(|i| {
            let after = &text.as_bytes()[i + 2..];
            after
                .get(..name.len())
                .is_some_and(|n| n.eq_ignore_ascii_case(name.as_bytes()))
                && after
                    .get(name.len())
                    .is_none_or(|b| b" \t\r\n\x0c/>".contains(b))
        })
        .unwrap_or(text.len())
}

pub fn pieces(html: &str) -> impl Iterator<Item = Piece<'_>> {
    let mut pos = 0;
    let mut raw: Option<String> = None;
    std::iter::from_fn(move || {
        loop {
            let rest = html.get(pos..).filter(|r| !r.is_empty())?;
            if let Some(name) = raw.take() {
                pos += raw_close(rest, &name);
                continue;
            }
            let bytes = rest.as_bytes();
            let starts_name = |i: usize| bytes.get(i).is_some_and(u8::is_ascii_alphabetic);
            if bytes[0] != b'<' {
                let length = rest.find('<').unwrap_or(rest.len());
                let start = pos;
                pos += length;
                return Some(Piece::Text(start, &rest[..length]));
            }
            if rest.starts_with("<!--") {
                pos += comment_length(rest);
                continue;
            }
            let is_close = bytes.get(1) == Some(&b'/');
            let from = if is_close { 2 } else { 1 };
            if starts_name(from) {
                let name_end = rest[from..]
                    .find(|c| is_space(c) || c == '/' || c == '>')
                    .map_or(rest.len(), |i| from + i);
                let Some(length) = tag_length(rest, name_end) else {
                    pos = html.len();
                    return None;
                };
                pos += length;
                let name = truncate(&rest[from..name_end], 32).to_ascii_lowercase();
                if is_close {
                    return Some(Piece::Close(name));
                }
                if is_raw_text(&name) {
                    raw = Some(name.clone());
                }
                let rest = &rest[name_end..length - 1];
                return Some(Piece::Open(Tag { name, rest }));
            }
            if is_close || matches!(bytes.get(1), Some(b'!' | b'?')) {
                pos += rest.find('>').map_or(rest.len(), |i| i + 1);
                continue;
            }
            let start = pos;
            pos += 1;
            return Some(Piece::Text(start, "<"));
        }
    })
}

pub fn entities(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        rest = &rest[i..];
        let (c, length) = entity(rest).unwrap_or(('&', 1));
        out.push(c);
        rest = &rest[length..];
    }
    out.push_str(rest);
    out
}

fn entity(text: &str) -> Option<(char, usize)> {
    let body = &text[1..];
    if let Some(number) = body.strip_prefix('#') {
        let (base, digits, prefix) = match number.strip_prefix(['x', 'X']) {
            Some(hex) => (16, hex, 3),
            None => (10, number, 2),
        };
        let length = digits
            .bytes()
            .take_while(|b| char::from(*b).is_digit(base))
            .count();
        if length == 0 {
            return None;
        }
        let code = digits[..length].chars().fold(0u32, |n, d| {
            n.saturating_mul(base)
                .saturating_add(d.to_digit(base).unwrap_or(0))
        });
        let semicolon = usize::from(digits[length..].starts_with(';'));
        let c = char::from_u32(code).unwrap_or('\u{FFFD}');
        return Some((c, prefix + length + semicolon));
    }
    let window = truncate(body, 10);
    if let Some((name, _)) = window.split_once(';')
        && let Some(c) = named(name)
    {
        return Some((c, name.len() + 2));
    }
    ["amp", "lt", "gt", "quot", "nbsp"]
        .iter()
        .find(|n| body.starts_with(**n))
        .and_then(|n| Some((named(n)?, n.len() + 1)))
}

fn named(name: &str) -> Option<char> {
    Some(match name {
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
