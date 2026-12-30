use super::headers::Headers;
use std::net::IpAddr;

#[derive(Default)]
pub struct Hop {
    pub by: String,
    pub from: String,
    pub ip: Option<IpAddr>,
    pub date: String,
    pub protocol: String,
    pub envelope_from: Option<String>,
}

enum Piece<'a> {
    Word(&'a str),
    Comment(&'a str),
}

#[derive(Clone, Copy, PartialEq)]
enum Clause {
    None,
    From,
    By,
    With,
    Other,
}

pub fn parse(headers: &Headers) -> Vec<Hop> {
    headers.all("received").rev().map(parse_one).collect()
}

pub fn recipient(value: &str) -> Option<String> {
    let mut words = pieces(value).into_iter().filter_map(|p| match p {
        Piece::Word(w) => Some(w),
        Piece::Comment(_) => None,
    });
    words.find(|w| w.eq_ignore_ascii_case("for"))?;
    let w = words.next()?;
    Some(w.trim_matches(['<', '>', ';', '"']).to_owned())
}

fn parse_one(value: &str) -> Hop {
    let (body, date) = value.rsplit_once(';').unwrap_or((value, ""));
    let mut hop = Hop {
        date: date.trim().to_owned(),
        ..Hop::default()
    };
    let mut clause = Clause::None;
    let mut protocol: Vec<&str> = Vec::new();
    let mut sender = Sender::default();
    for piece in pieces(body) {
        match piece {
            Piece::Word(w) => match keyword(w) {
                Some(next) => clause = next,
                None => match clause {
                    Clause::From => {
                        sender.declared = sender.declared.or_else(|| bracketed_ip(w));
                        if hop.from.is_empty() {
                            hop.from = w.to_owned();
                        }
                    }
                    Clause::By if hop.by.is_empty() => hop.by = w.to_owned(),
                    Clause::With if protocol.len() < 4 => protocol.push(w),
                    _ => {}
                },
            },
            Piece::Comment(c) => {
                hop.envelope_from = hop.envelope_from.or_else(|| envelope_from(c));
                if clause == Clause::From {
                    sender.read_comment(c);
                }
                if clause == Clause::With {
                    clause = Clause::Other;
                }
            }
        }
    }
    hop.ip = sender.ip();
    if let Some(helo) = sender.helo {
        hop.from = format!("{} ({helo})", hop.from);
    }
    hop.envelope_from = hop.envelope_from.or_else(|| envelope_from(body));
    hop.protocol = protocol.join(" ");
    if let Some(tls) = tls_version(body) {
        if !hop.protocol.is_empty() {
            hop.protocol.push(' ');
        }
        hop.protocol.push_str(&format!("({tls})"));
    }
    hop
}

#[derive(Default)]
struct Sender<'a> {
    declared: Option<IpAddr>,
    first: Option<IpAddr>,
    last: Option<IpAddr>,
    qmail_style: bool,
    helo: Option<&'a str>,
}

impl<'a> Sender<'a> {
    fn read_comment(&mut self, c: &'a str) {
        let mut words = c.split_whitespace().peekable();
        let is_helo = words
            .peek()
            .is_some_and(|w| w.eq_ignore_ascii_case("helo") || w.eq_ignore_ascii_case("ehlo"));
        if self.helo.is_none() && (is_helo || c.to_ascii_lowercase().contains("helo=")) {
            self.helo = Some(c);
        }
        if is_helo {
            self.qmail_style = true;
            return;
        }
        if let Some(ip) = receiver_ip(c) {
            self.first = self.first.or(Some(ip));
            self.last = Some(ip);
        }
    }

    fn ip(&self) -> Option<IpAddr> {
        let from_comment = if self.qmail_style {
            self.last
        } else {
            self.first
        };
        from_comment.or(self.declared)
    }
}

fn receiver_ip(c: &str) -> Option<IpAddr> {
    let words = || {
        c.split_whitespace().filter(|w| {
            let w = w.to_ascii_lowercase();
            !["helo=", "ehlo=", "ident="]
                .iter()
                .any(|p| w.starts_with(p))
        })
    };
    words()
        .find_map(bracketed_ip)
        .or_else(|| words().find_map(|w| parse_ip(w.rsplit('@').next().unwrap_or(w))))
}

fn keyword(w: &str) -> Option<Clause> {
    Some(match w.to_ascii_lowercase().as_str() {
        "from" => Clause::From,
        "by" => Clause::By,
        "with" => Clause::With,
        "id" | "for" | "via" => Clause::Other,
        _ => return None,
    })
}

fn pieces(text: &str) -> Vec<Piece<'_>> {
    let mut out = Vec::new();
    let (mut depth, mut start) = (0u32, 0);
    for (i, c) in text.char_indices() {
        let breaks = match c {
            '(' => {
                depth += 1;
                depth == 1
            }
            ')' if depth > 0 => {
                depth -= 1;
                if depth == 0 {
                    out.push(Piece::Comment(&text[start..i]));
                    start = i + 1;
                }
                continue;
            }
            _ => depth == 0 && c.is_whitespace(),
        };
        if breaks {
            if i > start {
                out.push(Piece::Word(&text[start..i]));
            }
            start = i + c.len_utf8();
        }
    }
    if let Some(rest) = text.get(start..).filter(|r| !r.is_empty()) {
        out.push(match depth {
            0 => Piece::Word(rest),
            _ => Piece::Comment(rest),
        });
    }
    out
}

pub fn parse_ip(text: &str) -> Option<IpAddr> {
    let t = text.trim_matches(['[', ']', '(', ')', ';', ',', '"', ' ']);
    let without_prefix = match t.get(..5) {
        Some(p) if p.eq_ignore_ascii_case("ipv6:") => &t[5..],
        _ => t,
    };
    without_prefix.parse().ok()
}

fn bracketed_ip(text: &str) -> Option<IpAddr> {
    text.split('[')
        .skip(1)
        .filter_map(|chunk| chunk.split_once(']'))
        .find_map(|(inside, _)| parse_ip(inside))
}

fn envelope_from(text: &str) -> Option<String> {
    let lowercase = text.to_ascii_lowercase();
    let i = lowercase.find("envelope-from")? + "envelope-from".len();
    let rest = text[i..].trim_start_matches([' ', '=', ':']);
    let value = rest.split([' ', ';', ')']).next()?;
    let value = value.trim_matches(['"', '\'']);
    (!value.is_empty()).then(|| value.to_owned())
}

fn tls_version(text: &str) -> Option<&str> {
    text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '.' || c == '_'))
        .find(|w| {
            let rest = w.strip_prefix("TLS").map(|r| r.trim_start_matches('v'));
            rest.is_some_and(|r| r.is_empty() || r.starts_with(|c: char| c.is_ascii_digit()))
        })
}
