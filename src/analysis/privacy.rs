use super::{
    addresses, defang, domain, encoded::Finder, headers::Headers, received, rfc2047, truncate,
    truncate_cell, urls,
};
use std::collections::HashSet;

const RECIPIENT_HEADERS: &[&str] = &[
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
    addresses: HashSet<String>,
    encoded: Finder,
}

impl Censor {
    pub fn new(headers: &Headers) -> Self {
        let from_headers = RECIPIENT_HEADERS
            .iter()
            .flat_map(|n| headers.all(n))
            .flat_map(addresses::list)
            .map(|d| d.address);
        let from_received = headers.all("received").filter_map(received::recipient);
        let addresses: HashSet<String> = from_headers
            .chain(from_received)
            .filter(|d| d.contains('@'))
            .map(|d| d.to_ascii_lowercase())
            .collect();
        let mut censor = Self {
            encoded: Finder::new(&addresses),
            addresses,
        };
        for h in headers.iter() {
            censor.learn(&h.value);
            censor.learn(&rfc2047::decode(&h.value).text);
        }
        censor
    }

    pub fn learn(&mut self, text: &str) {
        self.encoded.learn(text);
    }

    pub fn is_recipient(&self, address: &str) -> bool {
        self.addresses.contains(&address.to_ascii_lowercase())
    }

    pub fn clean(&self, text: &str) -> String {
        let (text, cut) = window(text);
        let cleaned = defang::defang(&self.censor(&urls::sanitize_in_text(text)));
        truncate_cell(cleaned, cut)
    }

    pub fn censor(&self, text: &str) -> String {
        self.mask_visible(&self.encoded.replace(text))
    }

    fn mask_visible(&self, text: &str) -> String {
        if self.addresses.is_empty() {
            return text.to_owned();
        }
        let bytes = text.as_bytes();
        let mut out = String::with_capacity(text.len());
        let (mut copied, mut i) = (0, 0);
        while i < bytes.len() {
            let width = match bytes[i] {
                b'@' | b'=' => 1,
                b'%' if bytes.get(i + 1..i + 3) == Some(b"40") => 3,
                _ => {
                    i += 1;
                    continue;
                }
            };
            match self.find_match(text, i, width) {
                Some((start, end, mask)) if start >= copied => {
                    out.push_str(&text[copied..start]);
                    out.push_str(&mask);
                    copied = end;
                    i = end;
                }
                _ => i += width,
            }
        }
        out.push_str(&text[copied..]);
        out
    }

    fn find_match(&self, text: &str, sep: usize, width: usize) -> Option<(usize, usize, String)> {
        let bytes = text.as_bytes();
        let from = sep.saturating_sub(MAX_LOCAL);
        let mut start = sep;
        while start > from && is_local_byte(bytes[start - 1]) {
            start -= 1;
        }
        let rest = &bytes[sep + width..];
        let length = rest
            .iter()
            .take(255)
            .take_while(|b| is_domain_byte(**b))
            .count();
        let end = sep + width + length;
        let dom = text.get(sep + width..end)?.trim_end_matches(['.', '-']);
        (start..sep)
            .filter(|s| *s == start || !bytes[s - 1].is_ascii_alphanumeric())
            .find_map(|s| {
                let local = text.get(s..sep)?;
                let address = format!("{local}@{dom}");
                self.is_recipient(&address)
                    .then(|| (s, sep + width + dom.len(), mask(local, dom)))
            })
    }
}

fn is_local_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"._+-'".contains(&b) || !b.is_ascii()
}

fn is_domain_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || !b.is_ascii()
}

fn mask(local: &str, dom: &str) -> String {
    let visible = if local.chars().count() > 2 { 2 } else { 1 };
    let start: String = local.chars().take(visible).collect();
    let dom = dom.to_ascii_lowercase();
    let suffix = domain::suffix(&dom);
    let name = dom
        .strip_suffix(suffix)
        .unwrap_or(&dom)
        .trim_end_matches('.');
    let tail: String = name
        .chars()
        .skip(name.chars().count().saturating_sub(2))
        .collect();
    defang::defang(&format!("{start}***@***{tail}.{suffix}"))
}

const WINDOW: usize = 4 * super::MAX_CELL;

fn window(text: &str) -> (&str, bool) {
    if text.len() <= WINDOW {
        return (text, false);
    }
    let separator = |c: char| c.is_whitespace() || ";,<>".contains(c);
    match truncate(text, WINDOW).rfind(separator) {
        Some(i) if i > 0 => (&text[..i], true),
        _ => (text, false),
    }
}
