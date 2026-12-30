use std::collections::HashSet;

pub const MARK: &str = "[encoded: contains the recipient's address]";
const MAX_LENGTHS: usize = 48;

pub struct Finder {
    addresses: HashSet<String>,
    local_lengths: Vec<usize>,
    domain_lengths: Vec<usize>,
    seen: HashSet<String>,
}

impl Finder {
    pub fn new(addresses: &HashSet<String>) -> Self {
        let lengths = |part: fn((&str, &str)) -> usize| {
            let mut v: Vec<usize> = addresses
                .iter()
                .filter_map(|d| d.rsplit_once('@'))
                .map(part)
                .collect();
            v.sort_unstable();
            v.dedup();
            v.truncate(MAX_LENGTHS);
            v
        };
        Self {
            local_lengths: lengths(|(l, _)| l.len()),
            domain_lengths: lengths(|(_, d)| d.len()),
            addresses: addresses.clone(),
            seen: HashSet::new(),
        }
    }

    pub fn learn(&mut self, text: &str) {
        let found: Vec<String> = self
            .ranges(text)
            .into_iter()
            .map(|(i, f)| key(&text[i..f]))
            .collect();
        self.seen.extend(found);
    }

    pub fn replace(&self, text: &str) -> String {
        let mut out = String::with_capacity(text.len());
        let mut previous = 0;
        for (start, end) in self.ranges(text) {
            if start >= previous {
                out.push_str(&text[previous..start]);
                out.push_str(MARK);
                previous = end;
            } else {
                previous = previous.max(end);
            }
        }
        out.push_str(&text[previous..]);
        out
    }

    fn ranges(&self, text: &str) -> Vec<(usize, usize)> {
        if self.addresses.is_empty() {
            return Vec::new();
        }
        let mut out = Vec::new();
        for (start, t) in spans(text, |c| {
            !c.is_whitespace() && !"<>\"'()[]{},;/?&=#:".contains(c)
        }) {
            if t.contains('%') && self.holds_address(&percent(t)) {
                out.push((start, start + t.len()));
            }
        }
        let base64 = |c: char| c.is_ascii_alphanumeric() || "+/_-".contains(c);
        for (start, run) in spans(text, base64) {
            self.check_run(text, start, run, &mut out);
        }
        out.sort_unstable();
        out
    }

    fn check_run(&self, text: &str, start: usize, run: &str, out: &mut Vec<(usize, usize)>) {
        let with_padding = |end: usize| {
            end + text[end..]
                .bytes()
                .take(2)
                .take_while(|b| *b == b'=')
                .count()
        };
        let mut found = false;
        let mut from = start;
        for segment in run.split('/') {
            if self.hides(segment) {
                out.push((from, with_padding(from + segment.len())));
                found = true;
            }
            from += segment.len() + 1;
        }
        if !found && run.contains('/') && self.hides(run) {
            out.push((start, with_padding(start + run.len())));
        }
    }

    fn hides(&self, token: &str) -> bool {
        if token.len() < 6 {
            return false;
        }
        if self.seen.contains(&key(token)) {
            return true;
        }
        (0..4).any(|d| {
            token
                .get(d..)
                .is_some_and(|t| self.holds_address(&base64(t)))
        }) || spans(token, |c| c.is_ascii_hexdigit())
            .any(|(_, h)| (0..2).any(|d| h.get(d..).is_some_and(|h| self.holds_address(&hex(h)))))
    }

    fn holds_address(&self, bytes: &[u8]) -> bool {
        let bytes = bytes.to_ascii_lowercase();
        let at_signs = bytes.iter().enumerate().filter(|(_, b)| **b == b'@');
        at_signs.into_iter().any(|(i, _)| {
            self.domain_lengths.iter().any(|d| {
                bytes.get(..i + 1 + d).is_some_and(|head| {
                    self.local_lengths.iter().any(|l| {
                        i.checked_sub(*l)
                            .and_then(|from| std::str::from_utf8(&head[from..]).ok())
                            .is_some_and(|address| self.addresses.contains(address))
                    })
                })
            })
        })
    }
}

fn key(token: &str) -> String {
    token.trim_end_matches('=').to_ascii_lowercase()
}

fn spans(text: &str, accepts: impl Fn(char) -> bool) -> impl Iterator<Item = (usize, &str)> {
    let mut rest = text;
    std::iter::from_fn(move || {
        let from = rest.find(&accepts)?;
        let tail = &rest[from..];
        let length = tail.find(|c| !accepts(c)).unwrap_or(tail.len());
        let start = text.len() - tail.len();
        rest = &tail[length..];
        Some((start, &tail[..length]))
    })
}

pub fn base64(text: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len() * 3 / 4);
    let (mut buffer, mut bits) = (0u32, 0);
    for c in text.bytes() {
        let value = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => continue,
        };
        buffer = (buffer << 6) | u32::from(value);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buffer >> bits) as u8);
        }
    }
    out
}

fn hex(text: &str) -> Vec<u8> {
    let (pairs, _) = text.as_bytes().as_chunks::<2>();
    pairs
        .iter()
        .filter_map(|p| u8::from_str_radix(std::str::from_utf8(p).ok()?, 16).ok())
        .collect()
}

fn percent(text: &str) -> Vec<u8> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let code = (bytes[i] == b'%')
            .then(|| bytes.get(i + 1..i + 3))
            .flatten()
            .and_then(|h| hex(std::str::from_utf8(h).ok()?).first().copied());
        out.push(code.unwrap_or(bytes[i]));
        i += if code.is_some() { 3 } else { 1 };
    }
    out
}
