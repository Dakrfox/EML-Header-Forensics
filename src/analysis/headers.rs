use super::{Warning, rfc2047};
use std::collections::HashMap;

const MAX_HEADERS: usize = 10_000;

const KNOWN: &[&str] = &[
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

pub struct Header {
    pub name: String,
    pub value: String,
}

pub struct Headers {
    list: Vec<Header>,
    index: HashMap<String, Vec<usize>>,
    malformed: usize,
    truncated: bool,
}

impl Headers {
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let bytes = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes);
        let mut lines = bytes
            .split(|b| *b == b'\n')
            .map(|l| l.strip_suffix(b"\r").unwrap_or(l))
            .skip_while(|l| l.is_empty())
            .peekable();
        lines.next_if(|l| l.starts_with(b"From "));
        split_line(lines.peek()?)?;

        let mut list: Vec<Header> = Vec::new();
        let (mut malformed, mut truncated) = (0, false);
        let mut open = false;
        for line in lines.take_while(|l| !l.is_empty()) {
            if matches!(line.first(), Some(b' ' | b'\t')) {
                if let (true, Some(last)) = (open, list.last_mut()) {
                    last.value.push(' ');
                    last.value.push_str(String::from_utf8_lossy(line).trim());
                }
                continue;
            }
            open = false;
            match split_line(line) {
                Some(_) if list.len() >= MAX_HEADERS => truncated = true,
                Some((name, value)) => {
                    list.push(Header {
                        name: String::from_utf8_lossy(name).into_owned(),
                        value: String::from_utf8_lossy(value).trim().to_owned(),
                    });
                    open = true;
                }
                None => malformed += 1,
            }
        }

        let mut index: HashMap<String, Vec<usize>> = HashMap::new();
        for (i, h) in list.iter().enumerate() {
            index
                .entry(h.name.to_ascii_lowercase())
                .or_default()
                .push(i);
        }
        KNOWN
            .iter()
            .any(|n| index.contains_key(*n))
            .then_some(Self {
                list,
                index,
                malformed,
                truncated,
            })
    }

    pub fn iter(&self) -> impl Iterator<Item = &Header> {
        self.list.iter()
    }

    pub fn all<'a>(&'a self, name: &str) -> impl DoubleEndedIterator<Item = &'a str> + 'a {
        self.index
            .get(name)
            .into_iter()
            .flatten()
            .map(|i| self.list[*i].value.as_str())
    }

    pub fn positions<'a>(&'a self, name: &str) -> impl Iterator<Item = (usize, &'a str)> + 'a {
        self.index
            .get(name)
            .into_iter()
            .flatten()
            .map(|i| (*i, self.list[*i].value.as_str()))
    }

    pub fn first(&self, name: &str) -> Option<&str> {
        self.all(name).next()
    }

    pub fn text(&self, name: &str) -> Option<String> {
        self.first(name).map(|v| rfc2047::decode(v).text)
    }

    pub fn warnings(&self) -> Vec<Warning> {
        let mut warnings = Vec::new();
        if self.malformed > 0 {
            warnings.push(Warning::error(format!(
                "{} malformed header lines, ignored",
                self.malformed
            )));
        }
        if self.truncated {
            warnings.push(Warning::new(format!(
                "Only {MAX_HEADERS} headers were read"
            )));
        }
        for name in ["From", "Date", "Subject", "Message-ID", "Return-Path"] {
            let n = self.all(&name.to_ascii_lowercase()).count();
            if n > 1 {
                warnings.push(Warning::new(format!(
                    "Header {name} repeated {n} times: the first one is used"
                )));
            }
        }
        if self.first("from").is_none() {
            warnings.push(Warning::new("The From header is missing"));
        }
        warnings
    }
}

fn split_line(line: &[u8]) -> Option<(&[u8], &[u8])> {
    let colon = line.iter().position(|b| *b == b':')?;
    let name = line[..colon].trim_ascii_end();
    let valid = !name.is_empty() && name.iter().all(u8::is_ascii_graphic);
    valid.then(|| (name, &line[colon + 1..]))
}
