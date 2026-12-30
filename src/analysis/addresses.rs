use super::rfc2047;

#[derive(Debug, Default, Clone)]
pub struct Address {
    pub name: String,
    pub address: String,
}

#[derive(Default)]
struct Partial {
    outside: String,
    angle: Option<String>,
    comment: String,
    has_at: bool,
}

impl Partial {
    fn close(&mut self, out: &mut Vec<Address>) {
        let p = std::mem::take(self);
        let outside = p.outside.trim();
        let (address, name) = match p.angle {
            Some(a) => (a.trim().to_owned(), outside.to_owned()),
            None if outside.contains('@') => (outside.to_owned(), p.comment),
            None => (String::new(), outside.to_owned()),
        };
        let name = rfc2047::decode(name.trim()).text;
        if !address.is_empty() || !name.is_empty() {
            out.push(Address { name, address });
        }
    }
}

pub fn list(value: &str) -> Vec<Address> {
    let mut out = Vec::new();
    let mut p = Partial::default();
    let (mut quoted, mut depth, mut in_angle, mut escaped) = (false, 0u32, false, false);
    for c in value.chars() {
        if escaped {
            escaped = false;
        } else if c == '\\' && (quoted || depth > 0) {
            escaped = true;
            continue;
        } else if depth > 0 {
            match c {
                '(' => depth += 1,
                ')' => depth -= 1,
                _ => {}
            }
            if depth > 0 {
                p.comment.push(c);
            }
            continue;
        } else if c == '"' {
            quoted = !quoted;
            continue;
        } else if !quoted {
            match c {
                '(' => {
                    depth = 1;
                    continue;
                }
                '<' => {
                    in_angle = true;
                    p.angle = Some(String::new());
                    continue;
                }
                '>' if in_angle => {
                    in_angle = false;
                    continue;
                }
                ',' | ';' if !in_angle => {
                    p.close(&mut out);
                    continue;
                }
                ':' if !in_angle && !p.has_at => {
                    p.outside.clear();
                    continue;
                }
                _ => {}
            }
        }
        match (&mut p.angle, in_angle) {
            (Some(a), true) => a.push(c),
            _ => {
                p.has_at |= c == '@';
                p.outside.push(c);
            }
        }
    }
    p.close(&mut out);
    out
}
