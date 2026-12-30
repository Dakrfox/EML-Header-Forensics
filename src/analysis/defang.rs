pub fn defang(text: &str) -> String {
    defang_simple(&defang_ipv6(text))
}

fn defang_simple(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(c) = rest.chars().next() {
        let already_done = rest.starts_with("[.]") || rest.starts_with("[@]");
        let is_http = rest
            .as_bytes()
            .get(..4)
            .is_some_and(|p| p.eq_ignore_ascii_case(b"http"));
        let step = if already_done {
            out.push_str(&rest[..3]);
            3
        } else if is_http {
            let uppercase = rest.as_bytes()[1] == b'T';
            out.push_str(&rest[..1]);
            out.push_str(if uppercase { "XX" } else { "xx" });
            out.push_str(&rest[3..4]);
            4
        } else {
            match c {
                '.' => out.push_str("[.]"),
                '@' => out.push_str("[@]"),
                _ => out.push(c),
            }
            c.len_utf8()
        };
        rest = &rest[step..];
    }
    out
}

fn defang_ipv6(text: &str) -> String {
    let part = |c: char| c.is_ascii_alphanumeric() || c == ':' || c == '.';
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while !rest.is_empty() {
        let length = rest.find(|c| !part(c)).unwrap_or(rest.len());
        let (word, tail) = rest.split_at(length);
        out.push_str(&with_ipv6(word));
        let separators = tail.find(part).unwrap_or(tail.len());
        out.push_str(&tail[..separators]);
        rest = &tail[separators..];
    }
    out
}

fn with_ipv6(word: &str) -> String {
    let prefix = match word.get(..5) {
        Some(p) if p.eq_ignore_ascii_case("ipv6:") => 5,
        _ => 0,
    };
    let mut ip = word[prefix..].trim_end_matches('.');
    if ip.ends_with(':') && !ip.ends_with("::") {
        ip = &ip[..ip.len() - 1];
    }
    let is_ip = ip.len() > 2 && ip.parse::<std::net::Ipv6Addr>().is_ok();
    if !is_ip {
        return word.to_owned();
    }
    let (before, after) = (&word[..prefix], &word[prefix + ip.len()..]);
    format!("{before}{}{after}", ip.replace(':', "[:]"))
}

pub fn defang_ip(ip: &std::net::IpAddr) -> String {
    defang(&ip.to_string())
}
