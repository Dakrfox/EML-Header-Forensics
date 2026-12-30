pub const OMITTED: &str = "?[parameters omitted]";

fn next_url(bytes: &[u8], mut from: usize) -> Option<usize> {
    while from + 7 <= bytes.len() {
        let tail = &bytes[from..];
        let starts = |p: &[u8]| {
            tail.get(..p.len())
                .is_some_and(|c| c.eq_ignore_ascii_case(p))
        };
        if starts(b"http://") || starts(b"https://") {
            return Some(from);
        }
        from += 1;
    }
    None
}

pub fn ranges(text: &str) -> impl Iterator<Item = (usize, usize)> + '_ {
    let mut from = 0;
    std::iter::from_fn(move || {
        let start = next_url(text.as_bytes(), from)?;
        let rest = &text[start..];
        let breaks = |c: char| c.is_whitespace() || c.is_control() || "<>\"'`".contains(c);
        let scheme = rest.find("://").map_or(0, |i| i + 3);
        let authority = rest[scheme..]
            .find(|c| breaks(c) || "/\\?#".contains(c))
            .map_or(rest.len(), |i| scheme + i);
        let valid = valid_end(&rest[..authority]);
        let length = if valid < authority {
            valid
        } else {
            rest[authority..]
                .find(breaks)
                .map_or(rest.len(), |i| authority + i)
        };
        let length = text[start..start + length]
            .trim_end_matches(['.', ',', ';', ':', ')', '}', '!', '?', '…', '”', '’', '»'])
            .len();
        let mut url = &text[start..start + length];
        if !url.contains('[') {
            url = url.trim_end_matches(']');
        }
        let length = url.len();
        from = start + length.max(1);
        Some((start, start + length))
    })
}

pub fn sanitize(url: &str) -> String {
    let (head, has_tail) = match url.find(['?', '#']) {
        Some(i) => (&url[..i], true),
        None => (url, false),
    };
    let mut out = match head.split_once("://") {
        Some((scheme, rest)) => {
            let end = rest.find(['/', '\\']).unwrap_or(rest.len());
            let (authority, path) = rest.split_at(end);
            let host = authority.rsplit('@').next().unwrap_or(authority);
            format!("{scheme}://{host}{path}")
        }
        None => head.to_owned(),
    };
    if has_tail {
        out.push_str(OMITTED);
    }
    out
}

pub fn sanitize_in_text(text: &str) -> String {
    let chunks: Vec<String> = text.split(OMITTED).map(sanitize_span).collect();
    chunks.join(OMITTED)
}

fn sanitize_span(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut previous = 0;
    for (start, end) in ranges(text) {
        out.push_str(&text[previous..start]);
        out.push_str(&sanitize(&text[start..end]));
        previous = end;
    }
    out.push_str(&text[previous..]);
    sanitize_mailto(&out)
}

fn sanitize_mailto(text: &str) -> String {
    let lowercase = text.to_ascii_lowercase();
    let mut out = String::with_capacity(text.len());
    let mut previous = 0;
    for (start, _) in lowercase.match_indices("mailto:") {
        if start < previous {
            continue;
        }
        let end = text[start..]
            .find(|c: char| c.is_whitespace() || "<>\"',;".contains(c))
            .map_or(text.len(), |i| start + i);
        out.push_str(&text[previous..start]);
        out.push_str(&sanitize(&text[start..end]));
        previous = end;
    }
    out.push_str(&text[previous..]);
    out
}

pub fn host(url: &str) -> Option<String> {
    let (_, rest) = url.split_once("://")?;
    let rest = &url[url.len() - rest.len()..valid_end(url).max(url.len() - rest.len())];
    let authority = rest.split(['/', '\\', '?', '#']).next()?;
    let host = authority.rsplit('@').next()?;
    let host = match host.strip_prefix('[') {
        Some(v6) => v6.split(']').next()?,
        None => host.split(':').next()?,
    };
    let host = host.trim_end_matches('.').to_lowercase();
    (!host.is_empty()).then_some(host)
}

fn valid_end(url: &str) -> usize {
    let Some(scheme) = url.find("://").map(|i| i + 3) else {
        return url.len();
    };
    let rest = &url[scheme..];
    let authority = &rest[..rest.find(['/', '\\', '?', '#']).unwrap_or(rest.len())];
    let host = authority.rfind('@').map_or(0, |i| i + 1);
    match authority[host..].find(|c| !is_host_char(c)) {
        Some(0) if host == 0 => 0,
        Some(i) => scheme + host + i,
        None => url.len(),
    }
}

fn is_host_char(c: char) -> bool {
    c.is_alphanumeric()
        || "-._:[]%".contains(c)
        || matches!(c, '\u{300}'..='\u{36F}' | '\u{591}'..='\u{5C7}' | '\u{64B}'..='\u{65F}'
            | '\u{900}'..='\u{DFF}' | '\u{E31}'..='\u{E4E}')
}

pub fn resolve(value: &str, base: Option<&str>) -> Option<String> {
    let v: String = value
        .chars()
        .filter(|c| !matches!(c, '\t' | '\n' | '\r'))
        .collect();
    let v = v.trim_matches(|c: char| c <= ' ');
    let scheme = v.split_once(':').filter(|(e, _)| {
        e.starts_with(|c: char| c.is_ascii_alphabetic())
            && e.chars()
                .all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c))
    });
    let absolute = match scheme {
        Some((e, rest)) if ["http", "https"].iter().any(|h| e.eq_ignore_ascii_case(h)) => {
            format!(
                "{}://{}",
                e.to_ascii_lowercase(),
                rest.trim_start_matches(['/', '\\'])
            )
        }
        Some(_) => return None,
        None => relative(v, base)?,
    };
    Some(normalize_absolute(&absolute))
}

fn relative(v: &str, base: Option<&str>) -> Option<String> {
    if v.is_empty() {
        return None;
    }
    let scheme = base.and_then(|b| b.split_once("://")).map(|(e, _)| e);
    let v = v.replace('\\', "/");
    if let Some(rest) = v.strip_prefix("//") {
        let rest = rest.trim_start_matches('/');
        return Some(format!("{}://{rest}", scheme.unwrap_or("https")));
    }
    let base = base?;
    let base = &base[..base.find(['?', '#']).unwrap_or(base.len())];
    let authority = base.find("://")? + 3;
    let root = base[authority..]
        .find('/')
        .map_or(base.len(), |i| authority + i);
    Some(if v.starts_with('/') {
        format!("{}{v}", &base[..root])
    } else if v.starts_with(['?', '#']) {
        format!("{base}{v}")
    } else {
        let folder = base[root..].rfind('/').map_or(root, |i| root + i);
        format!("{}/{v}", &base[..folder])
    })
}

fn normalize_absolute(url: &str) -> String {
    let cut = url.find(['?', '#']).unwrap_or(url.len());
    let head = url[..cut].replace('\\', "/");
    let (scheme, rest) = head.split_once("://").unwrap_or(("https", &head));
    let end = rest.find('/').unwrap_or(rest.len());
    let (authority, path) = rest.split_at(end);
    let authority = percent_decode(authority).replace(['。', '．', '｡'], ".");
    format!("{scheme}://{authority}{path}{}", &url[cut..])
        .replace(' ', "%20")
        .replace('"', "%22")
        .replace('<', "%3C")
        .replace('>', "%3E")
}

fn percent_decode(text: &str) -> String {
    let mut bytes = Vec::with_capacity(text.len());
    let mut rest = text.as_bytes();
    while let Some((&b, tail)) = rest.split_first() {
        let code = (b == b'%')
            .then(|| tail.get(..2))
            .flatten()
            .and_then(|h| u8::from_str_radix(std::str::from_utf8(h).ok()?, 16).ok());
        bytes.push(code.unwrap_or(b));
        rest = &tail[if code.is_some() { 2 } else { 0 }..];
    }
    String::from_utf8_lossy(&bytes).into_owned()
}
