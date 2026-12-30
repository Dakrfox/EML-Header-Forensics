pub fn normalize(text: &str) -> Option<String> {
    let d = text
        .trim()
        .trim_matches(['<', '>', '[', ']', '(', ')', '"', '\'', ';', ',', '.'])
        .to_lowercase();
    let valid = d.len() <= 253
        && d.contains('.')
        && !d.contains("..")
        && d.parse::<std::net::IpAddr>().is_err()
        && d.chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '.' | '-' | '_'));
    valid.then_some(d)
}

pub fn from_address(address: &str) -> Option<String> {
    let tail = address.rsplit('@').next()?;
    normalize(tail)
}

pub fn organizational(domain: &str) -> &str {
    psl::domain_str(domain).unwrap_or(domain)
}

pub fn suffix(domain: &str) -> &str {
    psl::suffix_str(domain).unwrap_or(domain)
}

pub fn aligned(a: &str, b: &str) -> bool {
    organizational(a) == organizational(b)
}

pub fn compare(other: Option<&str>, from: Option<&str>) -> &'static str {
    match (other, from) {
        (Some(a), Some(b)) if aligned(a, b) => "Yes",
        (Some(_), Some(_)) => "No",
        _ => "Not applicable",
    }
}
