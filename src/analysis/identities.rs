use super::{
    Warning, addresses, domain, headers::Headers, privacy::Censor, received::Hop, rfc2047, urls,
};
use crate::model::{Cell, Table};

const COLUMNS: &[&str] = &[
    "Field",
    "Value (defanged)",
    "Domain",
    "Same domain as From?",
    "Why it matters",
    "Observation",
];

pub struct Identity {
    pub field: &'static str,
    why: &'static str,
    pub value: String,
    pub addresses: Vec<String>,
    pub domains: Vec<String>,
}

pub struct Identities(pub Vec<Identity>);

impl Identities {
    pub fn get(&self, field: &str) -> Option<&Identity> {
        self.0.iter().find(|i| i.field == field)
    }

    pub fn sender_domain(&self) -> Option<&str> {
        self.get(FROM)?.domains.first().map(String::as_str)
    }
}

pub const FROM: &str = "From (address)";
const FROM_NAME: &str = "From (display name)";

pub fn parse(h: &Headers, hops: &[Hop], warnings: &mut Vec<Warning>) -> Identities {
    record_charsets(h, warnings);
    let from = addresses::list(h.first("from").unwrap_or(""));
    let names: Vec<&str> = from
        .iter()
        .map(|d| d.name.as_str())
        .filter(|n| !n.is_empty())
        .collect();
    let envelope: Vec<&str> = hops
        .iter()
        .filter_map(|s| s.envelope_from.as_deref())
        .collect();

    Identities(vec![
        free_text(
            FROM_NAME,
            "What the recipient sees. Easy to fake",
            names.join("; "),
        ),
        from_addresses(FROM, "The domain that DMARC protects", h.first("from")),
        from_addresses("Sender", "Who sends on behalf of From", h.first("sender")),
        from_addresses(
            "Reply-To",
            "Where replies go. If it differs from From, it is a warning sign",
            h.first("reply-to"),
        ),
        return_path(h.first("return-path")),
        from_addresses(
            "envelope-from (in a Received)",
            "Real sender inside the sending platform",
            (!envelope.is_empty())
                .then(|| envelope.join(", "))
                .as_deref(),
        ),
        message_id(h.first("message-id")),
        list_unsubscribe(h.first("list-unsubscribe")),
        free_text(
            "X-Mailer / User-Agent",
            "Software that generated the email",
            mailer(h),
        ),
        free_text(
            "Other X- headers",
            "Clues from the sending provider (ESP)",
            other_x(h),
        ),
        from_recipients("To", "Who it was addressed to", h),
        from_recipients(
            "Delivered-To",
            "Final mailbox. Sanitize before publishing",
            h,
        ),
    ])
}

fn record_charsets(h: &Headers, warnings: &mut Vec<Warning>) {
    let mut seen: Vec<String> = h
        .iter()
        .flat_map(|header| rfc2047::decode(&header.value).unknown_charsets)
        .collect();
    seen.sort();
    seen.dedup();
    for charset in seen.into_iter().take(10) {
        warnings.push(Warning::new(format!("Unknown charset: {charset}")));
    }
}

fn identity(field: &'static str, why: &'static str, value: String) -> Identity {
    Identity {
        field,
        why,
        value,
        addresses: Vec::new(),
        domains: Vec::new(),
    }
}

fn free_text(field: &'static str, why: &'static str, value: String) -> Identity {
    let mut i = identity(field, why, value);
    if field == FROM_NAME {
        i.domains = i
            .value
            .split_whitespace()
            .filter(|w| w.contains('@'))
            .filter_map(domain::from_address)
            .take(1)
            .collect();
    }
    i
}

fn with_addresses(field: &'static str, why: &'static str, list: Vec<String>) -> Identity {
    let mut i = identity(field, why, join(&list));
    i.domains = list
        .iter()
        .filter_map(|d| domain::from_address(d))
        .take(50)
        .collect();
    i.domains.dedup();
    i.addresses = list;
    i
}

fn join(values: &[String]) -> String {
    values.join("; ")
}

fn only_addresses(value: &str) -> impl Iterator<Item = String> {
    addresses::list(value)
        .into_iter()
        .map(|d| d.address)
        .filter(|d| !d.is_empty())
}

fn from_addresses(field: &'static str, why: &'static str, value: Option<&str>) -> Identity {
    let list = only_addresses(value.unwrap_or("")).collect();
    with_addresses(field, why, list)
}

fn from_recipients(field: &'static str, why: &'static str, h: &Headers) -> Identity {
    let list = h
        .all(&field.to_ascii_lowercase())
        .flat_map(only_addresses)
        .collect();
    with_addresses(field, why, list)
}

fn return_path(value: Option<&str>) -> Identity {
    let mut i = from_addresses(
        "Return-Path",
        "Envelope address (MAIL FROM). The one SPF evaluates",
        value,
    );
    if value.is_some_and(|v| v.trim() == "<>") {
        i.value = "<>".to_owned();
    }
    i
}

fn message_id(value: Option<&str>) -> Identity {
    let value = value.unwrap_or("").trim();
    let mut i = identity(
        "Message-ID",
        "Its domain often reveals the system that generated the email",
        value.to_owned(),
    );
    if let Some((_, tail)) = value.rsplit_once('@') {
        i.domains = domain::normalize(tail).into_iter().collect();
    }
    i
}

fn list_unsubscribe(value: Option<&str>) -> Identity {
    let value = value.unwrap_or("");
    let mut i = identity(
        "List-Unsubscribe",
        "Domain of the unsubscribe link. Do not open it",
        value.to_owned(),
    );
    for link in value.split(['<', '>', ',']).map(str::trim).take(100) {
        if let Some(email) = link.strip_prefix("mailto:") {
            let email = email.split('?').next().unwrap_or(email).to_owned();
            i.domains.extend(domain::from_address(&email));
            i.addresses.push(email);
        } else if let Some(host) = urls::host(link) {
            i.domains.extend(domain::normalize(&host));
        }
    }
    i.domains.dedup();
    i
}

fn mailer(h: &Headers) -> String {
    let values: Vec<String> = ["x-mailer", "user-agent"]
        .into_iter()
        .filter_map(|n| h.text(n))
        .collect();
    join(&values)
}

fn other_x(h: &Headers) -> String {
    let mut out = String::new();
    let others = h.iter().filter(|header| {
        let n = header.name.to_ascii_lowercase();
        n.starts_with("x-") && n != "x-mailer"
    });
    for header in others {
        if !out.is_empty() {
            out.push_str("; ");
        }
        let value = rfc2047::decode(&header.value).text;
        out.push_str(&format!("{}: {value}", header.name));
    }
    out
}

pub fn table(identities: &Identities, censor: &Censor) -> Table {
    let mut table = Table::new("Identities", COLUMNS);
    let from = identities.sender_domain();
    for i in &identities.0 {
        let first = i.domains.first().map(String::as_str);
        let different = i
            .domains
            .iter()
            .map(String::as_str)
            .find(|d| from.is_some_and(|f| !domain::aligned(d, f)));
        let visible = different.or(first);
        table.push(vec![
            Cell::fixed(i.field),
            Cell::auto(censor.clean(&i.value)),
            Cell::auto(censor.clean(visible.unwrap_or(""))),
            Cell::suggested(domain::compare(visible, from)),
            Cell::fixed(i.why),
            Cell::analyst(),
        ]);
    }
    table
}
