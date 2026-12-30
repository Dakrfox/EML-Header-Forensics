use super::{
    MAX_ROWS, defang, domain, domains,
    identities::Identities,
    ips::{self, Ip},
    mime::Body,
    privacy::Censor,
    urls,
};
use crate::model::{Cell, Table};
use std::collections::HashSet;

struct Iocs<'a> {
    table: Table,
    seen: HashSet<(&'static str, String)>,
    censor: &'a Censor,
    excluded_domains: HashSet<&'a str>,
}

impl Iocs<'_> {
    fn is_full(&self) -> bool {
        self.table.rows.len() > MAX_ROWS
    }

    fn is_excluded(&self, host: Option<String>) -> bool {
        host.is_some_and(|h| self.excluded_domains.contains(domain::organizational(&h)))
    }

    fn add(&mut self, kind: &'static str, value: String, context: &str, source: &str) {
        if self.is_full() || value.is_empty() || !self.seen.insert((kind, value.clone())) {
            return;
        }
        self.table.push(vec![
            Cell::auto(kind),
            Cell::auto(value),
            Cell::auto(context),
            Cell::auto(source),
            Cell::analyst(),
            Cell::analyst(),
        ]);
    }

    fn email(&mut self, address: &str, context: &str, source: &str) {
        if !self.is_full()
            && domain::from_address(address).is_some()
            && !self.censor.is_recipient(address)
        {
            let value = self.censor.clean(&address.to_lowercase());
            self.add("email", value, context, source);
        }
    }
}

const FIELDS_WITH_EMAIL: &[(&str, &str)] = &[
    ("From (address)", "From"),
    ("Sender", "Sender"),
    ("Reply-To", "Reply-To"),
    ("Return-Path", "Return-Path"),
    ("envelope-from (in a Received)", "envelope-from"),
    ("List-Unsubscribe", "List-Unsubscribe"),
];

pub fn table<'a>(
    ips: &[Ip],
    domain_list: &'a [domains::Domain],
    identities: &Identities,
    body: &Body,
    censor: &'a Censor,
) -> Table {
    let mut iocs = Iocs {
        table: Table::new(
            "IOCs",
            &[
                "Type",
                "Value (defanged)",
                "Context",
                "Source",
                "Confidence",
                "Publishable?",
            ],
        ),
        seen: HashSet::new(),
        censor,
        excluded_domains: domain_list
            .iter()
            .filter(|d| d.excluded)
            .map(|d| d.name.as_str())
            .collect(),
    };
    for ip in ips.iter().filter(|i| !ips::is_non_public(i.ip)) {
        iocs.add("ip", defang::defang_ip(&ip.ip), &ip.context, "Header");
    }
    for h in domain_list.iter().flat_map(|d| &d.hosts) {
        if h.real && !iocs.is_excluded(Some(h.name.clone())) && !iocs.is_full() {
            iocs.add("domain", censor.clean(&h.name), &h.context, h.source);
        }
    }
    for (field, context) in FIELDS_WITH_EMAIL {
        for address in identities.get(field).into_iter().flat_map(|i| &i.addresses) {
            iocs.email(address, context, "Header");
        }
    }
    for link in &body.content.links {
        let (context, source) = domains::origin(link.attachment);
        if !iocs.is_excluded(urls::host(&link.url)) && !iocs.is_full() {
            iocs.add("url", censor.clean(&link.url), &context, source);
        }
    }
    for (email, attachment) in &body.content.emails {
        let (context, source) = match attachment {
            Some(_) => domains::origin(*attachment),
            None => ("Body".to_owned(), "Body"),
        };
        if !iocs.is_excluded(domain::from_address(email)) {
            iocs.email(email, &context, source);
        }
    }
    for (i, a) in body.attachments.iter().enumerate() {
        let context = format!("Attachment {}", i + 1);
        iocs.add("filename", censor.clean(&a.name), &context, "Attachment");
        for (kind, value) in [("md5", &a.md5), ("sha1", &a.sha1), ("sha256", &a.sha256)] {
            iocs.add(kind, value.clone(), &context, "Attachment");
        }
    }
    iocs.table
}
