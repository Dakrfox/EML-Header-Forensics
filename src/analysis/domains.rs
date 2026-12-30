use super::{
    MAX_ROWS, authentication::Authentication, domain, identities::Identities, mime::Body,
    privacy::Censor, received::Hop, urls,
};
use crate::model::{Cell, Table};
use std::collections::{HashMap, HashSet};

const SPOOFED_NOTE: &str = "Visible text of a link, not its destination";
const MAX_HOSTS_IN_NOTE: usize = 20;

pub struct Domain {
    pub name: String,
    pub roles: Vec<&'static str>,
    pub hosts: Vec<Host>,
    pub excluded: bool,
}

pub struct Host {
    pub name: String,
    pub context: String,
    pub source: &'static str,
    pub real: bool,
}

#[derive(Default)]
struct Registry {
    list: Vec<Domain>,
    domains: HashMap<String, usize>,
    hosts: HashMap<String, (usize, usize)>,
}

impl Registry {
    fn record(&mut self, name: &str, role: &'static str, context: &str, source: &'static str) {
        if let Some((d, h)) = self.host(name, context, source) {
            if !self.list[d].roles.contains(&role) {
                self.list[d].roles.push(role);
            }
            self.list[d].hosts[h].real = true;
        }
    }

    fn host(&mut self, name: &str, context: &str, source: &'static str) -> Option<(usize, usize)> {
        let name = domain::normalize(name)?;
        if let Some(position) = self.hosts.get(&name) {
            return Some(*position);
        }
        let registrable = domain::organizational(&name).to_owned();
        if self.list.len() > MAX_ROWS && !self.domains.contains_key(&registrable) {
            return None;
        }
        let d = *self.domains.entry(registrable.clone()).or_insert_with(|| {
            self.list.push(Domain {
                name: registrable,
                roles: Vec::new(),
                hosts: Vec::new(),
                excluded: false,
            });
            self.list.len() - 1
        });
        let position = (d, self.list[d].hosts.len());
        self.list[d].hosts.push(Host {
            name: name.clone(),
            context: context.to_owned(),
            source,
            real: false,
        });
        self.hosts.insert(name, position);
        Some(position)
    }
}

const ROLES: &[(&str, &str, &str)] = &[
    ("From (address)", "From", "From"),
    ("Sender", "Return-Path / Sender", "Sender"),
    ("Return-Path", "Return-Path / Sender", "Return-Path"),
    ("Reply-To", "Reply-To", "Reply-To"),
    ("Message-ID", "Message-ID", "Message-ID"),
    ("List-Unsubscribe", "List-Unsubscribe", "List-Unsubscribe"),
];

pub fn collect(
    identities: &Identities,
    auth: &Authentication,
    hops: &[Hop],
    body: &Body,
) -> Vec<Domain> {
    let mut r = Registry::default();
    for (field, role, context) in ROLES {
        for d in identities.get(field).into_iter().flat_map(|i| &i.domains) {
            r.record(d, role, context, "Header");
        }
    }
    for signature in &auth.signatures {
        r.record(&signature.domain, "DKIM d=", "DKIM-Signature", "Header");
    }
    for (i, hop) in hops.iter().enumerate() {
        let helo = hop.from.split_whitespace().next().unwrap_or("");
        r.record(
            helo,
            "HELO / PTR",
            &format!("Received hop {}", i + 1),
            "Header",
        );
    }
    for link in &body.content.links {
        if let Some(host) = urls::host(&link.url) {
            let (context, source) = origin(link.attachment);
            r.record(&host, "Link in the body", &context, source);
        }
    }
    for (name, attachment) in &body.content.spoofed {
        let (context, source) = origin(*attachment);
        r.host(name, &context, source);
    }
    mark_spoofed(&mut r.list, body);
    r.list
}

fn mark_spoofed(list: &mut [Domain], body: &Body) {
    let spoofed: HashSet<&str> = body
        .content
        .spoofed
        .iter()
        .map(|(d, _)| domain::organizational(d))
        .collect();
    for d in list {
        d.excluded = spoofed.contains(d.name.as_str())
            && !body.content.targets.contains(&d.name)
            && !d.hosts.iter().any(|h| h.source == "Header");
    }
}

pub fn origin(attachment: Option<usize>) -> (String, &'static str) {
    match attachment {
        Some(n) => (format!("Attachment {n}"), "Attachment"),
        None => ("Link in the body".to_owned(), "Body"),
    }
}

pub fn table(domains: &[Domain], censor: &Censor) -> Table {
    let mut table = Table::new(
        "Domains",
        &[
            "Domain (defanged)",
            "Role in the email",
            "Created (RDAP)",
            "Queried (UTC)",
            "Age (days)",
            "Registrar",
            "NS",
            "MX",
            "Published SPF / DMARC",
            "Imitates a brand?",
            "Notes",
        ],
    );
    for d in domains {
        let roles = match d.roles.is_empty() {
            true => "Link in the body".to_owned(),
            false => d.roles.join("; "),
        };
        let mut row = vec![Cell::auto(censor.clean(&d.name)), Cell::auto(roles)];
        row.extend(std::iter::repeat_with(Cell::online).take(7));
        row.extend([Cell::analyst(), Cell::suggested(censor.clean(&notes(d)))]);
        table.push(row);
    }
    table
}

fn notes(d: &Domain) -> String {
    let mut notes = Vec::new();
    if d.excluded {
        notes.push(SPOOFED_NOTE.to_owned());
    }
    if d.hosts.iter().any(|h| h.name != d.name) {
        let hosts: Vec<&str> = d
            .hosts
            .iter()
            .take(MAX_HOSTS_IN_NOTE)
            .map(|h| h.name.as_str())
            .collect();
        notes.push(format!("Hosts seen: {}", hosts.join("; ")));
    }
    notes.join(". ")
}
