use super::{domains::Domain, privacy::Censor};

pub const MAX_HOSTS: usize = 50;

/// Raw host names for the manual DNS lookup. Never part of the report, so never exported.
pub struct Targets {
    pub hosts: Vec<String>,
    pub skipped: usize,
    pub dropped: usize,
    censor: Censor,
}

impl Targets {
    pub(super) fn new(domains: &[Domain], censor: Censor) -> Self {
        let mut targets = Self {
            hosts: Vec::new(),
            skipped: 0,
            dropped: 0,
            censor,
        };
        let real = domains
            .iter()
            .filter(|d| !d.excluded)
            .flat_map(|d| &d.hosts)
            .filter(|h| h.real && !has_numeric_suffix(&h.name));
        for host in real {
            if targets.is_masked(&host.name) {
                targets.skipped += 1;
            } else if targets.hosts.len() == MAX_HOSTS {
                targets.dropped += 1;
            } else {
                targets.hosts.push(host.name.clone());
            }
        }
        targets
    }

    pub fn is_masked(&self, name: &str) -> bool {
        self.censor.censor(name) != name
    }

    pub fn show(&self, text: &str) -> String {
        self.censor.clean(text)
    }
}

/// No top-level domain is a number: these are IPv4 addresses in unusual notations.
fn has_numeric_suffix(name: &str) -> bool {
    name.rsplit('.')
        .next()
        .is_some_and(|label| label.bytes().all(|b| b.is_ascii_digit()))
}
