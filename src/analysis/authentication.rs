use super::{Warning, domain, headers::Headers, ips, privacy::Censor, received::Hop};
use crate::model::{Cell, Table};
use std::collections::HashMap;

const COLUMNS: &[&str] = &[
    "Mechanism",
    "Receiver result",
    "My verification",
    "Evaluated domain",
    "Identity used",
    "Aligned with From?",
    "Supporting DNS record",
    "Notes",
];

#[derive(Default, Clone)]
struct Outcome {
    method: String,
    result: String,
    props: HashMap<String, String>,
}

impl Outcome {
    fn prop(&self, name: &str) -> &str {
        self.props.get(name).map_or("", String::as_str)
    }
}

#[derive(Default, Clone)]
pub struct Signature {
    pub domain: String,
    selector: String,
    identity: String,
    b: String,
}

pub struct Authentication<'a> {
    pub topmost: Option<&'a str>,
    pub unverifiable: Option<String>,
    outcomes: Vec<Outcome>,
    pub signatures: Vec<Signature>,
    arc_cv: String,
    arc_domain: String,
    arc_identity: String,
}

pub struct Row {
    pub mechanism: &'static str,
    pub result: String,
    pub domain: String,
    identity: String,
    aligned: &'static str,
}

pub fn parse<'a>(
    headers: &'a Headers,
    hops: &[Hop],
    warnings: &mut Vec<Warning>,
) -> Authentication<'a> {
    let topmost = trusted(headers, hops);
    let count = headers.all("authentication-results").count();
    if count > 1 {
        warnings.push(Warning::new(format!(
            "There are {count} Authentication-Results: only the receiver's one is used"
        )));
    }
    let unverifiable = match topmost {
        Some(_) => None,
        None => headers
            .first("authentication-results")
            .map(|v| authserv(v).unwrap_or_else(|| "no authserv-id".to_owned())),
    };
    if let Some(id) = &unverifiable {
        warnings.push(Warning::new(format!(
            "Unverifiable Authentication-Results (authserv-id: {id}): not used"
        )));
    }
    let signatures: Vec<Signature> = headers.all("dkim-signature").map(parse_signature).collect();
    if signatures.len() > 2 {
        warnings.push(Warning::new(format!(
            "There are {} DKIM signatures: the first 2 are shown",
            signatures.len()
        )));
    }
    let seal = headers
        .all("arc-seal")
        .map(tags)
        .max_by_key(|t| t.get("i").and_then(|i| i.parse::<u32>().ok()))
        .unwrap_or_default();
    let arc_identity = [
        seal.get("cv").map(|cv| format!("cv={cv}")),
        headers
            .first("arc-authentication-results")
            .map(str::to_owned),
    ];
    Authentication {
        outcomes: topmost.map(parse_outcomes).unwrap_or_default(),
        topmost,
        unverifiable,
        signatures,
        arc_cv: seal
            .get("cv")
            .map(|v| v.to_ascii_lowercase())
            .unwrap_or_default(),
        arc_domain: seal.get("d").cloned().unwrap_or_default(),
        arc_identity: arc_identity
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join("; "),
    }
}

fn trusted<'a>(h: &'a Headers, hops: &[Hop]) -> Option<&'a str> {
    let received = || {
        h.positions("received")
            .map(|(position, _)| position)
            .zip(hops.iter().rev())
    };
    let delivery = received()
        .find(|(_, s)| comes_from_outside(s))
        .or_else(|| received().next());
    h.positions("authentication-results")
        .find(|(position, value)| match delivery {
            None => true,
            Some((limit, hop)) => {
                *position < limit
                    || authserv(value).is_some_and(|id| id.eq_ignore_ascii_case(host(&hop.by)))
            }
        })
        .map(|(_, value)| value)
}

fn comes_from_outside(hop: &Hop) -> bool {
    let public = hop.ip.is_some_and(|ip| !ips::is_non_public(ip));
    let microsoft = |h: &str| host(h).to_ascii_lowercase().ends_with(".outlook.com");
    let internal =
        hop.ip.is_some_and(|ip| ip.is_ipv6()) && microsoft(&hop.from) && microsoft(&hop.by);
    public && !internal
}

fn host(field: &str) -> &str {
    let first = field.split_whitespace().next().unwrap_or("");
    first.trim_end_matches('.')
}

fn authserv(value: &str) -> Option<String> {
    let start = value.split(';').next()?;
    let id = start.split(['(', ' ', '\t']).find(|w| !w.is_empty())?;
    (!id.contains('=')).then(|| id.trim_end_matches('.').to_owned())
}

fn segments(value: &str) -> Vec<String> {
    let mut out = vec![String::new()];
    let (mut depth, mut quoted, mut escaped) = (0u32, false, false);
    for c in value.chars() {
        if escaped {
            escaped = false;
        } else if c == '\\' {
            escaped = true;
        } else if c == '"' && depth == 0 {
            quoted = !quoted;
            continue;
        } else if !quoted {
            match c {
                '(' => {
                    depth += 1;
                    continue;
                }
                ')' if depth > 0 => {
                    depth -= 1;
                    continue;
                }
                ';' if depth == 0 => {
                    out.push(String::new());
                    continue;
                }
                _ => {}
            }
        }
        if depth == 0
            && let Some(current) = out.last_mut()
        {
            current.push(c);
        }
    }
    out
}

fn parse_outcomes(value: &str) -> Vec<Outcome> {
    segments(value)
        .iter()
        .filter_map(|s| parse_segment(s))
        .collect()
}

fn parse_segment(segment: &str) -> Option<Outcome> {
    let mut pairs = segment.split_whitespace().filter_map(|t| t.split_once('='));
    let (method, result) = pairs.next()?;
    Some(Outcome {
        method: method.split('/').next()?.to_ascii_lowercase(),
        result: result.to_ascii_lowercase(),
        props: pairs
            .map(|(k, v)| (k.to_ascii_lowercase(), v.to_owned()))
            .collect(),
    })
}

fn tags(value: &str) -> HashMap<String, String> {
    value
        .split(';')
        .filter_map(|pair| pair.split_once('='))
        .map(|(k, v)| {
            let v = v.split_whitespace().collect();
            (k.trim().to_ascii_lowercase(), v)
        })
        .collect()
}

fn parse_signature(value: &str) -> Signature {
    let mut t = tags(value);
    let mut take = |k: &str| t.remove(k).unwrap_or_default();
    Signature {
        domain: take("d").to_lowercase(),
        selector: take("s"),
        identity: take("i"),
        b: take("b"),
    }
}

const MAX_SIGNATURES: usize = 100;

fn score(signature: &Signature, r: &Outcome) -> Option<u32> {
    let mut points = 0;
    let mut check = |prop: &str, matches: bool, weight: u32| {
        if prop.is_empty() {
            return true;
        }
        points += weight;
        matches
    };
    let (d, s, i, b) = (
        r.prop("header.d"),
        r.prop("header.s"),
        r.prop("header.i"),
        r.prop("header.b"),
    );
    let i_domain = i.rsplit('@').next().unwrap_or("").to_lowercase();
    let i_matches = i.eq_ignore_ascii_case(&signature.identity)
        || i_domain == signature.domain
        || i_domain.ends_with(&format!(".{}", signature.domain));
    let valid = check(d, d.eq_ignore_ascii_case(&signature.domain), 2)
        && check(i, i_matches, 1)
        && check(s, s.eq_ignore_ascii_case(&signature.selector), 2)
        && check(b, signature.b.starts_with(b), 8);
    valid.then_some(points)
}

fn match_signatures(auth: &Authentication) -> Vec<String> {
    let mut unused: Vec<&Outcome> = auth
        .outcomes
        .iter()
        .filter(|r| r.method == "dkim")
        .take(100)
        .collect();
    let signatures = &auth.signatures[..auth.signatures.len().min(MAX_SIGNATURES)];
    let mut out = vec![String::new(); signatures.len().max(2)];
    if auth.signatures.is_empty() {
        for (target, r) in out.iter_mut().zip(unused) {
            target.clone_from(&r.result);
        }
        return out;
    }
    for with_data in [true, false] {
        for (target, signature) in out.iter_mut().zip(signatures) {
            if !target.is_empty() {
                continue;
            }
            let best = unused
                .iter()
                .enumerate()
                .filter_map(|(i, r)| score(signature, r).map(|p| (i, p)))
                .filter(|(_, p)| (*p > 0) == with_data)
                .max_by_key(|(i, p)| (*p, usize::MAX - i));
            if let Some((i, _)) = best {
                target.clone_from(&unused.remove(i).result);
            }
        }
    }
    out
}

impl Authentication<'_> {
    fn first(&self, method: &str) -> Outcome {
        self.outcomes
            .iter()
            .find(|r| r.method == method)
            .cloned()
            .unwrap_or_default()
    }

    pub fn rows(&self, from: Option<&str>) -> Vec<Row> {
        let spf = self.first("spf");
        let mailfrom = spf.prop("smtp.mailfrom");
        let spf_domain = domain::from_address(mailfrom);
        let spf_aligned = domain::compare(spf_domain.as_deref(), from);

        let by_signature = match_signatures(self);
        let first_dkim = self.dkim_row("DKIM (signature 1)", 0, by_signature[0].clone(), from);
        let second_dkim = self.dkim_row(
            "DKIM (signature 2, if any)",
            1,
            by_signature[1].clone(),
            from,
        );

        let dmarc = self.first("dmarc");
        let header_from = dmarc.prop("header.from");
        let dmarc_aligned = self.dmarc_alignment(&spf, &by_signature, from);

        vec![
            Row {
                mechanism: "SPF",
                result: spf.result.clone(),
                domain: spf_domain.unwrap_or_default(),
                identity: mailfrom.to_owned(),
                aligned: spf_aligned,
            },
            first_dkim,
            second_dkim,
            Row {
                mechanism: "DMARC",
                result: dmarc.result.clone(),
                domain: domain::from_address(header_from).unwrap_or_default(),
                identity: header_from.to_owned(),
                aligned: dmarc_aligned,
            },
            Row {
                mechanism: "ARC",
                result: Some(self.first("arc").result)
                    .filter(|r| !r.is_empty())
                    .or_else(|| self.unverifiable.is_none().then(|| self.arc_cv.clone()))
                    .unwrap_or_default(),
                domain: self.arc_domain.clone(),
                identity: self.arc_identity.clone(),
                aligned: "Not applicable",
            },
        ]
    }

    fn dmarc_alignment(
        &self,
        spf: &Outcome,
        by_signature: &[String],
        from: Option<&str>,
    ) -> &'static str {
        let Some(from) = from else {
            return "Not applicable";
        };
        let is_aligned = |d: Option<String>| d.is_some_and(|d| domain::aligned(&d, from));
        let spf_counts =
            spf.result == "pass" && is_aligned(domain::from_address(spf.prop("smtp.mailfrom")));
        let mut dkim = self.outcomes.iter().filter(|r| r.method == "dkim");
        let outcome_counts = dkim.clone().any(|r| {
            let d = match r.prop("header.d") {
                "" => r.prop("header.i"),
                d => d,
            };
            r.result == "pass" && is_aligned(domain::from_address(d))
        });
        let signature_counts = self
            .signatures
            .iter()
            .zip(by_signature)
            .any(|(f, r)| r == "pass" && is_aligned(domain::normalize(&f.domain)));
        let has_data =
            !spf.result.is_empty() || dkim.next().is_some() || !self.signatures.is_empty();
        match () {
            _ if spf_counts || outcome_counts || signature_counts => "Yes",
            _ if has_data => "No",
            _ => "Not applicable",
        }
    }

    fn dkim_row(&self, name: &'static str, n: usize, result: String, from: Option<&str>) -> Row {
        let signature = self.signatures.get(n);
        let signing_domain = signature.and_then(|f| domain::normalize(&f.domain));
        Row {
            mechanism: name,
            result,
            aligned: domain::compare(signing_domain.as_deref(), from),
            domain: signing_domain.unwrap_or_default(),
            identity: signature
                .map(|f| format!("d={}; s={}", f.domain, f.selector))
                .unwrap_or_default(),
        }
    }
}

pub fn table(auth: &Authentication, from: Option<&str>, censor: &Censor) -> Table {
    let mut table = Table::new("Authentication", COLUMNS);
    for row in auth.rows(from) {
        table.push(vec![
            Cell::fixed(row.mechanism),
            Cell::auto(censor.clean(&row.result)),
            Cell::analyst(),
            Cell::auto(censor.clean(&row.domain)),
            Cell::auto(censor.clean(&row.identity)),
            Cell::suggested(row.aligned),
            Cell::online(),
            Cell::analyst(),
        ]);
    }
    table
}
