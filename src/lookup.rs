//! Manual CNAME lookup: the only code in the app that uses the network.

use std::{collections::HashSet, future::Future, sync::Arc, time::Duration};

use hickory_resolver::{
    TokioResolver,
    config::ResolveHosts,
    net::NetError,
    proto::rr::{Name, RData, RecordType},
};
use tokio::{task::JoinSet, time::Instant};

use crate::{
    analysis::{Targets, audit_log, dates},
    model::{Cell, Origin, Report},
};

const TOOL: &str = "hickory-resolver";
const PURPOSE: &str = "Find aliases of a host seen in the email";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    Cname { target: String, ttl: u32 },
    NoCname,
    NxDomain,
    Timeout,
    Failed(String),
    NotQueried,
}

impl Answer {
    fn is_conclusive(&self) -> bool {
        matches!(self, Self::Cname { .. } | Self::NoCname | Self::NxDomain)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stop {
    Loop,
    HopLimit,
    Masked,
}

#[derive(Debug, Clone)]
pub struct Step {
    pub name: String,
    pub answer: Answer,
    pub stop: Option<Stop>,
    pub at: String,
}

#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub hops: usize,
    pub query: Duration,
    pub total: Duration,
    pub parallel: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            hops: 8,
            query: Duration::from_secs(5),
            total: Duration::from_secs(60),
            parallel: 8,
        }
    }
}

pub trait Resolve: Send + Sync + 'static {
    /// One CNAME query for a fully qualified name; it does not follow the chain.
    fn cname(&self, name: &str) -> impl Future<Output = Answer> + Send;
}

struct System(TokioResolver);

impl System {
    fn new() -> Result<Self, NetError> {
        let mut builder = TokioResolver::builder_tokio()?;
        let options = builder.options_mut();
        options.timeout = Duration::from_secs(2);
        options.use_hosts_file = ResolveHosts::Never;
        Ok(Self(builder.build()?))
    }
}

impl Resolve for System {
    async fn cname(&self, name: &str) -> Answer {
        // The final dot keeps the system's search suffixes from being appended.
        let Ok(name) = Name::from_str_relaxed(format!("{name}.")) else {
            return Answer::Failed("invalid DNS name".to_owned());
        };
        let lookup = match self.0.lookup(name.clone(), RecordType::CNAME).await {
            Ok(lookup) => lookup,
            Err(e) if e.is_nx_domain() => return Answer::NxDomain,
            Err(e) if e.is_no_records_found() => return Answer::NoCname,
            Err(NetError::Timeout) => return Answer::Timeout,
            Err(e) => return Answer::Failed(e.to_string()),
        };
        let found = lookup
            .answers()
            .iter()
            .find_map(|record| match &record.data {
                RData::CNAME(cname) if record.name == name => Some(Answer::Cname {
                    target: cname.0.to_ascii().trim_end_matches('.').to_lowercase(),
                    ttl: record.ttl,
                }),
                _ => None,
            });
        found.unwrap_or(Answer::NoCname)
    }
}

/// Queries every target with the system's DNS servers. Blocks: call it from a thread.
pub fn run(targets: Arc<Targets>) -> Result<Vec<Step>, String> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    runtime.block_on(async {
        let resolver = System::new().map_err(|e| e.to_string())?;
        Ok(resolve_all(Arc::new(resolver), targets, Limits::default()).await)
    })
}

pub async fn resolve_all<R: Resolve>(
    resolver: Arc<R>,
    targets: Arc<Targets>,
    limits: Limits,
) -> Vec<Step> {
    let deadline = Instant::now() + limits.total;
    let mut chains = vec![Vec::new(); targets.hosts.len()];
    let mut pending = targets.hosts.clone().into_iter().enumerate();
    let mut running = JoinSet::new();
    loop {
        while running.len() < limits.parallel.max(1) {
            let Some((i, host)) = pending.next() else {
                break;
            };
            let (resolver, targets) = (resolver.clone(), targets.clone());
            running.spawn(async move {
                (
                    i,
                    follow(&*resolver, &targets, host, limits, deadline).await,
                )
            });
        }
        let Some(done) = running.join_next().await else {
            break;
        };
        if let Ok((i, steps)) = done {
            chains[i] = steps;
        }
    }
    chains.into_iter().flatten().collect()
}

async fn follow<R: Resolve>(
    resolver: &R,
    targets: &Targets,
    host: String,
    limits: Limits,
    deadline: Instant,
) -> Vec<Step> {
    let mut steps = Vec::new();
    let mut seen = HashSet::from([host.clone()]);
    let mut name = host;
    loop {
        let answer = ask(resolver, &name, limits.query, deadline).await;
        let next = match &answer {
            Answer::Cname { target, .. } => Some(target.clone()),
            _ => None,
        };
        let stop = next.as_ref().and_then(|target| {
            if !seen.insert(target.clone()) {
                Some(Stop::Loop)
            } else if steps.len() + 1 >= limits.hops {
                Some(Stop::HopLimit)
            } else {
                targets.is_masked(target).then_some(Stop::Masked)
            }
        });
        steps.push(Step {
            name,
            answer,
            stop,
            at: dates::now(),
        });
        match next {
            Some(target) if stop.is_none() => name = target,
            _ => return steps,
        }
    }
}

async fn ask<R: Resolve>(resolver: &R, name: &str, query: Duration, deadline: Instant) -> Answer {
    let now = Instant::now();
    if now >= deadline {
        return Answer::NotQueried;
    }
    tokio::time::timeout_at(deadline.min(now + query), resolver.cname(name))
        .await
        .unwrap_or(Answer::Timeout)
}

/// A DNS row as the lookup wrote it. A row the analyst changes no longer matches it.
pub struct Written {
    row: Vec<Cell>,
    conclusive: bool,
}

/// Writes the results to the DNS sheet and the Audit log.
pub fn record(report: &mut Report, written: &mut Vec<Written>, targets: &Targets, steps: &[Step]) {
    let Some(table) = report.tables.iter_mut().find(|t| t.name == "DNS") else {
        return;
    };
    for step in steps {
        let new = Written {
            row: row(targets, step),
            conclusive: step.answer.is_conclusive(),
        };
        let earlier = written.iter().enumerate().find_map(|(i, old)| {
            let same_name = old.row[0] == new.row[0];
            let at = table.rows.iter().position(|r| *r == old.row)?;
            same_name.then_some((i, at))
        });
        match earlier {
            // A failed retry does not erase an answer obtained before.
            Some((i, _)) if written[i].conclusive && !new.conclusive => {}
            Some((i, at)) => {
                table.rows[at] = new.row.clone();
                written[i] = new;
            }
            None => {
                table.push(new.row.clone());
                written.push(new);
            }
        }
    }
    let unanswered = steps.iter().filter(|s| !s.answer.is_conclusive()).count();
    let summary = format!(
        "Hosts queried: {}; queries: {}; without an answer: {unanswered}; \
         skipped (recipient data): {}; over the limit: {}",
        targets.hosts.len(),
        steps.len(),
        targets.skipped,
        targets.dropped
    );
    audit_log::record(report, "CNAME lookup", &summary);
}

fn row(targets: &Targets, step: &Step) -> Vec<Cell> {
    let (value, ttl) = match &step.answer {
        Answer::Cname { target, ttl } => (targets.show(target), ttl.to_string()),
        _ => Default::default(),
    };
    [
        targets.show(&step.name),
        "CNAME".to_owned(),
        value,
        ttl,
        step.at.clone(),
        TOOL.to_owned(),
        PURPOSE.to_owned(),
        note(targets, step),
    ]
    .into_iter()
    .map(|value| Cell::new(value, Origin::Online))
    .collect()
}

fn note(targets: &Targets, step: &Step) -> String {
    let status = match &step.answer {
        Answer::Cname { .. } => "CNAME found".to_owned(),
        Answer::NoCname => "No CNAME record".to_owned(),
        Answer::NxDomain => "Name does not exist (NXDOMAIN)".to_owned(),
        Answer::Timeout => "Timed out".to_owned(),
        Answer::Failed(e) => targets.show(&format!("Lookup failed: {e}")),
        Answer::NotQueried => "Not queried: overall time limit reached".to_owned(),
    };
    let stop = match step.stop {
        None => "",
        Some(Stop::Loop) => "; loop detected, chain stopped",
        Some(Stop::HopLimit) => "; hop limit reached, chain stopped",
        Some(Stop::Masked) => "; next name contains recipient data, not queried",
    };
    format!("{status}{stop}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_resolver::{
        config::{NameServerConfig, ResolverConfig},
        net::runtime::TokioRuntimeProvider,
    };
    use std::{
        net::{SocketAddr, UdpSocket},
        sync::Mutex,
    };

    const NOERROR: u8 = 0;
    const SERVFAIL: u8 = 2;
    const NXDOMAIN: u8 = 3;

    fn wire_name(name: &str) -> Vec<u8> {
        let mut out = Vec::new();
        for label in name.split('.') {
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
        out.push(0);
        out
    }

    /// A DNS server on the loopback interface; the first label picks the response.
    fn server() -> UdpSocket {
        let socket = UdpSocket::bind("127.0.0.1:0").expect("bind");
        let served = socket.try_clone().expect("clone");
        std::thread::spawn(move || {
            let mut buffer = [0; 512];
            while let Ok((_, client)) = served.recv_from(&mut buffer) {
                let mut end = 12;
                while buffer[end] != 0 {
                    end += usize::from(buffer[end]) + 1;
                }
                let first = &buffer[13..13 + usize::from(buffer[12])];
                let code = match first {
                    b"gone" => NXDOMAIN,
                    b"broken" => SERVFAIL,
                    _ => NOERROR,
                };
                let answers = u8::from(first == b"alias");
                let mut reply = buffer[..2].to_vec();
                reply.extend([0x81, 0x80 | code, 0, 1, 0, answers, 0, 0, 0, 0]);
                reply.extend_from_slice(&buffer[12..end + 5]);
                if answers == 1 {
                    let target = wire_name("Target.Example.org");
                    reply.extend([0xC0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, target.len() as u8]);
                    reply.extend(target);
                }
                let _ = served.send_to(&reply, client);
            }
        });
        socket
    }

    fn local_system(address: SocketAddr, timeout: Duration) -> System {
        let mut name_server = NameServerConfig::udp(address.ip());
        name_server.connections[0].port = address.port();
        let config = ResolverConfig::from_name_servers(vec![name_server]);
        let mut builder =
            TokioResolver::builder_with_config(config, TokioRuntimeProvider::default());
        builder.options_mut().timeout = timeout;
        builder.options_mut().use_hosts_file = ResolveHosts::Never;
        System(builder.build().expect("resolver"))
    }

    #[test]
    fn maps_each_dns_response() {
        let socket = server();
        let address = socket.local_addr().expect("address");
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        runtime.block_on(async {
            let system = local_system(address, Duration::from_secs(2));

            let alias = Answer::Cname {
                target: "target.example.org".to_owned(),
                ttl: 60,
            };
            assert_eq!(system.cname("alias.example.com").await, alias);
            assert_eq!(system.cname("plain.example.com").await, Answer::NoCname);
            assert_eq!(system.cname("gone.example.com").await, Answer::NxDomain);
            let failed = system.cname("broken.example.com").await;
            assert!(matches!(failed, Answer::Failed(_)), "{failed:?}");
            let invalid = system.cname(&"a".repeat(64)).await;
            assert!(matches!(invalid, Answer::Failed(_)), "{invalid:?}");
        });
    }

    /// Answers `evilN` with the payload N, `brokenN` with a malformed packet and the rest with
    /// nothing. Returns the record types it was asked for.
    fn hostile_server(payloads: &'static [&'static [u8]]) -> (SocketAddr, Arc<Mutex<Vec<u16>>>) {
        let socket = UdpSocket::bind("127.0.0.1:0").expect("bind");
        let address = socket.local_addr().expect("address");
        let types = Arc::new(Mutex::new(Vec::new()));
        let asked = types.clone();
        std::thread::spawn(move || {
            let mut query = [0; 2048];
            while let Ok((_, client)) = socket.recv_from(&mut query) {
                let mut end = 12;
                while query[end] != 0 {
                    end += usize::from(query[end]) + 1;
                }
                let record_type = u16::from_be_bytes([query[end + 1], query[end + 2]]);
                asked.lock().expect("lock").push(record_type);
                let first = String::from_utf8_lossy(&query[13..13 + usize::from(query[12])]);
                let evil = first.strip_prefix("evil").and_then(|n| n.parse().ok());
                let payload = evil.and_then(|n: usize| payloads.get(n));
                let answers = u8::from(payload.is_some() || first.starts_with("broken"));
                let mut reply = query[..2].to_vec();
                reply.extend([0x81, 0x80, 0, 1, 0, answers, 0, 0, 0, 0]);
                reply.extend_from_slice(&query[12..end + 5]);
                let record = [0xC0, 12, 0, 5, 0, 1, 0, 0, 0, 60];
                if let Some(payload) = payload {
                    let mut target = vec![payload.len() as u8];
                    target.extend_from_slice(payload);
                    target.extend(wire_name("attacker.example"));
                    reply.extend(record);
                    reply.extend([0, target.len() as u8]);
                    reply.extend(target);
                }
                match &*first {
                    "broken0" => {
                        reply.extend(record);
                        let itself = reply.len() as u8 + 2;
                        reply.extend([0, 2, 0xC0, itself]);
                    }
                    "broken1" => {
                        reply.extend(record);
                        reply.extend([0xFF, 0xFF, 63, 1]);
                    }
                    "broken2" => {
                        reply.truncate(2);
                        reply.extend([0xFF; 900]);
                    }
                    _ => {}
                }
                let _ = socket.send_to(&reply, client);
            }
        });
        (address, types)
    }

    #[test]
    fn hostile_answers_stay_inert_text() {
        const PAYLOADS: &[&[u8]] = &[
            b"<script>alert(1)</script>",
            b"=cmd|'/c calc'!A1",
            b"@SUM(1+1)",
            b"+1+1",
            b"-1+1",
            b"x\" & calc & \"",
            b"$(calc);`calc`",
            b"x\r\n=1+1,evil",
            b"\x1b[31mred\x00\xe2\x80\xaegpj",
            b"\t=1+1",
        ];
        let (address, types) = hostile_server(PAYLOADS);
        let links: String = (0..PAYLOADS.len())
            .map(|n| format!("http://evil{n}.example.org/\n"))
            .chain((0..3).map(|n| format!("http://broken{n}.example.org/\n")))
            .collect();
        let text = format!("From: a@example.com\n\n{links}");
        let (mut report, targets) =
            crate::analysis::analyze_with_targets("t.eml", text.as_bytes()).expect("email");
        let targets = Arc::new(targets);

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        let steps = runtime.block_on(async {
            let system = Arc::new(local_system(address, Duration::from_millis(500)));
            resolve_all(system, targets.clone(), Limits::default()).await
        });
        let found = |s: &&Step| matches!(s.answer, Answer::Cname { .. });
        assert_eq!(steps.iter().filter(found).count(), PAYLOADS.len());
        let broken: Vec<&Step> = steps
            .iter()
            .filter(|s| s.name.starts_with("broken"))
            .collect();
        assert_eq!(broken.len(), 3);
        assert!(broken.iter().all(|s| !s.answer.is_conclusive()));
        assert!(types.lock().expect("lock").iter().all(|t| *t == 5));

        record(&mut report, &mut Vec::new(), &targets, &steps);
        let folder = std::env::temp_dir().join(format!("eml-hostile-{}", std::process::id()));
        let mut exported = String::new();
        for path in crate::export::to_csv(&report, &folder).expect("csv") {
            exported += &std::fs::read_to_string(path).expect("reads");
        }
        let _ = std::fs::remove_dir_all(&folder);
        assert!(exported.contains("attacker[.]example"));
        assert!(!exported.contains("<script>"));

        let table = report.tables.iter().find(|t| t.name == "DNS").expect("DNS");
        for cell in table.rows.iter().flatten() {
            let value = &cell.value;
            assert!(!value.starts_with(['=', '+', '-', '@']), "{value:?}");
            assert!(
                !value.contains(|c: char| c.is_control() || c == '\u{202e}'),
                "{value:?}"
            );
        }
    }
}
