use eml_header_forensics::{
    analysis::{MAX_HOSTS, Targets, analyze_with_targets},
    export::{to_csv, to_json},
    lookup::{Answer, Limits, Resolve, Step, Stop, Written, record, resolve_all},
    model::{Cell, Report, Table},
};
use std::{
    collections::HashMap,
    fs,
    sync::{Arc, Mutex},
    time::Duration,
};

const ENCODED: &str = "76696374696d2e74657374406578616d706c652e6e6574";

#[derive(Default)]
struct Fake {
    answers: HashMap<String, Answer>,
    asked: Mutex<Vec<String>>,
}

impl Fake {
    fn with(answers: &[(&str, Answer)]) -> Arc<Self> {
        Arc::new(Self {
            answers: answers
                .iter()
                .map(|(name, a)| ((*name).to_owned(), a.clone()))
                .collect(),
            asked: Mutex::default(),
        })
    }

    fn asked(&self) -> Vec<String> {
        self.asked.lock().expect("lock").clone()
    }
}

impl Resolve for Fake {
    async fn cname(&self, name: &str) -> Answer {
        self.asked.lock().expect("lock").push(name.to_owned());
        if name.starts_with("slow.") {
            std::future::pending::<()>().await;
        }
        self.answers.get(name).cloned().unwrap_or(Answer::NoCname)
    }
}

fn cname(target: &str) -> Answer {
    Answer::Cname {
        target: target.to_owned(),
        ttl: 300,
    }
}

fn email(from_domain: &str) -> (Report, Arc<Targets>) {
    let text = format!("From: a@{from_domain}\nTo: victim.test@example.net\n");
    let (report, targets) = analyze_with_targets("t.eml", text.as_bytes()).expect("email");
    (report, Arc::new(targets))
}

fn resolve(fake: &Arc<Fake>, targets: &Arc<Targets>, limits: Limits) -> Vec<Step> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("runtime");
    runtime.block_on(resolve_all(fake.clone(), targets.clone(), limits))
}

fn dns(report: &Report) -> &Table {
    report.tables.iter().find(|t| t.name == "DNS").expect("DNS")
}

fn column(report: &Report, n: usize) -> Vec<&str> {
    dns(report)
        .rows
        .iter()
        .map(|r| r[n].value.as_str())
        .collect()
}

#[test]
fn follows_a_chain_one_step_per_query() {
    let (_, targets) = email("a.example.com");
    let fake = Fake::with(&[
        ("a.example.com", cname("b.example.org")),
        ("b.example.org", cname("c.example.org")),
    ]);
    let steps = resolve(&fake, &targets, Limits::default());
    assert_eq!(
        fake.asked(),
        ["a.example.com", "b.example.org", "c.example.org"]
    );
    assert_eq!(steps.len(), 3);
    assert_eq!(steps[1].answer, cname("c.example.org"));
    assert_eq!(steps[2].answer, Answer::NoCname);
    assert!(steps.iter().all(|s| s.stop.is_none()));
}

#[test]
fn stops_on_a_loop() {
    let (_, targets) = email("a.example.com");
    let fake = Fake::with(&[
        ("a.example.com", cname("b.example.com")),
        ("b.example.com", cname("a.example.com")),
    ]);
    let steps = resolve(&fake, &targets, Limits::default());
    assert_eq!(steps.len(), 2);
    assert_eq!(steps[1].stop, Some(Stop::Loop));
}

#[test]
fn stops_at_the_hop_limit() {
    let (_, targets) = email("h0.example.com");
    let names: Vec<String> = (0..20).map(|i| format!("h{i}.example.com")).collect();
    let answers: Vec<(&str, Answer)> = names
        .windows(2)
        .map(|w| (w[0].as_str(), cname(&w[1])))
        .collect();
    let fake = Fake::with(&answers);
    let steps = resolve(&fake, &targets, Limits::default());
    assert_eq!(steps.len(), 8);
    assert_eq!(fake.asked().len(), 8);
    assert_eq!(steps[7].stop, Some(Stop::HopLimit));
}

#[test]
fn a_failure_on_one_host_does_not_stop_the_others() {
    let text = b"From: a@nx.example.com\nReply-To: a@slow.example.com\n\
        Return-Path: <a@bad.example.com>\nSender: a@ok.example.com\n";
    let (mut report, targets) = analyze_with_targets("t.eml", text).expect("email");
    let targets = Arc::new(targets);
    let fake = Fake::with(&[
        ("nx.example.com", Answer::NxDomain),
        (
            "bad.example.com",
            Answer::Failed("server failure".to_owned()),
        ),
        ("ok.example.com", cname("cdn.example.org")),
    ]);
    let limits = Limits {
        query: Duration::from_millis(20),
        parallel: 1,
        ..Limits::default()
    };
    let steps = resolve(&fake, &targets, limits);
    record(&mut report, &mut Vec::new(), &targets, &steps);
    let mut notes = column(&report, 7);
    notes.sort_unstable();
    assert_eq!(
        notes,
        [
            "CNAME found",
            "Lookup failed: server failure",
            "Name does not exist (NXDOMAIN)",
            "No CNAME record",
            "Timed out",
        ]
    );
}

#[test]
fn the_overall_limit_bounds_the_whole_run() {
    let (_, targets) = email("a.example.com");
    let fake = Fake::with(&[]);
    let limits = Limits {
        total: Duration::ZERO,
        ..Limits::default()
    };
    let steps = resolve(&fake, &targets, limits);
    assert_eq!(steps[0].answer, Answer::NotQueried);
    assert!(fake.asked().is_empty());
}

#[test]
fn queries_only_real_hosts_without_addresses_or_repeats() {
    let text = format!(
        "From: a@mail.example.com\nReply-To: b@mail.example.com\nTo: victim.test@example.net\n\
         Received: from 192.168.1.010 by mx.example.org; Mon, 5 Jan 2026 12:00:00 +0000\n\
         Content-Type: text/html\n\n\
         <a href=\"http://198.51.100.7/x\">x</a>\
         <a href=\"http://{ENCODED}.tracker.example.org/\">y</a>\
         <a href=\"http://real.example.org/\">www.spoofed.example</a>\n"
    );
    let (_, targets) = analyze_with_targets("t.eml", text.as_bytes()).expect("email");
    assert_eq!(targets.hosts, ["mail.example.com", "real.example.org"]);
    assert_eq!((targets.skipped, targets.dropped), (1, 0));
}

#[test]
fn skips_a_host_only_shown_as_link_text_in_a_real_domain() {
    let text = b"From: a@example.com\nContent-Type: text/html\n\n\
        <a href=\"http://evil.example.net/\">www.example.org</a>\
        <a href=\"http://real.example.org/\">x</a>\n";
    let (_, targets) = analyze_with_targets("t.eml", text).expect("email");
    assert_eq!(
        targets.hosts,
        ["example.com", "evil.example.net", "real.example.org"]
    );
}

#[test]
fn caps_the_number_of_hosts() {
    let links: String = (0..MAX_HOSTS + 3)
        .map(|i| format!("http://h{i}.example.org/ "))
        .collect();
    let text = format!("From: a@example.com\n\n{links}\n");
    let (_, targets) = analyze_with_targets("t.eml", text.as_bytes()).expect("email");
    assert_eq!(targets.hosts.len(), MAX_HOSTS);
    assert_eq!(targets.dropped, 4);
}

#[test]
fn does_not_follow_a_target_with_the_recipient_address() {
    let (mut report, targets) = email("a.example.com");
    let target = format!("{ENCODED}.example.org");
    let fake = Fake::with(&[("a.example.com", cname(&target))]);
    let steps = resolve(&fake, &targets, Limits::default());
    assert_eq!(fake.asked(), ["a.example.com"]);
    assert_eq!(steps[0].stop, Some(Stop::Masked));
    record(&mut report, &mut Vec::new(), &targets, &steps);
    assert!(!column(&report, 2)[0].contains(ENCODED));
}

#[test]
fn analysis_alone_leaves_the_dns_sheet_empty() {
    let (report, targets) = email("a.example.com");
    assert!(dns(&report).rows.is_empty());
    assert!(!targets.hosts.is_empty());
}

#[test]
fn writes_defanged_rows_and_an_audit_entry() {
    let (mut report, targets) = email("a.example.com");
    let fake = Fake::with(&[("a.example.com", cname("b.example.org"))]);
    let steps = resolve(&fake, &targets, Limits::default());
    record(&mut report, &mut Vec::new(), &targets, &steps);
    let first: Vec<&str> = dns(&report).rows[0]
        .iter()
        .map(|c| c.value.as_str())
        .collect();
    assert_eq!(
        first[..4],
        ["a[.]example[.]com", "CNAME", "b[.]example[.]org", "300"]
    );
    assert_eq!(first[4], steps[0].at);
    assert_eq!(first[5], "hickory-resolver");
    assert!(!first[6].is_empty());
    assert_eq!(first[7], "CNAME found");
    let audit = report.tables.last().expect("audit log");
    assert_eq!(audit.rows.last().expect("row")[1].value, "CNAME lookup");

    let folder = std::env::temp_dir().join(format!("eml-lookup-{}", std::process::id()));
    let mut exported = String::new();
    for path in to_csv(&report, &folder).expect("csv") {
        exported += &fs::read_to_string(path).expect("reads");
    }
    let json = folder.join("report.json");
    to_json(&report, &json).expect("json");
    exported += &fs::read_to_string(&json).expect("reads");
    let _ = fs::remove_dir_all(&folder);
    assert!(exported.contains("b[.]example[.]org"));
    for raw in ["a.example.com", "b.example.org", "victim.test@"] {
        assert!(!exported.contains(raw), "{raw}");
    }
}

#[test]
fn running_again_replaces_its_rows_and_keeps_the_analysts() {
    let (mut report, targets) = email("a.example.com");
    let mut written: Vec<Written> = Vec::new();
    let fake = Fake::with(&[
        ("a.example.com", cname("b.example.org")),
        ("b.example.org", Answer::NxDomain),
    ]);
    let steps = resolve(&fake, &targets, Limits::default());
    let table = report
        .tables
        .iter_mut()
        .find(|t| t.name == "DNS")
        .expect("DNS");
    table.push(vec![Cell::analyst(); table.columns.len()]);
    record(&mut report, &mut written, &targets, &steps);
    record(&mut report, &mut written, &targets, &steps);
    assert_eq!(dns(&report).rows.len(), 3);

    let table = report
        .tables
        .iter_mut()
        .find(|t| t.name == "DNS")
        .expect("DNS");
    table.rows[1][7].value = "checked by hand".to_owned();
    record(&mut report, &mut written, &targets, &steps);
    assert_eq!(dns(&report).rows.len(), 4);
    assert_eq!(column(&report, 7)[1], "checked by hand");
    assert_eq!(column(&report, 0)[0], "");
}

#[test]
fn a_failed_retry_keeps_the_earlier_answer() {
    let (mut report, targets) = email("a.example.com");
    let mut written = Vec::new();
    let good = Fake::with(&[("a.example.com", cname("b.example.org"))]);
    let steps = resolve(&good, &targets, Limits::default());
    record(&mut report, &mut written, &targets, &steps);
    let before = dns(&report).rows.clone();
    let bad = Fake::with(&[("a.example.com", Answer::Timeout)]);
    let steps = resolve(&bad, &targets, Limits::default());
    record(&mut report, &mut written, &targets, &steps);
    assert_eq!(dns(&report).rows, before);
}
