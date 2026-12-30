use eml_header_forensics::{
    analysis::analyze,
    export::to_csv,
    model::{Cell, Origin, Report, Table},
};

fn report(email: &str) -> Report {
    analyze("p.eml", email.as_bytes()).expect("valid email")
}

fn sheet<'a>(i: &'a Report, name: &str) -> &'a Table {
    i.tables.iter().find(|t| t.name == name).expect("sheet")
}

fn column<'a>(i: &'a Report, name: &str, n: usize) -> Vec<&'a str> {
    let rows = sheet(i, name).rows.iter();
    rows.map(|f| f[n].value.as_str()).collect()
}

fn all_text(i: &Report) -> String {
    let cells = i.tables.iter().flat_map(|t| t.rows.iter().flatten());
    cells
        .map(|c| c.value.as_str())
        .collect::<Vec<_>>()
        .join("\n")
}

fn html(body: &str) -> Report {
    report(&format!(
        "From: a@example.com\nContent-Type: text/html\n\n{body}\n"
    ))
}

fn hop_ip(received: &str) -> String {
    let i = report(&format!(
        "From: a@example.com\nReceived: {received} by mx.example.net; 5 Jan 2026 10:00:00 +0000\n"
    ));
    column(&i, "Route", 3)[0].to_owned()
}

#[test]
fn p1_the_ip_is_the_one_the_receiver_records() {
    for received in [
        "from [192.0.2.5] (port=4411 helo=[198.51.100.99])",
        "from unknown (HELO [198.51.100.99]) (192.0.2.5)",
        "from unknown (HELO x) (198.51.100.99)) (user@192.0.2.5)",
        "from [198.51.100.99] (unknown [192.0.2.5])",
        "from mail.example.org ([192.0.2.5]:4411 helo=[198.51.100.99] ident=[203.0.113.1])",
        "from mail.example.org (helo=[198.51.100.99]) (192.0.2.5)",
    ] {
        assert_eq!(hop_ip(received), "192[.]0[.]2[.]5", "{received}");
    }
}

#[test]
fn p2_many_helo_comments_in_linear_time() {
    let start = std::time::Instant::now();
    let i = report(&format!(
        "Received: from x {}; 5 Jan 2026 10:00:00 +0000\n",
        "(helo)".repeat(80_000)
    ));
    assert_eq!(column(&i, "Route", 2), ["x (helo)"]);
    assert!(start.elapsed().as_secs() < 5, "{:?}", start.elapsed());
}

#[test]
fn p3_html_that_tries_not_to_be_detected() {
    let target = "http://evil.example.org/x";
    let cases = [
        format!("price 5 < 6 <a href=\"{target}\">www.example.com</a>"),
        format!("<!--><a href=\"{target}\">www.example.com</a>"),
        format!("<a/href=\"{target}\">www.example.com</a>"),
        "<a href=\"x\">www.example.com</a><base href=\"http://evil.example.org/\">".to_owned(),
        "<a href=\"//evil.example.org/x\">www.example.com</a>".to_owned(),
        "<a href=\"http&colon;&sol;&sol;evil&period;example&period;org/x\">www.example.com</a>"
            .to_owned(),
        "<a href=\"&#104&#x74;tp&#58;//evil.example.org/x\">www.example.com</a>".to_owned(),
        "<a href=\"  ht\ttp:\n//evil.exa\r\nmple.org/x\">www.example.com</a>".to_owned(),
        "<a href=\"http:\\\\evil.example.org\\@example.com\">www.example.com</a>".to_owned(),
        "<a href=\"HTTP:evil.example.org/x\">www.example.com</a>".to_owned(),
        format!("<title><!--</title><a href=\"{target}\">www.example.com</a>"),
        format!("<a title=\">\" href=\"{target}\">www.exa<b></b>mple&shy;.com</a>"),
        format!("<a href={target}>{}www.example.com</a>", " ".repeat(5_000)),
        format!(
            "{}<a href=\"{target}\">www.example.com</a>",
            (0..1_500)
                .map(|n| format!("<a href=\"http://example.net/{n}\">x</a>"))
                .collect::<String>()
        ),
    ];
    for case in cases {
        let i = html(&case);
        let findings = column(&i, "Findings", 1).join("\n");
        assert!(
            findings.contains("shows www[.]example[.]com but points to evil[.]example[.]org"),
            "{case:.200} => {findings}"
        );
    }
    let i = html(&format!(
        "<!-- <a href=\"{target}\">www.example.com</a> -->"
    ));
    assert!(sheet(&i, "Findings").rows.is_empty());
}

const FAKE_AR: &str = "Authentication-Results: mx.attacker.example.org; spf=pass \
    smtp.mailfrom=a@example.com; dkim=pass header.d=example.com; dmarc=pass header.from=example.com\n";

#[test]
fn p4_the_senders_authentication_results_does_not_count() {
    let i = report(&format!(
        "Received: from x.example.org ([192.0.2.9]) by mx.example.net; 5 Jan 2026 10:00:00 +0000\n\
         {FAKE_AR}From: a@example.com\n"
    ));
    assert_eq!(column(&i, "Authentication", 1), [""; 5]);
    let findings = column(&i, "Findings", 1).join("\n");
    assert!(
        findings.contains("authserv-id: mx[.]attacker[.]example[.]org"),
        "{findings}"
    );
    assert_eq!(column(&i, "Findings", 3), ["Hypothesis"]);
    let log = column(&i, "Audit log", 3).join("\n");
    assert!(log.contains("Unverifiable"), "{log}");
}

#[test]
fn p4_gmail_with_the_ar_below_the_received() {
    let i = report(
        "Delivered-To: x@example.net\n\
         Received: by 2001:db8::1 with SMTP id a; 5 Jan 2026 10:00:02 +0000\n\
         X-Received: by 2001:db8::2 with SMTP id b; 5 Jan 2026 10:00:02 +0000\n\
         ARC-Seal: i=1; cv=none; d=google.com\n\
         Return-Path: <a@example.com>\n\
         Received: from mail.example.com (mail.example.com. [192.0.2.7])\n\
         \x20by mx.google.com with ESMTPS id c; 5 Jan 2026 10:00:01 +0000\n\
         Received-SPF: pass client-ip=192.0.2.7;\n\
         Authentication-Results: mx.google.com; spf=pass smtp.mailfrom=a@example.com;\n\
         \x20dkim=pass header.d=example.com; dmarc=pass header.from=example.com\n\
         Received: from internal.example.com ([192.0.2.8]) by mail.example.com; 5 Jan 2026 10:00:00 +0000\n\
         Authentication-Results: mx.google.com; spf=fail; dmarc=fail\n\
         From: a@example.com\n",
    );
    let results = column(&i, "Authentication", 1);
    assert_eq!((results[0], results[3]), ("pass", "pass"));
}

#[test]
fn p4_microsoft_with_the_ar_between_received() {
    let i = report(
        "Received: from A.namprd00.prod.outlook.com (2001:db8::a) by B.namprd00.prod.outlook.com; 5 Jan 2026 10:00:03 +0000\n\
         Received: from C.namprd00.prod.outlook.com (2001:db8::c) by A.namprd00.prod.outlook.com; 5 Jan 2026 10:00:02 +0000\n\
         Authentication-Results: spf=pass (sender IP is 192.0.2.7) smtp.mailfrom=example.com;\n\
         \x20dkim=pass header.d=example.com; dmarc=pass action=none header.from=example.com\n\
         Received: from mail.example.com (192.0.2.7) by D.mail.protection.outlook.com (10.0.0.1); 5 Jan 2026 10:00:01 +0000\n\
         Authentication-Results: attacker.example.org; spf=fail; dmarc=fail\n\
         From: a@example.com\n",
    );
    let results = column(&i, "Authentication", 1);
    assert_eq!((results[0], results[3]), ("pass", "pass"));
}

fn exported(values: &[&str]) -> Vec<String> {
    let mut table = Table::new("Test", &["V"]);
    for v in values {
        table.push(vec![Cell::auto(*v)]);
    }
    let dir = std::env::temp_dir().join(format!("eml-rev-{}", std::process::id()));
    let report = Report {
        file: "f".to_owned(),
        tables: vec![table],
    };
    let paths = to_csv(&report, &dir).expect("exports");
    let mut reader = csv::Reader::from_path(&paths[0]).expect("CSV");
    let read_back = reader
        .records()
        .map(|r| r.expect("row")[0].to_owned())
        .collect();
    std::fs::remove_dir_all(dir).expect("removes");
    read_back
}

#[test]
fn p5_hidden_formulas() {
    let inputs = [
        "  =1",
        "\u{200B}\u{FEFF}@x",
        "\u{A0}+1",
        "report;=1+1;x",
        "a; \u{200B}-2",
        "a\t=1",
        "a\n@b",
        "a;\"=1\"",
        "＝1",
    ];
    let expected = [
        "'  =1",
        "'\u{200B}\u{FEFF}@x",
        "'\u{A0}+1",
        "report;'=1+1;x",
        "a;' \u{200B}-2",
        "a\t'=1",
        "a\n'@b",
        "a;'\"=1\"",
        "'＝1",
    ];
    assert_eq!(exported(&inputs), expected);
    let normal = [
        "From; Reply-To",
        "10:20:30",
        "2026-01-05T10:00:00Z",
        "d=example[.]com; s=x",
        "a - b = c",
        "E.g.: Gmail > Show original > Download original",
    ];
    assert_eq!(exported(&normal), normal);
    assert_eq!(exported(&["+04:11:02"]), ["'+04:11:02"]);
}

#[test]
fn p6_aligned_dmarc_requires_pass_and_checks_every_signature() {
    let aligned = |email: &str| column(&report(email), "Authentication", 5)[3].to_owned();
    assert_eq!(
        aligned(
            "From: a@example.com\nAuthentication-Results: mx.example.net; spf=pass \
             smtp.mailfrom=b@example.org; dkim=fail header.d=example.com; dmarc=fail\n\
             DKIM-Signature: d=example.com; s=x; b=A\n"
        ),
        "No"
    );
    assert_eq!(
        aligned(
            "From: a@example.com\nAuthentication-Results: mx.example.net; dkim=pass header.s=c; \
             dmarc=pass\nDKIM-Signature: d=example.org; s=a; b=A\n\
             DKIM-Signature: d=example.net; s=b; b=B\n\
             DKIM-Signature: d=example.com; s=c; b=C\n"
        ),
        "Yes"
    );
}

#[test]
fn p7_cells_and_rows_are_capped() {
    let long = "ñ".repeat(20_000);
    let mut email = format!("To: victim@example.net\nSubject: {long}\n");
    for _ in 0..1_500 {
        email += "Received: by a; 5 Jan 2026 10:00:00 +0000\n";
    }
    let links: String = (0..1_200)
        .map(|n| format!("http://h{n}.example.org/ "))
        .collect();
    email += &format!("\n{links}\n");
    let i = report(&email);
    for t in &i.tables {
        assert!(t.rows.len() <= 1_000, "{}: {}", t.name, t.rows.len());
        for c in t.rows.iter().flatten() {
            assert!(c.value.len() <= 8 * 1024, "{}: {}", t.name, c.value.len());
        }
    }
    assert!(all_text(&i).contains("ñ… [truncated]"));
    let log = column(&i, "Audit log", 3).join("\n");
    assert!(log.contains("Sheet Route: only 1000 rows are shown"));
    assert!(log.contains("Sheet IOCs"), "{log}");
}

#[test]
fn p7_truncation_never_leaves_half_an_address() {
    for filler in 8_150..8_200 {
        for base in [filler, filler + 24_576] {
            let i = report(&format!(
                "To: victim@example.net\nSubject: {} victim@example.net end\n",
                "a".repeat(base)
            ));
            assert!(!all_text(&i).contains("victim"), "filler {base}");
        }
    }
    let i = report(&format!(
        "To: victim@example.net\nSubject: http://a.example.org/?{} victim@example.net\n",
        "q".repeat(32_740)
    ));
    assert!(!all_text(&i).contains("victim"));
}

#[test]
fn p7_a_huge_header_does_not_hide_the_attachments() {
    let i = report(&format!(
        "From: a@example.com\nX-Filler: {}\nContent-Type: text/html\n\n\
         <a href=\"http://evil.example.org/\">www.example.com</a>\n",
        "a".repeat(2_000_000)
    ));
    assert_eq!(sheet(&i, "Findings").rows.len(), 1);
}

#[test]
fn p10_spoofed_domain_also_in_plain_text() {
    let i = report(
        "From: a@example.org\nContent-Type: multipart/alternative; boundary=z\n\n\
         --z\nContent-Type: text/plain\n\nGo to https://www.bank.example.com/x or help@bank.example.com\n\
         --z\nContent-Type: text/html\n\n<a href=\"http://evil.example.net/\">https://www.bank.example.com/x</a>\n--z--\n",
    );
    let iocs = column(&i, "IOCs", 1).join("\n");
    assert!(!iocs.contains("bank"), "{iocs}");
    assert!(iocs.contains("evil[.]example[.]net"));
    assert!(all_text(&i).contains("Visible text of a link, not its destination"));
    let i = html(
        "<a href=\"http://evil.example.net/\">www.bank.example.com</a>\
         <a href=\"http://www.bank.example.com/\">web</a>",
    );
    assert!(column(&i, "IOCs", 1).join("\n").contains("bank"));
}

#[test]
fn p11_case_and_audit_log_are_also_masked_and_defanged() {
    let i = report(
        "Delivered-To: victim.test@example.net\n\
         To: victim.test@example.net\n\
         Subject: =?victim.test@example.net?Q?x?= http://a.example.org/?t=1\n\
         Date: yesterday victim.test@example.net www.example.com\n\
         Authentication-Results: victim.test.example.org; spf=pass\n\
         Received: from a ([192.0.2.1]) by b.example.net; today victim.test@example.net\n",
    );
    for name in ["Case", "Audit log"] {
        for (n, row) in sheet(&i, name).rows.iter().enumerate() {
            for (col, c) in row.iter().enumerate() {
                let own_text = match name {
                    "Case" => ["File name"].contains(&row[0].value.as_str()),
                    _ => col != 3,
                };
                if own_text || c.origin == Origin::Fixed {
                    continue;
                }
                let rest = c.value.replace("[.]", "").replace("[@]", "");
                assert!(!rest.contains(['.', '@']), "{name} {n}: {}", c.value);
                assert!(!c.value.contains("victim.test@"), "{}", c.value);
                assert!(!c.value.contains("http"), "{}", c.value);
            }
        }
    }
    assert!(column(&i, "Audit log", 3).len() > 4);
}
