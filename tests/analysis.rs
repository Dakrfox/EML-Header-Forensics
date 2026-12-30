use eml_header_forensics::{
    analysis::{AnalysisError, analyze, audit_log},
    model::{Origin, Report, Table},
};

const KNOWN_SHA: &str = "89d93ec5fe569a684be311ce3f88c5d88c692c3dbded53a665cb2da88461e4f1";

const FULL: &str = "\
Delivered-To: victim.test@example.net
Received: by mx.example.net with SMTP id abc; Mon, 5 Jan 2026 12:30:00 +0000
Received: from relay.example.org (relay.example.org [198.51.100.7])
\t(using TLSv1.3 with cipher TLS_AES_256_GCM_SHA384)
\tby mx.example.net (Postfix) with ESMTPS id 1
\tfor <victim.test@example.net>; Mon, 5 Jan 2026 04:00:05 -0800 (PST)
Received: from [10.0.0.5] (unknown [IPv6:2001:db8::1])
  by relay.example.org with ESMTPSA id 2 (envelope-from <bounce@mailing.example.org>);
  Mon, 5 Jan 2026 17:30:10 +0530
Authentication-Results: mx.example.net;
 dkim=fail (bad signature; dkim=pass) header.i=@other.example.org header.s=s2;
 dkim=pass header.d=example.com header.s=s1;
 spf=softfail (domain x; client-ip=203.0.113.9) smtp.mailfrom=bounce@mailing.example.org;
 dmarc=fail (p=REJECT) header.from=example.com
Authentication-Results: internal.example.org; spf=pass smtp.mailfrom=x@example.com
DKIM-Signature: v=1; a=rsa-sha256; d=other.example.org; s=s2;
 b=AAAA
DKIM-Signature: v=1; a=rsa-sha256; d=example.com; s=s1; b=BBBB
DKIM-Signature: v=1; a=rsa-sha256; d=example.com; s=s3; b=CCCC
ARC-Seal: i=1; cv=none; d=seal.example.net; s=arc; b=DDDD
ARC-Authentication-Results: i=1; mx.example.net; spf=pass
X-Originating-IP: [192.0.2.44]
X-Destination: bounce+victim.test=example.net@mailing.example.org
Return-Path: <bounce@mailing.example.org>
From: =?utf-8?q?Tech_Supp=C3=B6rt?= <support@example.com>
Reply-To: other@example.org
To: Person <victim.test@example.net>
Subject: =?utf-8?B?SW52b2ljZQ==?= =?iso-8859-1?Q?_n=BA?= 7 for victim.test@example.net
Subject: second subject
Date: Mon, 5 Jan 2026 04:00:00 -0800
Message-ID: <123@generator.example.net>
List-Unsubscribe: <https://leave.example.org/u?t=SECRET>, <mailto:leave@example.org?subject=x>
X-Mailer: PHPMailer 6.1
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary=zz

--zz
Content-Type: text/html; charset=utf-8

<html><a href=\"https://evil.example.org/login?user=victim.test@example.net\">https://www.example.com/account</a>
<img src=\"http://pixel.example.net/p.gif?id=9\" width=\"1\" height=\"1\">
Write to help@example.org</html>
--zz
Content-Type: application/octet-stream
Content-Disposition: attachment; filename=\"abc.txt\"
Content-Transfer-Encoding: base64

YWJj
--zz--
";

fn report(email: &str) -> Report {
    analyze("C:\\tmp\\test.eml", email.as_bytes()).expect("valid email")
}

fn sheet<'a>(i: &'a Report, name: &str) -> &'a Table {
    i.tables.iter().find(|t| t.name == name).expect("sheet")
}

fn column(t: &Table, n: usize) -> Vec<&str> {
    t.rows.iter().map(|f| f[n].value.as_str()).collect()
}

fn cell<'a>(i: &'a Report, name: &str, key: &str, col: usize) -> &'a str {
    let row = sheet(i, name).rows.iter().find(|f| f[0].value == key);
    &row.expect("row")[col].value
}

fn all_text(i: &Report) -> String {
    let cells = i.tables.iter().flat_map(|t| t.rows.iter().flatten());
    cells
        .map(|c| c.value.as_str())
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn ten_sheets_in_order_and_well_formed_rows() {
    let i = report(FULL);
    let names: Vec<_> = i.tables.iter().map(|t| t.name.as_str()).collect();
    assert_eq!(
        names,
        [
            "Case",
            "Route",
            "Authentication",
            "Identities",
            "DNS",
            "IPs",
            "Domains",
            "IOCs",
            "Findings",
            "Audit log"
        ]
    );
    for t in &i.tables {
        assert!(
            t.rows.iter().all(|f| f.len() == t.columns.len()),
            "{}",
            t.name
        );
    }
    assert_eq!(sheet(&i, "Identities").columns[3], "Same domain as From?");
    assert!(sheet(&i, "DNS").rows.is_empty());
}

#[test]
fn sha256_against_known_value_and_case_data() {
    let i = report("From: a@example.com\n");
    assert_eq!(cell(&i, "Case", "SHA-256", 1), KNOWN_SHA);
    assert_eq!(cell(&i, "Case", "Size (bytes)", 1), "20");
    assert_eq!(cell(&i, "Case", "File name", 1), "test.eml");
    assert_eq!(cell(&i, "Case", "Email date (Date)", 1), "");
    assert!(sheet(&i, "Route").rows.is_empty());
    assert!(cell(&i, "Case", "Analysis start (UTC)", 1).ends_with('Z'));
}

#[test]
fn clear_errors() {
    assert_eq!(analyze("a.eml", b""), Err(AnalysisError::Empty));
    for garbage in [
        "hello world\n",
        "Note: something\n\nbody",
        "\n\n\n",
        "\u{0}\u{1}\u{2}",
    ] {
        assert_eq!(
            analyze("a.eml", garbage.as_bytes()),
            Err(AnalysisError::NotAnEmail)
        );
    }
}

#[test]
fn route_with_utc_delta_and_ips() {
    let i = report(FULL);
    let t = sheet(&i, "Route");
    assert_eq!(column(t, 0), ["1", "2", "3"]);
    assert_eq!(
        column(t, 6),
        [
            "2026-01-05T12:00:10Z",
            "2026-01-05T12:00:05Z",
            "2026-01-05T12:30:00Z"
        ]
    );
    assert_eq!(column(t, 7), ["", "-00:00:05", "+00:29:55"]);
    assert_eq!(
        column(t, 3),
        ["2001[:]db8[:][:]1", "198[.]51[.]100[.]7", ""]
    );
    assert_eq!(t.rows[1][1].value, "mx[.]example[.]net");
    assert_eq!(t.rows[1][8].value, "ESMTPS (TLSv1[.]3)");
    assert_eq!(
        t.rows[0][10].value,
        "The oldest one: the bottom-most Received"
    );
    assert_eq!(t.rows[1][10].origin, Origin::Analyst);
    assert!(
        !all_text(&i).contains("Zone"),
        "PST next to -0800 is normal"
    );
}

#[test]
fn invalid_dates_no_zone_and_many_hops() {
    let mut email = String::from("Received: by a.example.com; yesterday afternoon\n");
    email += "Received: by b.example.com; 5 Jan 2026 10:00:00\n";
    email += "Received: by c.example.com; 5 Jan 2026 10:00:00 -0000\n";
    for _ in 0..9 {
        email += "Received: by d.example.com; 5 Jan 2026 08:00:00 +0000\n";
    }
    email += "Date: not a date\n";
    let i = report(&email);
    let t = sheet(&i, "Route");
    assert_eq!(t.rows.len(), 12);
    assert_eq!(t.rows[11][6].value, "INVALID DATE: yesterday afternoon");
    assert_eq!(t.rows[11][7].value, "");
    assert_eq!(t.rows[10][6].value, "2026-01-05T10:00:00Z (unknown zone)");
    assert_eq!(t.rows[9][6].value, "2026-01-05T10:00:00Z (unknown zone)");
    assert_eq!(cell(&i, "Case", "Email date (Date)", 1), "not a date");
    assert!(column(sheet(&i, "Audit log"), 1).contains(&"Parse error"));
}

#[test]
fn authentication_matches_signatures_by_identity() {
    let i = report(FULL);
    let row = |m: &str, c| cell(&i, "Authentication", m, c).to_owned();
    assert_eq!(row("SPF", 1), "softfail");
    assert_eq!(row("SPF", 3), "mailing[.]example[.]org");
    assert_eq!(row("SPF", 5), "No");
    assert_eq!(row("DKIM (signature 1)", 1), "fail");
    assert_eq!(row("DKIM (signature 1)", 5), "No");
    assert_eq!(row("DKIM (signature 2, if any)", 1), "pass");
    assert_eq!(
        row("DKIM (signature 2, if any)", 4),
        "d=example[.]com; s=s1"
    );
    assert_eq!(row("DKIM (signature 2, if any)", 5), "Yes");
    assert_eq!(row("DMARC", 1), "fail");
    assert_eq!(row("DMARC", 5), "Yes");
    assert_eq!(row("ARC", 1), "none");
    assert_eq!(row("ARC", 3), "seal[.]example[.]net");
    assert!(row("ARC", 4).starts_with("cv=none; i=1;"));
    assert_eq!(row("ARC", 5), "Not applicable");
    let log = all_text(&i);
    assert!(log.contains("There are 3 DKIM signatures"));
    assert!(log.contains("There are 2 Authentication-Results"));
}

#[test]
fn identities_and_subject() {
    let i = report(FULL);
    let id = |c: &str, n| cell(&i, "Identities", c, n).to_owned();
    assert_eq!(id("From (display name)", 1), "Tech Suppört");
    assert_eq!(id("Reply-To", 2), "example[.]org");
    assert_eq!(id("Reply-To", 3), "No");
    assert_eq!(id("Return-Path", 3), "No");
    assert_eq!(id("Sender", 3), "Not applicable");
    assert_eq!(
        id("envelope-from (in a Received)", 2),
        "mailing[.]example[.]org"
    );
    assert_eq!(id("Message-ID", 2), "generator[.]example[.]net");
    assert_eq!(id("X-Mailer / User-Agent", 1), "PHPMailer 6[.]1");
    assert!(id("Other X- headers", 1).contains("X-Originating-IP: [192[.]0[.]2[.]44]"));
    assert!(id("List-Unsubscribe", 1).contains("?[parameters omitted]"));
    assert!(!all_text(&i).contains("omitted] omitted"));
    let subject = cell(&i, "Case", "Subject", 1);
    assert!(
        subject.starts_with("Invoice nº 7 for vi***[@]"),
        "{subject}"
    );
}

#[test]
fn privacy_and_defang() {
    let i = report(FULL);
    let text = all_text(&i);
    assert_eq!(cell(&i, "Identities", "To", 1), "vi***[@]***le[.]net");
    assert_eq!(
        cell(&i, "Case", "Receiving account", 1),
        "vi***[@]***le[.]net"
    );
    for forbidden in [
        "victim.test",
        "victim[.]test",
        "SECRET",
        "user=",
        "id=9",
        "http",
    ] {
        assert!(!text.contains(forbidden), "{forbidden} appears");
    }
    for t in i
        .tables
        .iter()
        .filter(|t| !["Case", "Audit log"].contains(&t.name.as_str()))
    {
        for c in t
            .rows
            .iter()
            .flatten()
            .filter(|c| c.origin != Origin::Fixed)
        {
            let rest = c.value.replace("[.]", "").replace("[@]", "");
            assert!(!rest.contains(['.', '@']), "{}: {}", t.name, c.value);
        }
    }
}

#[test]
fn ips_domains_and_iocs() {
    let i = report(FULL);
    let ips = sheet(&i, "IPs");
    assert_eq!(
        column(ips, 0),
        [
            "2001[:]db8[:][:]1",
            "198[.]51[.]100[.]7",
            "203[.]0[.]113[.]9",
            "192[.]0[.]2[.]44"
        ]
    );
    assert!(column(ips, 9).iter().all(|n| n.is_empty()));
    assert_eq!(
        cell(&i, "Domains", "example[.]org", 1),
        "Return-Path / Sender; Reply-To; List-Unsubscribe; DKIM d=; HELO / PTR; Link in the body"
    );
    assert_eq!(cell(&i, "Domains", "example[.]com", 1), "From; DKIM d=");

    let iocs = sheet(&i, "IOCs");
    let has = |kind: &str, value: &str| {
        iocs.rows
            .iter()
            .any(|f| f[0].value == kind && f[1].value == value)
    };
    assert!(has(
        "url",
        "hxxps://evil[.]example[.]org/login?[parameters omitted]"
    ));
    assert!(has("email", "help[@]example[.]org"));
    assert!(has("filename", "abc[.]txt"));
    assert!(has("md5", "900150983cd24fb0d6963f7d28e17f72"));
    assert!(has("sha1", "a9993e364706816aba3e25717850c26c9cd0d89d"));
    assert!(has(
        "sha256",
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    ));
    assert!(!has("domain", "example[.]net"));
}

#[test]
fn private_ips_with_note() {
    let email = "From: a@example.com\n\
        Received: from a ([192.168.1.1]) by b; 5 Jan 2026 10:00:00 +0000\n\
        Received: from a ([IPv6:fe80::1]) by b; 5 Jan 2026 10:00:00 +0000\n\
        Received: from a ([172.20.0.1]) by b; 5 Jan 2026 10:00:00 +0000\n";
    let i = report(email);
    assert_eq!(column(sheet(&i, "IPs"), 9), ["Private or reserved IP"; 3]);
}

#[test]
fn suggested_findings() {
    let i = report(FULL);
    let texts = column(sheet(&i, "Findings"), 1).join("\n");
    for expected in [
        "Reply-To uses a different domain",
        "shows www[.]example[.]com but points to evil[.]example[.]org",
        "1x1",
        "goes backwards",
        "SPF: the receiver reports softfail",
        "DKIM (signature 1): the receiver reports fail",
        "DMARC: the receiver reports fail",
    ] {
        assert!(texts.contains(expected), "{expected} missing in {texts}");
    }
    assert!(
        column(sheet(&i, "Findings"), 3)
            .iter()
            .all(|e| *e == "Hypothesis")
    );
    let slow = "From: a@example.com\n\
        Received: by b; 5 Jan 2026 12:00:00 +0000\n\
        Received: by a; 5 Jan 2026 10:00:00 +0000\n";
    assert!(all_text(&report(slow)).contains("More than 1 hour"));
}

#[test]
fn hostile_cases_do_not_panic() {
    let emails = [
        "Return-Path: <>\nSubject: =?x-odd?Q?hello?= =?utf-8?Q?=\nFrom: \"not closed\n".to_owned(),
        "From: ((((<<<@@@\nReceived: (((( from [ ; ñ\nDKIM-Signature: ;;;=\n".to_owned(),
        "From: a@example.com\n  \nno colon\n: empty\nAuthentication-Results: ;;=;\n".to_owned(),
        format!("Subject: {}\n", "ñ=?".repeat(50_000)),
        format!(
            "From: a@example.com\nContent-Type: text/html\n\n{}{}",
            "<a href='".repeat(20_000),
            "&ñ<".repeat(20_000)
        ),
    ];
    let mut emails = emails.to_vec();
    emails.push(format!(
        "To: a@example.com\n\n{}",
        "https://a.example.com📍".repeat(20_000)
    ));
    emails.push(format!(
        "To: a@example.com\nX-A: {}\n",
        "QUJD/%40ab=".repeat(20_000)
    ));
    emails.push(format!(
        "To: a@example.com\nContent-Type: text/html\n\n{}",
        "<a href=\"http://a.example.org\">b.example.net</a>".repeat(5_000)
    ));
    for e in emails {
        report(&e);
    }
    let i = report("Return-Path: <>\nSubject: =?x-odd?Q?hello?=\n");
    assert_eq!(cell(&i, "Identities", "Return-Path", 1), "<>");
    assert_eq!(cell(&i, "Identities", "Return-Path", 2), "");
    assert_eq!(cell(&i, "Identities", "From (address)", 1), "");
    assert!(cell(&i, "Case", "Subject", 1).contains("unknown charset"));
    assert!(all_text(&i).contains("The From header is missing"));
    assert!(!column(sheet(&i, "IOCs"), 0).contains(&"email"));
}

#[test]
fn audit_log_in_order_and_record() {
    let mut i = report(FULL);
    audit_log::record(&mut i, "CSV export", "Successful");
    let actions = column(sheet(&i, "Audit log"), 1);
    assert_eq!(actions[..2], ["File load", "SHA-256 calculation"]);
    assert_eq!(actions.last(), Some(&"CSV export"));
    assert!(actions.contains(&"Analysis warning"));
    let sha = cell(&i, "Case", "SHA-256", 1);
    assert_eq!(sheet(&i, "Audit log").rows[1][4].value, sha);
}
