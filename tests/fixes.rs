use eml_header_forensics::{
    analysis::analyze,
    model::{Report, Table},
};

const RECIPIENT: &str = "victim.test@example.net";

fn report(email: &str) -> Report {
    analyze("p.eml", email.as_bytes()).expect("valid email")
}

fn sheet<'a>(i: &'a Report, name: &str) -> &'a Table {
    i.tables.iter().find(|t| t.name == name).expect("sheet")
}

fn all_text(i: &Report) -> String {
    let cells = i.tables.iter().flat_map(|t| t.rows.iter().flatten());
    cells
        .map(|c| c.value.as_str())
        .collect::<Vec<_>>()
        .join("\n")
}

fn cell<'a>(i: &'a Report, name: &str, key: &str, col: usize) -> &'a str {
    let row = sheet(i, name).rows.iter().find(|f| f[0].value == key);
    &row.unwrap_or_else(|| panic!("no row {key}"))[col].value
}

fn has_ioc(i: &Report, kind: &str, value: &str) -> bool {
    sheet(i, "IOCs")
        .rows
        .iter()
        .any(|f| f[0].value == kind && f[1].value == value)
}

fn base64(data: &str, url: bool) -> String {
    let mut alphabet = String::from_iter(('A'..='Z').chain('a'..='z').chain('0'..='9'));
    alphabet.push_str(if url { "-_" } else { "+/" });
    let bits: String = data.bytes().map(|b| format!("{b:08b}")).collect();
    let mut out: String = bits
        .as_bytes()
        .chunks(6)
        .map(|c| {
            let group = format!("{:0<6}", String::from_utf8_lossy(c));
            let n = usize::from_str_radix(&group, 2).expect("binary");
            alphabet.as_bytes()[n] as char
        })
        .collect();
    while !url && out.len() % 4 != 0 {
        out.push('=');
    }
    out
}

#[test]
fn encoded_recipient_address() {
    let data = "id=7;to=Victim.Test@Example.NET;end";
    let b64 = base64(data, false);
    let b64url = base64(RECIPIENT, true);
    let hex: String = data.bytes().map(|b| format!("{b:02X}")).collect();
    let percent: String = RECIPIENT.bytes().map(|b| format!("%{b:02x}")).collect();
    let at_sign = "victim.test%40example.net";
    let email = format!(
        "To: {RECIPIENT}\n\
         Received: from {b64url}.example.org by mx.example.net; 5 Jan 2026 10:00:00 +0000\n\
         X-One: {b64}\n\
         X-Two: prefix-{b64url}\n\
         X-Three: {hex}\n\
         X-Four: {percent} {at_sign}\n\
         Message-ID: <{b64url}@example.org>\n\
         List-Unsubscribe: <https://leave.example.org/u/{b64}/x>\n\
         \n\
         https://web.example.org/r/{b64url}\n"
    );
    let i = report(&email);
    let out = all_text(&i).to_lowercase();
    for code in [&b64, &b64url, &hex, &percent, &at_sign.to_owned()] {
        let code = code.trim_end_matches('=').to_lowercase();
        assert!(!out.contains(&code), "{code} is still there");
    }
    let mark = "[encoded: contains the recipient's address]";
    assert!(all_text(&i).contains(&format!("X-One: {mark}; X-Two: {mark}")));
    assert!(out.contains(&format!("/u/{mark}/x")));
    let other = base64("nothing to hide in here", false);
    let i = report(&format!("To: {RECIPIENT}\nX-One: {other}\n"));
    assert!(all_text(&i).contains(&other));
}

#[test]
fn url_without_emojis_or_punctuation_in_the_host() {
    let i = report(
        "From: a@example.com\n\n\
         Come to https://domain.example.com📍 or to https://other.example.org, now.\n\
         IDN: https://señal.example.net/path… end\n",
    );
    assert!(has_ioc(&i, "url", "hxxps://domain[.]example[.]com"));
    assert!(has_ioc(&i, "url", "hxxps://other[.]example[.]org"));
    assert!(has_ioc(&i, "url", "hxxps://señal[.]example[.]net/path"));
    assert!(has_ioc(&i, "domain", "domain[.]example[.]com"));
    assert!(!all_text(&i).contains('📍'));
}

#[test]
fn iocs_without_private_or_reserved_ips() {
    let mut email = String::from("From: a@example.com\n");
    for ip in [
        "10.1.2.3",
        "127.0.0.1",
        "100.64.0.1",
        "224.0.0.1",
        "240.0.0.1",
        "IPv6:fe80::1",
        "198.51.100.7",
    ] {
        email += &format!("Received: from a ([{ip}]) by b; 5 Jan 2026 10:00:00 +0000\n");
    }
    let i = report(&email);
    let ips: Vec<_> = sheet(&i, "IOCs")
        .rows
        .iter()
        .filter(|f| f[0].value == "ip")
        .map(|f| f[1].value.as_str())
        .collect();
    assert_eq!(ips, ["198[.]51[.]100[.]7"]);
    assert_eq!(sheet(&i, "IPs").rows.len(), 7);
    assert_eq!(
        cell(&i, "IPs", "100[.]64[.]0[.]1", 9),
        "Private or reserved IP"
    );
}

#[test]
fn spoofed_domain_is_not_an_ioc() {
    let i = report(
        "From: a@example.org\nContent-Type: text/html\n\n\
         <a href=\"https://evil.example.org/x\"><b>https://www.bank.example.com/sign-in</b></a>\n\
         <a href=\"https://evil.example.org/y\">shop.example.net</a>\n",
    );
    assert!(has_ioc(&i, "url", "hxxps://evil[.]example[.]org/x"));
    let iocs: Vec<_> = sheet(&i, "IOCs").rows.iter().map(|f| &f[1].value).collect();
    assert!(
        !iocs
            .iter()
            .any(|v| v.contains("bank") || v.contains("example[.]com") || v.contains("shop")),
        "{iocs:?}"
    );
    for domain in ["example[.]com", "example[.]net"] {
        let note = cell(&i, "Domains", domain, 10);
        assert!(
            note.starts_with("Visible text of a link, not its destination"),
            "{note}"
        );
    }
    assert!(all_text(&i).contains("shows www[.]bank[.]example[.]com but points to"));
}

#[test]
fn domains_grouped_by_registrable() {
    let i = report(
        "To: x@target.net\nFrom: a@mail.example.com\nReply-To: b@example.com\n\
         Message-ID: <1@mta.sender.com.co>\n",
    );
    let names: Vec<_> = sheet(&i, "Domains")
        .rows
        .iter()
        .map(|f| &f[0].value)
        .collect();
    assert_eq!(names, ["example[.]com", "sender[.]com[.]co"]);
    assert_eq!(cell(&i, "Domains", "example[.]com", 1), "From; Reply-To");
    assert_eq!(
        cell(&i, "Domains", "example[.]com", 10),
        "Hosts seen: mail[.]example[.]com; example[.]com"
    );
}

#[test]
fn named_zone_with_offset_does_not_warn() {
    let i = report(
        "Received: by c; 5 Jan 2026 10:00:00 -0800 (PST)\n\
         Date: Mon, 5 Jan 2026 10:00:00 -0800 (PST)\n",
    );
    assert!(!all_text(&i).contains("Zone"), "{}", all_text(&i));
    let i = report("Received: by c; 5 Jan 2026 10:00:00 PST\n");
    assert!(all_text(&i).contains("hop 1 (PST)"));
}

#[test]
fn arc_without_result_uses_the_latest_seal() {
    let i = report(
        "Authentication-Results: mx.example.net; spf=pass\n\
         ARC-Seal: i=1; cv=none; d=one.example.net\n\
         ARC-Seal: i=2; cv=pass; d=two.example.net\n",
    );
    assert_eq!(cell(&i, "Authentication", "ARC", 1), "pass");
    assert_eq!(cell(&i, "Authentication", "ARC", 3), "two[.]example[.]net");
}

#[test]
fn ipv6_defanged_everywhere_without_touching_times() {
    let i = report(
        "Received: by 2001:db8:a05::5 with SMTP; 5 Jan 2026 10:20:30 +0000\n\
         X-Received: by 2001:db8::9 with SMTP id z; Mon, 5 Jan 2026 10:20:30 +0000\n",
    );
    assert_eq!(
        sheet(&i, "Route").rows[0][1].value,
        "2001[:]db8[:]a05[:][:]5"
    );
    let others = cell(&i, "Identities", "Other X- headers", 1);
    assert!(others.contains("by 2001[:]db8[:][:]9 with"), "{others}");
    assert!(others.contains("10:20:30"), "{others}");
}
