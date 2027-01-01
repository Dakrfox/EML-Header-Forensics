# EML Header Forensics

EML Header Forensics is a lightweight desktop tool written in Rust that automates the repetitive part of email header investigations. Load an `.eml` file and it computes the file's SHA-256 hash, reconstructs the delivery path, extracts SPF, DKIM, DMARC and ARC results, and compares every sender identity against the From domain. The results fill a structured, defanged case table that analysts can review, complete and export to CSV or JSON. The tool gathers the evidence; the final verdict stays with the analyst.

## How to use it

1. Open the application.
2. Click **Open .eml** or drag the file onto the window.
3. Review the sheets with the tabs at the bottom and complete what is missing.
4. Optional: click **Look up CNAMEs** and confirm to fill the DNS sheet. This is the only step that uses the network.
5. Click **Export CSV** (one file per sheet, in a new folder) or **Export JSON** (everything in one file).

The color of each cell shows where the data comes from:

| Color | Meaning |
|---|---|
| Blue | Extracted from the email |
| Yellow | Suggested by the app: confirm it |
| Purple | Online data: filled by the CNAME lookup or by hand |
| Green | You decide |

## What it fills in

| Sheet | Content |
|---|---|
| Case | Hash, size, subject, date, receiving account |
| Route | One hop per `Received`, with UTC time and time between hops |
| Authentication | SPF, DKIM, DMARC and ARC according to the receiver |
| Identities | From, Sender, Reply-To, Return-Path, Message-ID... |
| IPs, Domains, IOCs | Indicators found in headers, body and attachments |
| Findings | Observable signals, always as hypotheses |
| Audit log | What the app did, with UTC time |
| DNS | Empty until you run the CNAME lookup or fill it in by hand |

## Privacy and security

- The email is processed in memory: the app does not save or copy it.
- Opening and exporting never use the network. It is used only when you click **Look up CNAMEs** and confirm.
- Links and attachments are never opened.
- IPs, domains, addresses and links are shown defanged (`example[.]com`, `hxxps://`).
- The recipient's address is masked, with the known flaws described below, and link parameters are omitted.

**Always review an export before publishing it.**

## CNAME lookup

The button asks the system's DNS servers for the CNAME record of each host seen in the email, and follows the names they point to (up to 8 per host). Your DNS provider sees these queries, and **whoever controls the DNS of those domains may notice them**.

- Up to 50 hosts are queried. Hosts that contain the recipient's address in a form the app can mask are skipped. A host that identifies the recipient in any other way (for example, a tracking subdomain) is queried: read the list before confirming.
- A query waits at most 5 seconds and the whole lookup about 60.
- Running it again updates its own rows. Rows you added or edited are kept, and a failed retry does not replace an earlier answer.

## Limitations of version 0.1

**Test version: do not use it yet as your only source in real cases.** Check the Authentication sheet by hand, since it can miss results or accept those of a malicious sender, and make sure your address does not appear in what you export.

- The only DNS query it makes is the manual CNAME lookup. It does not query other record types, RDAP, ASN or reputation.
- It does not validate DKIM signatures: it shows the result recorded by the receiving server.
- Files up to 50 MB.
- Tested only on Windows 11.

## Build from source

You need [Rust](https://rustup.rs) and, on Windows, the Microsoft C++ Build Tools.

```powershell
git clone https://github.com/Dakrfox/EML-Header-Forensics.git
cd EML-Header-Forensics
cargo run
```

To create the final executable, at `target\release\eml-header-forensics.exe`:

```powershell
cargo build --release
```

To run the tests:

```powershell
cargo test
```

## Structure

```text
src/
├── main.rs        starts the app
├── lib.rs         declares the modules
├── model.rs       shared types: Report, Table, Cell
├── analysis/      reads the .eml: one module per sheet
├── export.rs      CSV and JSON
├── lookup.rs      manual CNAME lookup (the only network use)
└── ui/            the window
```

The full specification is in [docs/SPECIFICATION.md](docs/SPECIFICATION.md).
