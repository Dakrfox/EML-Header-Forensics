# EML Header Forensics

EML Header Forensics is a lightweight desktop tool written in Rust that automates the repetitive part of email header investigations. Load an `.eml` file and it computes the file's SHA-256 hash, reconstructs the delivery path, extracts SPF, DKIM, DMARC and ARC results, and compares every sender identity against the From domain. The results fill a structured, defanged case table that analysts can review, complete and export to CSV or JSON. The tool gathers the evidence; the final verdict stays with the analyst.

## How to use it

1. Open the application.
2. Click **Open .eml** or drag the file onto the window.
3. Review the sheets with the tabs at the bottom and complete what is missing.
4. Click **Export CSV** (one file per sheet, in a new folder) or **Export JSON** (everything in one file).

The color of each cell shows where the data comes from:

| Color | Meaning |
|---|---|
| Blue | Extracted from the email |
| Yellow | Suggested by the app: confirm it |
| Purple | Needs an online lookup: fill it in by hand |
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
| DNS | Empty: filled in by hand |

## Privacy and security

- The email is processed in memory: the app does not save it, copy it or use the network.
- Links and attachments are never opened.
- IPs, domains, addresses and links are shown defanged (`example[.]com`, `hxxps://`).
- The recipient's address is masked, with the known flaws described below, and link parameters are omitted.

**Always review an export before publishing it.**

## Limitations of version 0.1

**Test version: do not use it yet as your only source in real cases.** Check the Authentication sheet by hand, since it can miss results or accept those of a malicious sender, and make sure your address does not appear in what you export.

- It does not query DNS, RDAP, ASN or reputation.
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
└── ui/            the window
```

The full specification is in [docs/SPECIFICATION.md](docs/SPECIFICATION.md).
