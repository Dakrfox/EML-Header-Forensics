# Decisions about the specification

These decisions override the text below when they do not match.

1. **SHA-256** in lowercase.
2. **Privacy:** `To` and `Delivered-To` are always masked during analysis (`lu***[@]***le[.]com`). There is no switch. The recipient's full address must not appear in other cells either (Received `for`, other X- headers, links, IOCs).
3. **URL:** only scheme, host and path are shown. Parameters are replaced by `?[parameters omitted]`, because they usually carry recipient tokens.
4. **Organizational domain:** `psl` crate (embedded list, no network).
5. **Findings:** the app does propose SUGGESTED findings, only from observable facts: Reply-To with a different domain, link text that shows a domain different from the destination, 1x1 image, more than 1 hour between hops, negative delta, SPF/DKIM/DMARC other than pass. Status `Hypothesis`, without asserting intent.
6. **"Trusted?"** in Route is left to the analyst: deciding it requires knowing the receiving infrastructure.
7. **JSON:** direct serialization of `Report` (`file`, `tables`, each cell with `value` and `origin`).
8. **Editing:** everything can be corrected except the fixed texts.
9. **Route:** one row per real Received, with no empty filler rows.
10. **Limit:** 50 MB per file, enforced in the interface.
11. **Drop-down lists and column filters:** not in version 1.
12. **Language:** the app, its sheets and its exports are in English. The original template was in Spanish, so its texts are translated here.
13. **CNAME lookup:** the one network feature. It runs only when the analyst clicks **Look up CNAMEs** and confirms; loading and exporting never use the network. Rules in §1.5.

---

# Specification: EML Header Forensics v1

Source: plantilla.txt (empty Excel template, in Spanish). This specification does not define technology; only what the app does.

## 0. Conventions

- **Field classes**
  - **AUTO**: the app extracts or calculates it from the .eml.
  - **SUGGESTED**: the app proposes the value; the analyst confirms or corrects it.
  - **ONLINE**: empty on load (requires DNS, RDAP or reputation). Editable by hand; only the CNAME lookup fills any (§1.5).
  - **ANALYST**: empty; the analyst writes it.
- **Defang** on every visible or exported value (IP, domain, URL, email, IOC): `.` → `[.]`, `@` → `[@]`, `http` → `hxxp`. `https` → `hxxps` (own decision, see Open questions).
- **Fixed texts**: copied literally from the template.
- **Lists**: each column with a list uses the validation of the hidden sheet "Dropdown options" (not exported). A value outside the list is kept as is and flagged; validation does not block.
- **Sheet names and headers**: exactly as in the template, same order.

## 1. Sheets

Order: Case, Route, Authentication, Identities, DNS, IPs, Domains, IOCs, Findings, Audit log.
They are exported to CSV and to JSON. "Guide" and "Dropdown options" are not exported (documentation and list source).

### 1.1 Case sheet
Columns: `Field` | `Value` | `Where it comes from` (fixed text, kept).

| Field | Class | Source / rule |
|---|---|---|
| Case ID | ANALYST | Free text, for example CASE-001 |
| Analyst | ANALYST | Analyst's name |
| Analysis start (UTC) | AUTO | Load time, ISO 8601 in UTC with `Z` |
| Receiving account | AUTO | `Delivered-To`; masked in export (§4) |
| How it was exported | ANALYST | Free text (e.g. Gmail > Show original > Download original) |
| File name | AUTO | Base name of the .eml |
| Size (bytes) | AUTO | File length |
| SHA-256 | AUTO | Uppercase hex, like `Get-FileHash` |
| Hash verified again | ANALYST | Date and result of the re-verification |
| Subject | AUTO | Decoded `Subject` (RFC 2047) |
| Email date (Date) | AUTO | Original `Date` value without normalizing |
| Email type | ANALYST | List A1:A5 |
| Final verdict | ANALYST | One sentence |
| Verdict confidence | ANALYST | List B1:B3 |

### 1.2 Route sheet
Fixed rows: A2:A9 = 1 to 8. K2 = `The oldest one: the bottom-most Received`. If there are more than 8 hops, the app adds rows.

| Column | Class | Source / rule |
|---|---|---|
| Hop | AUTO | 1 = bottom-most Received |
| Receiver (by) | AUTO | `by` field |
| Declared sender (from / HELO) | AUTO | `from` field |
| Sender IP | AUTO | IP in brackets; IPv4 or IPv6; defang |
| rDNS / PTR of the IP | ONLINE | |
| Original time (with zone) | AUTO | Date of the Received with its offset |
| UTC time | AUTO | Original time minus its offset |
| Delta vs. previous hop | AUTO | `±HH:MM:SS`. Hop 1 empty. Negative: shown with a visual warning |
| TLS / protocol | AUTO | `with` clause (ESMTP, ESMTPS, ESMTPSA, etc.) and `TLS` if present |
| Trusted? | ANALYST | List C1:C3 (Yes, No, Partial) |
| Notes | ANALYST | |

### 1.3 Authentication sheet
Fixed rows: A2 `SPF`, A3 `DKIM (signature 1)`, A4 `DKIM (signature 2, if any)`, A5 `DMARC`, A6 `ARC`.

| Column | Class | Source / rule |
|---|---|---|
| Mechanism | (fixed) | Row text |
| Receiver result | AUTO | Token after `spf=`, `dkim=`, `dmarc=`, `arc=` in the topmost `Authentication-Results` |
| My verification | ANALYST | List E1:E7 (pass, fail, softfail, neutral, none, temperror, permerror) |
| Evaluated domain | AUTO | SPF: domain of `smtp.mailfrom`. DKIM: `d=`. DMARC: `header.from`. ARC: `d=` of the ARC-Seal |
| Identity used | AUTO | SPF: `smtp.mailfrom`. DKIM: `d=` and `s=`. DMARC: `header.from`. ARC: `cv=` and ARC-Authentication-Results |
| Aligned with From? | SUGGESTED | List D1:D3 (Yes, No, Not applicable). ARC: Not applicable. Rule §2.8 |
| Supporting DNS record | ONLINE | |
| Notes | ANALYST | |

### 1.4 Identities sheet
Fixed rows (A2:A13): `From (display name)`, `From (address)`, `Sender`, `Reply-To`, `Return-Path`, `envelope-from (in a Received)`, `Message-ID`, `List-Unsubscribe`, `X-Mailer / User-Agent`, `Other X- headers`, `To`, `Delivered-To`.

| Column | Class | Source / rule |
|---|---|---|
| Field | (fixed) | Row |
| Value (defanged) | AUTO | Header value; `<>` if Return-Path is empty. Several values separated by `; ` |
| Domain | AUTO | Domain extracted from Value; empty if there is none |
| Same domain as From? | SUGGESTED | List F1:F3 (Yes, No, Not applicable). Compared with the domain of From (address) |
| Why it matters | (fixed) | Row text, kept |
| Observation | ANALYST | |

`To` and `Delivered-To` are masked in export (§4).

### 1.5 DNS sheet
No rows on load. All columns ONLINE except the last three, which the analyst writes in rows added by hand.

**CNAME lookup** (manual, after a confirmation that lists the hosts):

- Hosts: those actually seen in the email (headers and links), without IP addresses, link text domains or repeats; at most 50. A host that contains the recipient's address in a form the app masks is not queried.
- One CNAME query per name, with a final dot (no search suffixes), using the system's DNS servers over UDP/TCP. Names pointed to are followed, up to 8 queries per host, stopping on a loop or on a target that contains the recipient's address.
- Limits: 5 seconds per query, 60 seconds overall, 8 hosts at a time.
- One row per queried name: defanged name and answer, `CNAME`, TTL, UTC time, `hickory-resolver`, purpose, and the status in Notes (`CNAME found`, `No CNAME record`, `Name does not exist (NXDOMAIN)`, `Timed out`, `Lookup failed: …`, `Not queried: …`).
- Running it again updates the rows it wrote. Rows added or edited by the analyst are kept, and a failed retry does not replace an earlier answer. The Audit log records each lookup.

| Column | Class | Source / rule |
|---|---|---|
| Queried name | ONLINE | |
| Type | ONLINE | List B2:B21 (A, AAAA, MX, TXT, CNAME, PTR, NS, SOA) |
| Answer value | ONLINE | |
| TTL | ONLINE | |
| Queried (UTC) | ONLINE | |
| Command or tool | ANALYST | Command used, for traceability |
| Purpose | ANALYST | |
| Notes | ANALYST | |

### 1.6 IPs sheet
One row per unique IP.
IP sources: Received (Route), `client-ip` from `Authentication-Results`, `X-Originating-IP`.

| Column | Class | Source / rule |
|---|---|---|
| IP (defanged) | AUTO | From Received and authentication headers |
| PTR / rDNS | ONLINE | |
| ASN | ONLINE | |
| Organization | ONLINE | |
| Country | ONLINE | |
| Range (CIDR) | ONLINE | |
| Reputation (source: score) | ONLINE | |
| Blocklists | ONLINE | |
| Queried (UTC) | ONLINE | |
| Notes | SUGGESTED | `Private or reserved IP` when it applies (§2.10) |

### 1.7 Domains sheet
One row per unique domain. Sources: From, Sender, Reply-To, Return-Path, DKIM `d=`, Message-ID domain, List-Unsubscribe, To, domains of body links (as text only; never opened).

| Column | Class | Source / rule |
|---|---|---|
| Domain (defanged) | AUTO | |
| Role in the email | AUTO | List I1:I8 (From, Return-Path / Sender, Reply-To, DKIM d=, Message-ID, HELO / PTR, Link in the body, List-Unsubscribe). Several roles separated by `; ` |
| Created (RDAP) | ONLINE | |
| Queried (UTC) | ONLINE | |
| Age (days) | ONLINE | |
| Registrar | ONLINE | |
| NS | ONLINE | |
| MX | ONLINE | |
| Published SPF / DMARC | ONLINE | |
| Imitates a brand? | ANALYST | List H1:H3 (Yes, No, Possibly) |
| Notes | ANALYST | |

### 1.8 IOCs sheet
| Column | Class | Source / rule |
|---|---|---|
| Type | AUTO | List L1:L8 (domain, url, ip, email, md5, sha1, sha256, filename) |
| Value (defanged) | AUTO | See types in §2.11 |
| Context | AUTO | Where it appears: `Received hop 3`, `From`, `Attachment 1`, `Link in the body` |
| Source | AUTO | List M1:M4 (Header, Body, Attachment, DNS / OSINT). In v1 only Header, Body or Attachment |
| Confidence | ANALYST | List K1:K3 (High, Medium, Low) |
| Publishable? | ANALYST | List J1:J2 (Yes, No) |

### 1.9 Findings sheet
The app does not create findings in v1; the analyst writes them.

| Column | Class | Source / rule |
|---|---|---|
| # | AUTO | Numbering |
| Finding | ANALYST | |
| Evidence (sheet and row) | ANALYST | E.g. `Authentication row 5` |
| Status | ANALYST | List O1:O3 (Hypothesis, Confirmed, Discarded) |
| Confidence | ANALYST | List N1:N3 (High, Medium, Low) |
| ATT&CK | ANALYST | Technique ID |
| Notes | ANALYST | |

### 1.10 Audit log sheet
Every action of the app is recorded automatically (AUTO). The analyst adds their own rows (ANALYST).

| Column | Class | Source / rule |
|---|---|---|
| Time (UTC) | AUTO / ANALYST | ISO 8601 UTC |
| Action | AUTO / ANALYST | E.g. `File load`, `SHA-256 calculation`, `CSV export`, `Parse error` |
| Tool | AUTO / ANALYST | App name and version, or the tool used |
| Result | AUTO / ANALYST | Short text. Includes failures |
| Hash after (if applicable) | AUTO | SHA-256 after the action, if any |

## 2. Extraction rules

1. **Header unfolding**: a line starting with a space or tab continues the previous one. Header names are case-insensitive.
2. **Order of Received**: read from bottom to top. The bottom-most is hop 1.
3. **Received fields**: `from`, `by`, `with`, IP in brackets and date after the last `;`. A Received can span several lines.
4. **Date to UTC**: RFC 5322 with offset. UTC = local time − offset (`-0800` adds 8 h; `+0800` subtracts 8 h). Offset `-0000` is treated as unknown UTC and flagged.
5. **Delta**: `UTC(n) − UTC(n−1)`. Negative: shown with a warning (possible clock skew).
6. **Invalid date**: `UTC time` = `INVALID DATE: <text>`, delta empty, recorded in the Audit log.
7. **RFC 2047** (`=?charset?B|Q?text?=`): charsets utf-8, iso-8859-1 and windows-1252. Adjacent encoded-words without a space between them are joined; the space between two encoded-words is ignored. Unknown charset: the raw text is shown and flagged.
8. **DMARC alignment**: the From domain is compared with the domain of `smtp.mailfrom` (SPF) or `d=` (DKIM). Without DNS the policy is unknown, so relaxed alignment is assumed (organizational domain). Organizational domain from the Public Suffix List embedded in the app. Aligned = Yes; not aligned = No; no data = Not applicable.
9. **Several DKIM signatures**: the first two go to rows 3 and 4. If there are more, the total is recorded in the Audit log.
10. **Several Authentication-Results**: the first one is used (the final receiver's). The others are recorded in the Audit log.
11. **IOC types**: `ip` (IPs from Received, Authentication-Results and `X-Originating-IP`); `domain`; `url` and `email` (as text only); `filename` and md5, sha1, sha256 hashes of each attachment decoded in memory.
12. **Unique headers** (`From`, `Date`, `Subject`, `Message-ID`, `Return-Path`): if there are duplicates the first one is used and it is recorded in the Audit log.
13. **Links**: extracted from the body as text, defanged, and never opened or resolved.

## 3. Edge cases to test

1. Missing `From` header: Identities empty, IOC not created, Audit log with a warning.
2. Missing or invalid `Date`: `Email date (Date)` empty or raw value, Route without times.
3. Duplicated `Received` headers or none: all are processed; none = empty Route, not an error.
4. Duplicated `Subject`: the first one is used (rule 12).
5. Named time zone (`(UTC)`, `(PST)`) or no offset: flagged.
6. IPv6 (`IPv6:2001:db8::1`): defanged and treated as an IP.
7. Private or reserved IPs (10/8, 172.16/12, 192.168/16, 127/8, 169.254/16, fc00::/7, fe80::/10): listed in IPs with the note `Private or reserved IP`; not marked as a failure.
8. Empty file (0 bytes): clear error, no table, no export.
9. File that is not an email (no RFC 5322 headers): clear error, no table.
10. Headers folded over several lines (Received, Authentication-Results, DKIM-Signature): unfolded correctly.
11. Mixed RFC 2047 subject (B and Q, several charsets, plain ASCII) and unknown charset.
12. Several DKIM signatures (1, 2 and 3): rows 3 and 4 correct, total in the Audit log.
13. Values starting with `=`, `+`, `-` or `@` (e.g. subject `=HYPERLINK(...)`): prefixed with `'` in CSV.
14. Values with commas, quotes, line breaks or tabs: valid CSV (RFC 4180).
15. More than 8 hops: Route adds rows.
16. Empty `Return-Path` (`<>`): Identities shows `<>`, without domain.
17. Very large attachment: the hash is calculated without writing to disk.

## 4. Security and privacy

- The .eml is read and processed only in memory. No temporary files, no cache, no copy, no file history.
- Writes happen only in the export folder chosen by the user.
- No network on load or export. The only network use is the CNAME lookup the analyst starts and confirms (§1.5): no RDAP, reputation or any other lookup. No link is opened.
- Sanitization: `Delivered-To` and `To` are masked in export (e.g. `j***@domain[.]com`). A switch in the UI shows the full value.
- CSV: cells starting with `=`, `+`, `-`, `@`, tab or carriage return are prefixed with `'`.
- JSON: a single UTF-8 file. Shape: `{"meta": {...}, "sheets": {"Case": [{"Field": ..., "Value": ...}], ...}}`. Fixed rows included; empty fields as `""`.

## 5. Interface

- Single window, spreadsheet look: one tab per sheet, grid with fixed headers, resizable columns, column filter.
- Colors by class: AUTO light gray, SUGGESTED soft yellow, ONLINE gray with the text `empty in v1`, ANALYST white.
- AUTO is read-only. SUGGESTED, ONLINE and ANALYST are editable.
- Lists as drop-downs; hovering over a header shows `Where it comes from`.
- Load by dragging or with a file picker. The `Export` button opens a folder picker and writes one CSV per sheet plus the JSON.
- Texts in English.
- Lightweight: fast startup; nothing depends on the network except the manual CNAME lookup.

## 6. Acceptance criteria

1. Loads any valid .eml and shows the ten sheets with the columns and order of the template.
2. Headers and fixed texts match the translated template letter by letter.
3. Every AUTO field is filled from the .eml; none is left empty if the header exists.
4. Received headers are numbered with the oldest as hop 1.
5. The UTC time of each hop matches the manual offset calculation.
6. The delta is correct and a negative one is flagged.
7. SHA-256 matches `Get-FileHash .\file.eml -Algorithm SHA256`.
8. Subject decoded correctly with RFC 2047 (cases in §3).
9. Several DKIM signatures are shown in rows 3 and 4 with the total in the Audit log.
10. SUGGESTED DMARC alignment uses the organizational domain (embedded PSL).
11. No visible or exported value has `.`, `@` or `http` without defanging (except template text).
12. ONLINE and ANALYST fields are empty after loading.
13. CSV: a cell starting with `=` is exported as `'=...`.
14. One CSV per sheet plus a JSON with everything, in a chosen folder.
15. Network monitoring (firewall or offline test): zero connections during load and export.
16. After closing the app, no file derived from the .eml remains on disk.
17. Empty file or not an email: error message and the app keeps working.
18. Invalid date: `INVALID DATE: <text>`, without the app failing.
19. The Audit log records load, calculation and export with UTC time, in order.
20. `Delivered-To` and `To` values masked in export by default.

## 7. Out of scope (v1)

- RDAP, reputation and any network lookup other than the manual CNAME lookup.
- Opening links or attachments.
- Export to .xlsx or .docx.
- Automatic findings.

## 8. Open questions

1. **Case!B4 in the template** says `2026-12-16TT23:00:00-05:00`: it has an extra T and a -05:00 offset, while the field asks for UTC. I assume ISO UTC with `Z`.
2. **Hint texts** in Authentication (E2:E6, G2:G6) and Identities (E2:E13): I assume the source hints are replaced by the value, except `Why it matters` (kept). To be confirmed.
3. **Sample values** in Case (B2 to B9, B12): I assume they are only examples and are cleared. B4 is used as a format.
4. **Guide and Dropdown options sheets**: I assume they are not exported.
5. **Validation ranges** in the template are short: DNS and IOCs 20 rows, Domains 10, Findings 15. I assume the app extends them.
6. **More than 8 hops** in Route: I assume rows are added.
7. **UI technology** (webview or native): affects lightness and the spreadsheet look. Not decided here.
8. **Maximum size** of the .eml and of attachments to hash: not defined.
9. **Masking** of `Delivered-To` and `To` by default: I assume yes, with a switch.
10. **DMARC policy without DNS**: I assume relaxed alignment.
11. **https**: I assume `hxxps`, not explicitly requested.
12. **Validation in Authentication B2:C6**: the list applies to My verification (C), not to Receiver result (B, AUTO). I assume that.
