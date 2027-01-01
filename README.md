# 🪣 S3 Exposure Auditor

![Version](https://img.shields.io/badge/version-1.11.0-blue)
![Python](https://img.shields.io/badge/python-3.10%2B%20stdlib%20only-green)
![boto3](https://img.shields.io/badge/boto3-optional%20live%20mode-orange)
![Tests](https://img.shields.io/badge/tests-80%20passing-brightgreen)
![Score](https://img.shields.io/badge/sample%20score-64%2F100-blue)
![Data](https://img.shields.io/badge/data-SIMULATED-orange)
![License](https://img.shields.io/badge/license-MIT-lightgrey)

A read-only Python auditor that checks S3 buckets for the misconfigurations
behind most cloud data leaks — public access, public policies/ACLs, missing
encryption, no versioning, no logging — and turns them into a weighted score
plus JSON/Markdown reports where every finding carries its severity, why it
matters, and the exact fix. Ships with a full dashboard to see it all at once.

> **Status: Educational lab — not production-certified, not "fully secure".**
> Project 02 of the Cloud Security Portfolio. Sample data is **SIMULATED**
> (8 fictional buckets, no real account, keys or account IDs). Live mode is
> opt-in, read-only, and for **your own AWS account only**.

![Dashboard — Overview](docs/screenshots/01-dashboard-overview.png)

## 📑 Table of Contents

- [📖 About / The Problem](#-about--the-problem)
- [✨ Features](#-features)
- [🧰 Tech Stack](#-tech-stack)
- [🗺️ Architecture](#️-architecture)
- [🛡️ Security Design / Controls](#️-security-design--controls)
- [📦 Installation / Prerequisites](#-installation--prerequisites)
- [⚙️ How It Works](#️-how-it-works)
- [▶️ Usage](#️-usage)
- [🧪 Testing](#-testing)
- [⚠️ Limitations](#️-limitations)
- [💰 Cost & Cleanup](#-cost--cleanup)
- [🤝 Ethics & Scope](#-ethics--scope)
- [📁 Project Structure](#-project-structure)
- [🚀 Future Enhancements](#-future-enhancements)
- [📝 Changelog](#-changelog)

## 📖 About / The Problem

"Public S3 bucket" is still one of the most common causes of cloud data
exposure — rarely because S3 is insecure, almost always because one setting
was left open: Block Public Access off, a `Principal: "*"` policy copied from
a tutorial, a legacy ACL, no encryption, no versioning to recover from a bad
delete, and no logs to even notice. Checking this by hand across many buckets
does not scale, and a raw settings dump does not tell you what to fix first.

This project automates that review: **10 checks per bucket**, severity-weighted
scoring, worst-first findings with remediation, and CI exit codes so a risky
bucket can fail a pipeline before it ships.

## ✨ Features

- 🔎 **10 checks per bucket** — Block Public Access (all four switches),
  public bucket policy, public ACL, default encryption, SSE-KMS vs SSE-S3,
  versioning, MFA Delete, access logging, TLS-only policy, lifecycle rules
- 🎯 **Sneaky-public detection** — a `*` hiding in a principal list
  next to specific ARNs (`{"AWS": ["<specific>", "*"]}`) is flagged as
  a public bucket policy, not just a bare `Principal: *`; and a
  `Principal: *` Allow whose only condition is
  `aws:SecureTransport` is still public (HTTPS ≠ private) — only
  org/IP/VPCE/source conditions count as restrictive
- ⚖️ **Weighted score** (critical 10 · high 7 · medium 4 · low 2); N/A checks
  are excluded, never silently counted as passes
- 🚦 **Per-bucket risk tier** (critical/high/medium/low) — one critical
  failure (e.g. a public policy) makes the bucket critical-risk even if
  everything else passes; reports summarise buckets by tier
- 🧾 **Severity + why + fix** on every finding, in both **JSON** (for tools/CI)
  and **Markdown** (for humans/tickets) reports
- 🛠️ **Example fix step per failed check** — one concrete AWS CLI /
  console action (e.g. `put-public-access-block`,
  `put-bucket-versioning`) with the bucket name filled in and every
  other value a `<placeholder>`; clearly labelled a simulated example
  to review and run only in your own account — the tool itself stays
  read-only and never executes it (`example_fix` in JSON)
- 🎭 **Simulated by default** — 8 fictional buckets (one perfect 100/100, one
  wide-open 13/100), zero installs, zero credentials, clearly labelled
- ☁️ **Optional live mode** (`--live`) — boto3, import-guarded, **read-only
  `Get*`/`List*` calls only**, your own account, per-check error tolerance
  (a denied call becomes "unknown", not a crash)
- 🚦 **CI gates** — `--strict`, `--fail-on critical|high|medium|low`,
  `--min-score N` with exit codes `0` pass / `1` gate failed / `2` bad input
- 🛑 **Secret refusal** — input files containing AWS-key-shaped or private-key
  material are rejected; this tool never needs secrets in a file
- 🔁 **Most common failures** — reports rank checks by how many
  buckets fail them and name the affected buckets
  (`common_failures` in JSON), so a systemic gap (fix once in the
  template/IaC) stands out from a one-bucket mistake
- 🌍 **Buckets by region** — reports group buckets by region,
  weakest region first (average/worst score, worst bucket, failed
  checks, critical-risk count; `buckets_by_region` in JSON), so
  exposure piling up in an unwatched region stands out
- 📊 **Score band summary** — reports group buckets into fixed
  score bands (90-100, 75-89, 50-74, 0-49) with count, share % and
  bucket names (`score_band_summary` in JSON), so many weak buckets
  can't hide behind one good average
- ✅ **Check pass rates** — reports show passed/failed/N-A counts
  and pass-rate % per check across all buckets, weakest check
  first (`check_pass_rates` in JSON; N/A never counts against a
  check), so a check failing everywhere it applies stands out
- 🧯 **Bucket fix priority** — reports rank buckets with failures
  as a fix-first queue by failed severity weight and share % of
  all failed weight, with the heaviest failed check to start with
  (`bucket_fix_priority` in JSON), so the bucket carrying the
  most lost score gets fixed first
- ⚖️ **Failed weight by severity** — reports show failed count,
  failed weight, share % of all failed weight and buckets
  affected per severity, biggest share first
  (`failed_weight_by_severity` in JSON), so a few critical
  failures vs many medium ones is visible at a glance
- ❓ **Unknown checks (N/A blind spots)** — reports rank checks
  that could not be evaluated by how many buckets they are unknown
  on, with share % and bucket names (`unknown_check_summary` in
  JSON), so a blind spot is not mistaken for a pass
- 📊 **Full dashboard** (`index.html`, no CDN, works from `file://`) — menu bar
  (Overview · Charts · Architecture · Findings · Reports · Settings) with
  working navigation, score gauge, KPI cards, bar/line/donut charts,
  bucket × check heat map, progress bars, architecture flow, PASS/FAIL bucket
  table, severity-filterable findings, downloadable reports, working settings
  preview, and plain-English *"what this means"* captions on every widget
- ✅ **80 unit tests** (mocked/simulated data only) + GitHub Actions CI

## 🧰 Tech Stack

| Layer | Technology |
|---|---|
| Auditor | Python 3.10+ standard library only (simulated mode) |
| Live mode (optional) | boto3, read-only S3 `Get*`/`List*` APIs |
| Reports | JSON + Markdown |
| Dashboard | Single-file HTML/CSS/JS, hand-drawn SVG charts, zero dependencies |
| Tests / CI | `unittest`, GitHub Actions |

## 🗺️ Architecture

```text
🪣 Bucket settings ──▶ 🔎 10 checks ──▶ ⚖️ Weighted score ──▶ 📄 JSON + Markdown
 (simulated JSON,        (BPA, policy,     (crit 10 · high 7     + 🚦 CI exit codes
  or --live boto3         ACL, encryption,  · med 4 · low 2)     + 📊 dashboard
  read-only Get*)         versioning, …)    N/A excluded
        │
        └── ✗ never writes back to AWS — observe only
```

Full diagram, trust boundaries and trade-offs: [docs/architecture.md](docs/architecture.md) ·
Threats and residual risk: [docs/threat-model.md](docs/threat-model.md)

![Dashboard — Charts](docs/screenshots/02-dashboard-charts.png)

## 🛡️ Security Design / Controls

| Check | Severity | What it catches |
|---|---|---|
| S3-01 Block Public Access | critical | Any of the four switches off/missing |
| S3-02 Public bucket policy | critical | `Principal: "*"` Allow with no restrictive (org/IP/VPCE) condition — SecureTransport-only still counts public |
| S3-03 Public ACL | high | AllUsers / AuthenticatedUsers grants |
| S3-04 Default encryption | high | Objects stored unencrypted at rest |
| S3-05 SSE-KMS | medium | SSE-S3 only — no key policy/audit trail |
| S3-06 Versioning | high | Deletes/overwrites are permanent |
| S3-07 MFA Delete | medium | Stolen keys can wipe every version |
| S3-08 Access logging | medium | No answer to "who downloaded this?" |
| S3-09 TLS-only policy | medium | Plain-HTTP requests allowed |
| S3-10 Lifecycle policy | low | Old versions/uploads pile up forever |

Design rules: **read-only by construction** (no write API is ever called),
credentials only via your AWS profile/environment (never in this repo),
simulated data labelled everywhere, and honest N/A handling instead of fake
passes.

## 📦 Installation / Prerequisites

Simulated mode needs nothing but Python 3.10+:

```bash
git clone https://github.com/nahshalmeethal/s3-exposure-auditor.git
cd s3-exposure-auditor
python3 src/auditor.py
```

Live mode additionally needs boto3 and credentials for **your own** account
(least privilege: `AmazonS3ReadOnlyAccess` on a learning account):

```bash
pip install boto3
aws configure --profile learning   # your own account only
```

## ⚙️ How It Works

1. **Collect** — simulated JSON (`src/sample_buckets.json`) by default, or
   read-only boto3 calls (`list_buckets`, `get_public_access_block`,
   `get_bucket_policy`, `get_bucket_acl`, `get_bucket_encryption`,
   `get_bucket_versioning`, `get_bucket_logging`,
   `get_bucket_lifecycle_configuration`) with `--live`.
2. **Check** — each bucket runs the 10 checks; policy/ACL documents are parsed
   (public-principal and TLS-deny detection), unknowns become N/A.
3. **Score** — severity-weighted pass rate per bucket and overall.
4. **Report** — console summary, optional JSON/Markdown files, CI exit code.

## ▶️ Usage

```bash
# Simulated sample (default) + reports
python3 src/auditor.py --json-out reports/sample-report.json \
                       --md-out reports/sample-report.md

# Your own bucket JSON (same shape as src/sample_buckets.json)
python3 src/auditor.py --input my-buckets.json

# CI gates
python3 src/auditor.py --strict            # fail on ANY failed check
python3 src/auditor.py --fail-on critical  # fail on criticals only
python3 src/auditor.py --min-score 90      # fail below a score floor

# Live, read-only, YOUR OWN account only
python3 src/auditor.py --live --profile learning --fail-on high

# Dashboard
open index.html   # or just double-click it — no server, no CDN
```

Sample result: **64/100 · 46 passed · 29 failed · 8 buckets** — worst bucket
`sim-public-website-assets` at 13/100, best `sim-prod-customer-uploads` at
100/100. Full sample output: [reports/sample-report.md](reports/sample-report.md).

![Dashboard — Findings](docs/screenshots/04-dashboard-findings.png)

## 🧪 Testing

```bash
python3 -m unittest discover -s tests -v   # 80 tests
```

Tests cover every check, policy/ACL parsing (public principal, conditioned
access, TLS deny), scoring, report rendering, secret refusal, input
validation, CI gates/exit codes, and the boto3-missing error path. All test
data is mocked/simulated — no AWS account is touched.

## ⚠️ Limitations

- **Educational tool, not an enterprise audit.** A 100/100 lowers risk; it does
  not prove a bucket is secure.
- Policy analysis is a **conservative heuristic** (public principal without a
  restrictive condition). Complex conditions, permission boundaries, SCPs and
  IAM policies are out of scope.
- Object-level ACLs, S3 Access Points, account-level Block Public Access,
  replication and Object Lock are **not checked** in v1.
- MFA Delete / logging etc. can read as N/A when the auditing identity lacks
  permission — reported honestly as unknown, never as pass.
- Simulated buckets are fictional; dashboard trend data is illustrative.

## 💰 Cost & Cleanup

Simulated mode: **₹0 / $0**, nothing created, nothing to clean up. Live mode
makes a handful of read-only S3 API calls (fractions of a cent; S3 `Get*`
requests are effectively free at this scale) and creates **no resources**, so
there is no teardown. If you create test buckets to audit, delete them after
— and set a budget alert first (an alert is not a hard cap).

## 🤝 Ethics & Scope

Audit **only accounts you own or are explicitly authorised to test**. Never
scan, probe or enumerate other people's buckets. This tool is read-only by
design and refuses credential-shaped input, but using it against systems you
do not own is still unauthorised testing. References: AWS S3 security
documentation, boto3 documentation, AWS Well-Architected Security Pillar.

## 📁 Project Structure

```text
s3-exposure-auditor/
├── README.md
├── index.html                  # full dashboard (menu bar, no CDN)
├── docs/
│   ├── architecture.md
│   ├── threat-model.md
│   └── screenshots/            # 6 dashboard views, 1440×900
├── src/
│   ├── auditor.py              # checks, scoring, reports, CLI, live mode
│   └── sample_buckets.json     # SIMULATED sample data
├── tests/
│   └── test_auditor.py         # 80 unit tests
├── reports/
│   ├── sample-report.json
│   └── sample-report.md
├── .github/workflows/ci.yml
├── .gitignore
└── LICENSE                     # MIT
```

## 🚀 Future Enhancements

- Account-level Block Public Access + S3 Access Points checks
- Object Lock / replication / intelligent-tiering checks
- Diff mode: compare two reports and show score movement in CI
- SARIF output for GitHub code-scanning integration
- Optional auto-remediation *plan* generator (still never auto-applied)

## 📝 Changelog

### v1.11.0 — 2027-01-01
- **Unknown checks (N/A blind spots)**: checks that could not be
  evaluated, ranked by how many buckets they are unknown on, with
  share % of all buckets and bucket names, in the JSON report
  (`unknown_check_summary`), a Markdown table and a CLI line
  naming the most unknown check. Distinct from check pass rates
  (which exclude N/A from the denominator) — unknown is not the
  same as safe, so this surfaces blind spots such as missing
  permissions or prerequisite settings. A view only — scores are
  unchanged. 3 new tests (80 total); simulated sample score
  unchanged at 64/100 (5 N/A results across 2 checks; S3-07 most
  unknown on 3/8 buckets, 38%, then S3-05 on 2/8, 25%).
  Local-only update (not pushed); GitHub upload month: Jan 2027.

- **v1.10.0** (2026-12-31) — **Failed weight by severity**:
  failed count, failed weight, share % of all failed weight and
  buckets affected per severity, biggest share first, in the
  JSON report (`failed_weight_by_severity`), a Markdown table
  and a CLI line naming the biggest severity. Distinct from the
  severity pass/fail counts and the bucket fix priority — this
  shows whether the lost score is a few critical failures or
  many medium ones. A view only — scores are unchanged. 3 new
  tests (77 total); simulated sample score unchanged at 64/100
  (critical biggest at 37% of failed weight, weight 60 from 6
  failed checks on 4 buckets, then medium 32%). Local-only
  update (not pushed); GitHub upload month: Jan 2027.
- **v1.9.0** (2026-12-30) — **Bucket fix priority**: buckets with
  failures ranked as a fix-first queue by failed severity weight
  and share % of all failed weight (then lowest score), with
  failed count, highest failed severity and the heaviest failed
  check to start with, in the JSON report
  (`bucket_fix_priority`), a Markdown table and a CLI
  "Fix first" line. Distinct from worst-buckets (score alone),
  common failures (checks across buckets) and the risk-tier
  counts — this shows where the lost score sits bucket by
  bucket. A view only — scores are unchanged. 4 new tests (74
  total); simulated sample score unchanged at 64/100 (7 of 8
  buckets in the queue; sim-public-website-assets first at 30%
  of failed weight, weight 48, start with S3-01, then
  sim-legacy-archive-2019 at 23%). Local-only update (not
  pushed); GitHub upload month: Jan 2027.
- **v1.8.0** (2026-12-29) — **Check pass rates**: passed/failed/N-A
  counts and pass-rate % per check across all buckets, weakest
  check first (N/A never counts against a check), in the JSON
  report (`check_pass_rates`) and a Markdown table. A view only —
  scores are unchanged. 4 new tests (70 total); simulated sample
  score unchanged at 64/100 (S3-07 MFA Delete weakest at 40%,
  2 passed / 3 failed / 3 N/A). Local-only update (not pushed);
  GitHub upload month: Jan 2027.
- **v1.7.0** (2026-12-28) — **Score band summary**: buckets grouped
  into fixed score bands (90-100, 75-89, 50-74, 0-49) with count,
  share % and bucket names, in the JSON report
  (`score_band_summary`) and a Markdown table. A view only — scores
  are unchanged. 4 new tests (66 total); simulated sample score
  unchanged at 64/100 (8 buckets: 3 in 90-100 at 38%, 1 in 75-89
  and 1 in 50-74 at 12% each, 3 in 0-49 at 38%). Local-only update
  (not pushed); GitHub upload month: Jan 2027.

- **v1.6.0** (2026-12-27) — **Buckets by region** summary: buckets
  grouped by region, weakest region first (average and worst score,
  worst bucket, failed checks, critical-risk count), in the JSON
  report (`buckets_by_region`) and a Markdown table. 4 new tests
  (62 total); simulated sample score unchanged at 64/100
  (eu-central-1 weakest at 31/100 average). Local-only update
  (not pushed); GitHub upload month: Jan 2027.

- **v1.5.0** (2026-12-26) — **Most common failures** summary: checks
  ranked by how many buckets fail them (ties by severity), with the
  affected bucket names, in the JSON report (`common_failures`) and
  a Markdown table. 4 new tests (58 total); simulated sample score
  unchanged at 64/100 (S3-01, S3-08 and S3-10 each fail on 4
  buckets). Local-only update (not pushed); GitHub upload month:
  Jan 2027.
- **v1.4.0** (2026-12-25) — **Example fix step** per failed check:
  one concrete AWS CLI / console action with the bucket name filled
  in and all other values as `<placeholders>` (no real account, key
  or credential), labelled a simulated example to review and run
  only in your own account. JSON gains `example_fix` on failed
  findings; Markdown shows it under "Fix these first". 4 new tests
  (54 total); simulated sample score unchanged at 64/100.
- **v1.3.0** (2026-12-24) — Per-bucket **risk tier**
  (critical/high/medium/low): one critical failure makes a bucket
  critical-risk regardless of score, otherwise the tier follows the
  worst failure / score band. JSON gains `risk_tier` per bucket and a
  `buckets_by_risk_tier` summary; Markdown shows both. 4 new tests
  (50 total); simulated sample score unchanged at 64/100.
- **v1.2.0** (2026-12-23) — S3-02 condition handling hardened: a
  `Principal: *` Allow with only an `aws:SecureTransport` condition is
  now flagged public (anyone can use HTTPS); previously *any* condition
  exempted it. Org/IP/VPCE/source conditions still count as
  restrictive. 5 new tests (46 total); simulated sample score
  unchanged at 64/100.
- **v1.1.0** (2026-12-22) — Public-policy detection hardened: `*`
  mixed into a principal list beside specific principals now fails
  S3-02 (previously only bare `*` / `["*"]` was caught). 4 new tests
  (41 total); simulated sample score unchanged at 64/100.
- **v1.0.0** — Initial release: 10 checks, weighted scoring, JSON/Markdown
  reports, CI gates, optional read-only boto3 live mode, full dashboard with
  menu bar, 37 tests, architecture + threat-model docs. Sample score 64/100.
