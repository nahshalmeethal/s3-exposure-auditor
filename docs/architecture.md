# 🗺️ Architecture — S3 Exposure Auditor

> Educational lab. Sample data is **SIMULATED**; live mode is read-only and
> for your own AWS account only.

## Flow

```text
┌─────────────────────────┐   ┌──────────────────┐   ┌────────────────────┐
│ Collect                 │   │ Check            │   │ Report             │
│ • simulated JSON        │──▶│ 10 checks/bucket │──▶│ • console summary  │
│   (default, offline)    │   │ severity + fix   │   │ • JSON + Markdown  │
│ • --live boto3 Get*/    │   │ N/A = unknown,   │   │ • CI exit codes    │
│   List* (own account)   │   │ never a fake pass│   │ • dashboard        │
└─────────────────────────┘   └──────────────────┘   └────────────────────┘
            │
            └── ✗ no write API exists in this codebase — observe only
```

## Components

| Component | File | Responsibility |
|---|---|---|
| Collector (simulated) | `src/sample_buckets.json` + `load_buckets()` | Validates shape, refuses secret-shaped input |
| Collector (live) | `fetch_live_buckets()` | boto3 read-only calls, per-call error → unknown |
| Policy/ACL parsers | `policy_is_public()`, `policy_is_tls_only()`, `acl_is_public()` | Conservative document heuristics |
| Check engine | `CHECKS`, `audit_bucket()`, `audit()` | 10 checks, severity-weighted score |
| Reporters | `render_markdown()`, JSON dump | Human + machine output, remediation text |
| CLI gates | `gate_failed()`, `main()` | `--strict` / `--fail-on` / `--min-score`, exits 0/1/2 |
| Dashboard | `index.html` | Single file, no CDN, menu bar, charts, heat map |

## Trust boundaries

- **Credentials** live only in the user's AWS profile/environment. Nothing in
  this repo can hold or transmit them; input files with key-shaped strings
  are rejected before parsing.
- **AWS account** is only ever read. Suggested identity:
  `AmazonS3ReadOnlyAccess` on a dedicated learning account.
- **Dashboard** is static and offline (`file://`); it contains only the
  simulated sample results, so sharing it leaks nothing.

## Scoring

Weights: critical 10, high 7, medium 4, low 2. Score =
weighted passes ÷ weighted scored checks × 100. N/A (check cannot apply or
value unknown) is excluded from both sides — it neither rewards nor punishes,
and is always shown as N/A in reports.

## Trade-offs

- Stdlib-only core keeps the learning barrier at zero; boto3 is optional and
  import-guarded so simulated mode can never break from a missing SDK.
- Heuristic policy parsing favours explainability over completeness; the
  limits are documented in the README rather than hidden.
