# 🛡️ Threat Model — S3 Exposure Auditor

> Scope: an educational, read-only auditor. Simulated data by default; live
> mode reads your own account only. Not an enterprise audit product.

## What this tool defends against (in the audited account)

| Threat | Example | Checks |
|---|---|---|
| Public data exposure | `Principal:"*"` policy, Block Public Access off | S3-01, S3-02, S3-03 |
| Plaintext at rest / in transit | No default encryption, HTTP allowed | S3-04, S3-05, S3-09 |
| Destructive loss | Accidental delete, ransomware overwrite, stolen keys wiping versions | S3-06, S3-07 |
| Blind incident response | No access logs to scope a leak | S3-08 |
| Cost / data sprawl | Old versions and uploads never expire | S3-10 |

## Threats to the tool itself

| Threat | Mitigation |
|---|---|
| Auditor identity over-privileged | Read-only by construction; docs recommend `AmazonS3ReadOnlyAccess`; no write call exists to abuse |
| Credentials leaked via repo/reports | Credentials never accepted as input; secret-shaped files refused; reports contain settings, not keys |
| False confidence from a high score | README/dashboard state limits plainly; N/A never counts as pass; heuristic scope documented |
| Scanning others' buckets | Ethics section + own-account-only live mode; tool has no enumeration of foreign buckets |
| Malicious/malformed input JSON | Schema validation, duplicate-name rejection, clean exit code 2 |

## Residual risk (explicitly out of scope in v1)

- IAM policies, SCPs, permission boundaries and cross-account roles that grant
  access even when bucket settings look clean.
- Object-level ACLs, S3 Access Points, presigned-URL misuse, replication to a
  weaker bucket, and account-level Block Public Access state.
- Data sensitivity itself: the tool judges settings, not whether the objects
  should exist in S3 at all.

A clean report means "these 10 known misconfigurations were not found" —
nothing more. Defence in depth (least-privilege IAM, CloudTrail, GuardDuty,
Macie) remains necessary.
