# 🪣 S3 Exposure Auditor — Report

- **Data:** SIMULATED data — not a real AWS account
- **Account:** SIMULATED learning account (no real AWS account)
- **Score:** 64/100 (46 passed · 29 failed · 8 buckets · 75 checks)

## Severity summary

| Severity | Passed | Failed |
|---|---|---|
| critical | 10 | 6 |
| high | 18 | 6 |
| medium | 14 | 13 |
| low | 4 | 4 |

## Risk tiers (buckets)

💡 **What this means:** one critical failure (e.g. a public policy) makes a bucket critical-risk even if the rest passes.

**critical**: 4 · **high**: 0 · **medium**: 3 · **low**: 1

## 🔁 Most common failures (across buckets)

💡 **What this means:** a check failing on many buckets is usually one systemic gap — fix it once in the template/IaC instead of bucket by bucket.

| Check | Severity | Buckets affected | Bucket names |
|---|---|---|---|
| S3-01 Block Public Access fully enabled | critical | 4 | sim-public-website-assets, sim-dev-test-dumps, sim-media-thumbnails, sim-legacy-archive-2019 |
| S3-08 Server access logging enabled | medium | 4 | sim-public-website-assets, sim-dev-test-dumps, sim-finance-reports, sim-legacy-archive-2019 |
| S3-10 Lifecycle policy configured | low | 4 | sim-public-website-assets, sim-dev-test-dumps, sim-legacy-archive-2019, sim-ml-training-data |
| S3-05 Encryption uses SSE-KMS (not only SSE-S3) | medium | 3 | sim-public-website-assets, sim-finance-reports, sim-media-thumbnails |
| S3-07 MFA Delete enabled (when versioning on) | medium | 3 | sim-app-backups-2026, sim-finance-reports, sim-legacy-archive-2019 |
| S3-09 TLS-only bucket policy | medium | 3 | sim-public-website-assets, sim-dev-test-dumps, sim-legacy-archive-2019 |
| S3-02 Bucket policy is not public | critical | 2 | sim-public-website-assets, sim-media-thumbnails |
| S3-03 Bucket ACL grants no public access | high | 2 | sim-public-website-assets, sim-legacy-archive-2019 |
| S3-04 Default encryption enabled | high | 2 | sim-dev-test-dumps, sim-legacy-archive-2019 |
| S3-06 Versioning enabled | high | 2 | sim-public-website-assets, sim-dev-test-dumps |

## 🌍 Buckets by region (weakest region first)

💡 **What this means:** exposure piling up in one region often means nobody owns that region — start with the region at the top.

| Region | Buckets | Average score | Worst bucket | Failed checks | Critical buckets |
|---|---|---|---|---|---|
| eu-central-1 | 1 | 31/100 | sim-legacy-archive-2019 (31/100) | 7 | 1 |
| eu-west-1 | 1 | 33/100 | sim-dev-test-dumps (33/100) | 6 | 1 |
| us-east-1 | 2 | 34/100 | sim-public-website-assets (13/100) | 11 | 2 |
| ap-south-1 | 3 | 91/100 | sim-finance-reports (80/100) | 4 | 0 |
| ap-southeast-2 | 1 | 97/100 | sim-ml-training-data (97/100) | 1 | 0 |

## 📊 Score bands (best band first)

💡 **What this means:** how the buckets spread across score bands — many buckets in the bottom band is a systemic problem, even if one perfect bucket pulls the average up.

| Score band | Buckets | Share | Bucket names |
|---|---|---|---|
| 90-100 | 3 | 38% | sim-prod-customer-uploads, sim-ml-training-data, sim-app-backups-2026 |
| 75-89 | 1 | 12% | sim-finance-reports |
| 50-74 | 1 | 12% | sim-media-thumbnails |
| 0-49 | 3 | 38% | sim-dev-test-dumps, sim-legacy-archive-2019, sim-public-website-assets |

## ✅ Check pass rates (weakest check first)

💡 **What this means:** how often each check passes where it applies — a check at 0% is failing on every bucket it applies to, so fix that setting everywhere first. N/A results never count against a check.

| Check | Severity | Passed | Failed | N/A | Pass rate |
|---|---|---|---|---|---|
| S3-07 MFA Delete enabled (when versioning on) | medium | 2 | 3 | 3 | 40% |
| S3-01 Block Public Access fully enabled | critical | 4 | 4 | 0 | 50% |
| S3-08 Server access logging enabled | medium | 4 | 4 | 0 | 50% |
| S3-10 Lifecycle policy configured | low | 4 | 4 | 0 | 50% |
| S3-05 Encryption uses SSE-KMS (not only SSE-S3) | medium | 3 | 3 | 2 | 50% |
| S3-09 TLS-only bucket policy | medium | 5 | 3 | 0 | 62% |
| S3-02 Bucket policy is not public | critical | 6 | 2 | 0 | 75% |
| S3-03 Bucket ACL grants no public access | high | 6 | 2 | 0 | 75% |
| S3-04 Default encryption enabled | high | 6 | 2 | 0 | 75% |
| S3-06 Versioning enabled | high | 6 | 2 | 0 | 75% |

## 🧯 Bucket fix priority (biggest failed weight first)

💡 **What this means:** where the lost score sits, bucket by bucket — fix the bucket carrying the biggest share of failed weight first, starting with its heaviest failed check.

| Bucket | Score | Risk tier | Failed | Failed weight | Share | Start with |
|---|---|---|---|---|---|---|
| sim-public-website-assets | 13/100 | critical | 8 | 48 | 30% | S3-01 Block Public Access fully enabled |
| sim-legacy-archive-2019 | 31/100 | critical | 7 | 38 | 23% | S3-01 Block Public Access fully enabled |
| sim-dev-test-dumps | 33/100 | critical | 6 | 34 | 21% | S3-01 Block Public Access fully enabled |
| sim-media-thumbnails | 56/100 | critical | 3 | 24 | 15% | S3-01 Block Public Access fully enabled |
| sim-finance-reports | 80/100 | medium | 3 | 12 | 7% | S3-05 Encryption uses SSE-KMS (not only SSE-S3) |
| sim-app-backups-2026 | 93/100 | medium | 1 | 4 | 2% | S3-07 MFA Delete enabled (when versioning on) |
| sim-ml-training-data | 97/100 | medium | 1 | 2 | 1% | S3-10 Lifecycle policy configured |

## ⚖️ Failed weight by severity (biggest share first)

💡 **What this means:** whether the lost score is a few critical failures or many medium ones spread across buckets — counts alone hide that, because the score is weighted.

| Severity | Failed checks | Failed weight | Share | Buckets affected |
|---|---|---|---|---|
| critical | 6 | 60 | 37% | 4 |
| medium | 13 | 52 | 32% | 6 |
| high | 6 | 42 | 26% | 3 |
| low | 4 | 8 | 5% | 4 |

## `sim-prod-customer-uploads` (ap-south-1) — 100/100 · risk tier: low

| Check | Severity | Result | Finding |
|---|---|---|---|
| S3-01 | critical | ✅ PASS | Block Public Access fully enabled |
| S3-02 | critical | ✅ PASS | Bucket policy is not public |
| S3-03 | high | ✅ PASS | Bucket ACL grants no public access |
| S3-04 | high | ✅ PASS | Default encryption enabled |
| S3-05 | medium | ✅ PASS | Encryption uses SSE-KMS (not only SSE-S3) |
| S3-06 | high | ✅ PASS | Versioning enabled |
| S3-07 | medium | ✅ PASS | MFA Delete enabled (when versioning on) |
| S3-08 | medium | ✅ PASS | Server access logging enabled |
| S3-09 | medium | ✅ PASS | TLS-only bucket policy |
| S3-10 | low | ✅ PASS | Lifecycle policy configured |

## `sim-app-backups-2026` (ap-south-1) — 93/100 · risk tier: medium

| Check | Severity | Result | Finding |
|---|---|---|---|
| S3-01 | critical | ✅ PASS | Block Public Access fully enabled |
| S3-02 | critical | ✅ PASS | Bucket policy is not public |
| S3-03 | high | ✅ PASS | Bucket ACL grants no public access |
| S3-04 | high | ✅ PASS | Default encryption enabled |
| S3-05 | medium | ✅ PASS | Encryption uses SSE-KMS (not only SSE-S3) |
| S3-06 | high | ✅ PASS | Versioning enabled |
| S3-07 | medium | ❌ FAIL | MFA Delete enabled (when versioning on) |
| S3-08 | medium | ✅ PASS | Server access logging enabled |
| S3-09 | medium | ✅ PASS | TLS-only bucket policy |
| S3-10 | low | ✅ PASS | Lifecycle policy configured |

### Fix these first

- **S3-07 (medium) MFA Delete enabled (when versioning on)** — Versioning alone does not stop an attacker with stolen keys deleting every version; MFA Delete adds a second factor. **Fix:** Enable MFA Delete (root user, CLI/API only) for buckets holding irreplaceable data.
  - 🛠️ **Example fix** (simulated example — review, replace `<placeholders>`, run only in your own account): `Root user only, CLI/API: aws s3api put-bucket-versioning --bucket sim-app-backups-2026 --versioning-configuration Status=Enabled,MFADelete=Enabled --mfa "<mfa-serial> <code>"`

## `sim-public-website-assets` (us-east-1) — 13/100 · risk tier: critical

| Check | Severity | Result | Finding |
|---|---|---|---|
| S3-01 | critical | ❌ FAIL | Block Public Access fully enabled |
| S3-02 | critical | ❌ FAIL | Bucket policy is not public |
| S3-03 | high | ❌ FAIL | Bucket ACL grants no public access |
| S3-04 | high | ✅ PASS | Default encryption enabled |
| S3-05 | medium | ❌ FAIL | Encryption uses SSE-KMS (not only SSE-S3) |
| S3-06 | high | ❌ FAIL | Versioning enabled |
| S3-07 | medium | ➖ N/A | MFA Delete enabled (when versioning on) |
| S3-08 | medium | ❌ FAIL | Server access logging enabled |
| S3-09 | medium | ❌ FAIL | TLS-only bucket policy |
| S3-10 | low | ❌ FAIL | Lifecycle policy configured |

### Fix these first

- **S3-01 (critical) Block Public Access fully enabled** — Without all four Block Public Access switches, one bad policy or ACL can expose every object to the internet. **Fix:** Enable all four: BlockPublicAcls, IgnorePublicAcls, BlockPublicPolicy, RestrictPublicBuckets (bucket level, and account level too).
  - 🛠️ **Example fix** (simulated example — review, replace `<placeholders>`, run only in your own account): `aws s3api put-public-access-block --bucket sim-public-website-assets --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true`
- **S3-02 (critical) Bucket policy is not public** — A policy granting Principal '*' lets anyone on the internet read (or write) objects — the classic S3 data-leak cause. **Fix:** Remove public principals; grant access to specific IAM roles/users, or use CloudFront with Origin Access Control for public websites.
  - 🛠️ **Example fix** (simulated example — review, replace `<placeholders>`, run only in your own account): `Review the policy first (aws s3api get-bucket-policy --bucket sim-public-website-assets), remove any Principal "*" Allow, then re-apply the corrected policy with put-bucket-policy --policy file://<policy.json> (or delete-bucket-policy if no policy is needed).`
- **S3-03 (high) Bucket ACL grants no public access** — Legacy ACLs granting AllUsers/AuthenticatedUsers quietly make objects public even when the policy looks private. **Fix:** Disable ACLs (Bucket Owner Enforced) and remove AllUsers/AuthenticatedUsers grants.
  - 🛠️ **Example fix** (simulated example — review, replace `<placeholders>`, run only in your own account): `aws s3api put-bucket-ownership-controls --bucket sim-public-website-assets --ownership-controls Rules=[{ObjectOwnership=BucketOwnerEnforced}] # disables ACLs; then remove AllUsers/AuthenticatedUsers grants`
- **S3-05 (medium) Encryption uses SSE-KMS (not only SSE-S3)** — SSE-KMS gives you key policies, rotation and CloudTrail key-use auditing; SSE-S3 gives none of that control. **Fix:** Switch default encryption to SSE-KMS with a customer-managed key for sensitive buckets.
  - 🛠️ **Example fix** (simulated example — review, replace `<placeholders>`, run only in your own account): `Console: sim-public-website-assets → Properties → Default encryption → AWS KMS key (customer-managed <kms-key-id>), so key use is audited in CloudTrail.`
- **S3-06 (high) Versioning enabled** — Without versioning, an accidental delete or ransomware overwrite is permanent — there is no previous copy to restore. **Fix:** Enable bucket versioning, then add lifecycle rules to expire old versions so cost stays controlled.
  - 🛠️ **Example fix** (simulated example — review, replace `<placeholders>`, run only in your own account): `aws s3api put-bucket-versioning --bucket sim-public-website-assets --versioning-configuration Status=Enabled`
- **S3-08 (medium) Server access logging enabled** — Without access logs you cannot answer 'who downloaded this, and when?' after an incident. **Fix:** Enable S3 server access logging to a separate, locked-down log bucket (or CloudTrail data events).
  - 🛠️ **Example fix** (simulated example — review, replace `<placeholders>`, run only in your own account): `aws s3api put-bucket-logging --bucket sim-public-website-assets --bucket-logging-status file://<logging.json>  # target: separate locked-down <log-bucket>`
- **S3-09 (medium) TLS-only bucket policy** — Without an aws:SecureTransport deny, credentials and data can travel over plain HTTP if a client asks for it. **Fix:** Add a Deny statement for aws:SecureTransport=false so only HTTPS requests succeed.
  - 🛠️ **Example fix** (simulated example — review, replace `<placeholders>`, run only in your own account): `Add a Deny statement with Condition Bool aws:SecureTransport=false to the bucket policy, then aws s3api put-bucket-policy --bucket sim-public-website-assets --policy file://<policy.json>`
- **S3-10 (low) Lifecycle policy configured** — No lifecycle rules means old versions and incomplete uploads pile up forever, quietly raising cost and exposure. **Fix:** Add lifecycle rules: expire non-current versions, abort incomplete multipart uploads, archive cold data.
  - 🛠️ **Example fix** (simulated example — review, replace `<placeholders>`, run only in your own account): `aws s3api put-bucket-lifecycle-configuration --bucket sim-public-website-assets --lifecycle-configuration file://<lifecycle.json> # expire non-current versions, abort incomplete uploads`

## `sim-dev-test-dumps` (eu-west-1) — 33/100 · risk tier: critical

| Check | Severity | Result | Finding |
|---|---|---|---|
| S3-01 | critical | ❌ FAIL | Block Public Access fully enabled |
| S3-02 | critical | ✅ PASS | Bucket policy is not public |
| S3-03 | high | ✅ PASS | Bucket ACL grants no public access |
| S3-04 | high | ❌ FAIL | Default encryption enabled |
| S3-05 | medium | ➖ N/A | Encryption uses SSE-KMS (not only SSE-S3) |
| S3-06 | high | ❌ FAIL | Versioning enabled |
| S3-07 | medium | ➖ N/A | MFA Delete enabled (when versioning on) |
| S3-08 | medium | ❌ FAIL | Server access logging enabled |
| S3-09 | medium | ❌ FAIL | TLS-only bucket policy |
| S3-10 | low | ❌ FAIL | Lifecycle policy configured |

### Fix these first

- **S3-01 (critical) Block Public Access fully enabled** — Without all four Block Public Access switches, one bad policy or ACL can expose every object to the internet. **Fix:** Enable all four: BlockPublicAcls, IgnorePublicAcls, BlockPublicPolicy, RestrictPublicBuckets (bucket level, and account level too).
  - 🛠️ **Example fix** (simulated example — review, replace `<placeholders>`, run only in your own account): `aws s3api put-public-access-block --bucket sim-dev-test-dumps --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true`
- **S3-04 (high) Default encryption enabled** — Unencrypted objects rely only on access control; a leaked snapshot or misconfigured share exposes plaintext. **Fix:** Enable default encryption (SSE-KMS preferred, SSE-S3 minimum) so every new object is encrypted at rest.
  - 🛠️ **Example fix** (simulated example — review, replace `<placeholders>`, run only in your own account): `Console: sim-dev-test-dumps → Properties → Default encryption → Enable (SSE-KMS), or aws s3api put-bucket-encryption --bucket sim-dev-test-dumps --server-side-encryption-configuration file://<encryption.json>`
- **S3-06 (high) Versioning enabled** — Without versioning, an accidental delete or ransomware overwrite is permanent — there is no previous copy to restore. **Fix:** Enable bucket versioning, then add lifecycle rules to expire old versions so cost stays controlled.
  - 🛠️ **Example fix** (simulated example — review, replace `<placeholders>`, run only in your own account): `aws s3api put-bucket-versioning --bucket sim-dev-test-dumps --versioning-configuration Status=Enabled`
- **S3-08 (medium) Server access logging enabled** — Without access logs you cannot answer 'who downloaded this, and when?' after an incident. **Fix:** Enable S3 server access logging to a separate, locked-down log bucket (or CloudTrail data events).
  - 🛠️ **Example fix** (simulated example — review, replace `<placeholders>`, run only in your own account): `aws s3api put-bucket-logging --bucket sim-dev-test-dumps --bucket-logging-status file://<logging.json>  # target: separate locked-down <log-bucket>`
- **S3-09 (medium) TLS-only bucket policy** — Without an aws:SecureTransport deny, credentials and data can travel over plain HTTP if a client asks for it. **Fix:** Add a Deny statement for aws:SecureTransport=false so only HTTPS requests succeed.
  - 🛠️ **Example fix** (simulated example — review, replace `<placeholders>`, run only in your own account): `Add a Deny statement with Condition Bool aws:SecureTransport=false to the bucket policy, then aws s3api put-bucket-policy --bucket sim-dev-test-dumps --policy file://<policy.json>`
- **S3-10 (low) Lifecycle policy configured** — No lifecycle rules means old versions and incomplete uploads pile up forever, quietly raising cost and exposure. **Fix:** Add lifecycle rules: expire non-current versions, abort incomplete multipart uploads, archive cold data.
  - 🛠️ **Example fix** (simulated example — review, replace `<placeholders>`, run only in your own account): `aws s3api put-bucket-lifecycle-configuration --bucket sim-dev-test-dumps --lifecycle-configuration file://<lifecycle.json> # expire non-current versions, abort incomplete uploads`

## `sim-finance-reports` (ap-south-1) — 80/100 · risk tier: medium

| Check | Severity | Result | Finding |
|---|---|---|---|
| S3-01 | critical | ✅ PASS | Block Public Access fully enabled |
| S3-02 | critical | ✅ PASS | Bucket policy is not public |
| S3-03 | high | ✅ PASS | Bucket ACL grants no public access |
| S3-04 | high | ✅ PASS | Default encryption enabled |
| S3-05 | medium | ❌ FAIL | Encryption uses SSE-KMS (not only SSE-S3) |
| S3-06 | high | ✅ PASS | Versioning enabled |
| S3-07 | medium | ❌ FAIL | MFA Delete enabled (when versioning on) |
| S3-08 | medium | ❌ FAIL | Server access logging enabled |
| S3-09 | medium | ✅ PASS | TLS-only bucket policy |
| S3-10 | low | ✅ PASS | Lifecycle policy configured |

### Fix these first

- **S3-05 (medium) Encryption uses SSE-KMS (not only SSE-S3)** — SSE-KMS gives you key policies, rotation and CloudTrail key-use auditing; SSE-S3 gives none of that control. **Fix:** Switch default encryption to SSE-KMS with a customer-managed key for sensitive buckets.
  - 🛠️ **Example fix** (simulated example — review, replace `<placeholders>`, run only in your own account): `Console: sim-finance-reports → Properties → Default encryption → AWS KMS key (customer-managed <kms-key-id>), so key use is audited in CloudTrail.`
- **S3-07 (medium) MFA Delete enabled (when versioning on)** — Versioning alone does not stop an attacker with stolen keys deleting every version; MFA Delete adds a second factor. **Fix:** Enable MFA Delete (root user, CLI/API only) for buckets holding irreplaceable data.
  - 🛠️ **Example fix** (simulated example — review, replace `<placeholders>`, run only in your own account): `Root user only, CLI/API: aws s3api put-bucket-versioning --bucket sim-finance-reports --versioning-configuration Status=Enabled,MFADelete=Enabled --mfa "<mfa-serial> <code>"`
- **S3-08 (medium) Server access logging enabled** — Without access logs you cannot answer 'who downloaded this, and when?' after an incident. **Fix:** Enable S3 server access logging to a separate, locked-down log bucket (or CloudTrail data events).
  - 🛠️ **Example fix** (simulated example — review, replace `<placeholders>`, run only in your own account): `aws s3api put-bucket-logging --bucket sim-finance-reports --bucket-logging-status file://<logging.json>  # target: separate locked-down <log-bucket>`

## `sim-media-thumbnails` (us-east-1) — 56/100 · risk tier: critical

| Check | Severity | Result | Finding |
|---|---|---|---|
| S3-01 | critical | ❌ FAIL | Block Public Access fully enabled |
| S3-02 | critical | ❌ FAIL | Bucket policy is not public |
| S3-03 | high | ✅ PASS | Bucket ACL grants no public access |
| S3-04 | high | ✅ PASS | Default encryption enabled |
| S3-05 | medium | ❌ FAIL | Encryption uses SSE-KMS (not only SSE-S3) |
| S3-06 | high | ✅ PASS | Versioning enabled |
| S3-07 | medium | ➖ N/A | MFA Delete enabled (when versioning on) |
| S3-08 | medium | ✅ PASS | Server access logging enabled |
| S3-09 | medium | ✅ PASS | TLS-only bucket policy |
| S3-10 | low | ✅ PASS | Lifecycle policy configured |

### Fix these first

- **S3-01 (critical) Block Public Access fully enabled** — Without all four Block Public Access switches, one bad policy or ACL can expose every object to the internet. **Fix:** Enable all four: BlockPublicAcls, IgnorePublicAcls, BlockPublicPolicy, RestrictPublicBuckets (bucket level, and account level too).
  - 🛠️ **Example fix** (simulated example — review, replace `<placeholders>`, run only in your own account): `aws s3api put-public-access-block --bucket sim-media-thumbnails --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true`
- **S3-02 (critical) Bucket policy is not public** — A policy granting Principal '*' lets anyone on the internet read (or write) objects — the classic S3 data-leak cause. **Fix:** Remove public principals; grant access to specific IAM roles/users, or use CloudFront with Origin Access Control for public websites.
  - 🛠️ **Example fix** (simulated example — review, replace `<placeholders>`, run only in your own account): `Review the policy first (aws s3api get-bucket-policy --bucket sim-media-thumbnails), remove any Principal "*" Allow, then re-apply the corrected policy with put-bucket-policy --policy file://<policy.json> (or delete-bucket-policy if no policy is needed).`
- **S3-05 (medium) Encryption uses SSE-KMS (not only SSE-S3)** — SSE-KMS gives you key policies, rotation and CloudTrail key-use auditing; SSE-S3 gives none of that control. **Fix:** Switch default encryption to SSE-KMS with a customer-managed key for sensitive buckets.
  - 🛠️ **Example fix** (simulated example — review, replace `<placeholders>`, run only in your own account): `Console: sim-media-thumbnails → Properties → Default encryption → AWS KMS key (customer-managed <kms-key-id>), so key use is audited in CloudTrail.`

## `sim-legacy-archive-2019` (eu-central-1) — 31/100 · risk tier: critical

| Check | Severity | Result | Finding |
|---|---|---|---|
| S3-01 | critical | ❌ FAIL | Block Public Access fully enabled |
| S3-02 | critical | ✅ PASS | Bucket policy is not public |
| S3-03 | high | ❌ FAIL | Bucket ACL grants no public access |
| S3-04 | high | ❌ FAIL | Default encryption enabled |
| S3-05 | medium | ➖ N/A | Encryption uses SSE-KMS (not only SSE-S3) |
| S3-06 | high | ✅ PASS | Versioning enabled |
| S3-07 | medium | ❌ FAIL | MFA Delete enabled (when versioning on) |
| S3-08 | medium | ❌ FAIL | Server access logging enabled |
| S3-09 | medium | ❌ FAIL | TLS-only bucket policy |
| S3-10 | low | ❌ FAIL | Lifecycle policy configured |

### Fix these first

- **S3-01 (critical) Block Public Access fully enabled** — Without all four Block Public Access switches, one bad policy or ACL can expose every object to the internet. **Fix:** Enable all four: BlockPublicAcls, IgnorePublicAcls, BlockPublicPolicy, RestrictPublicBuckets (bucket level, and account level too).
  - 🛠️ **Example fix** (simulated example — review, replace `<placeholders>`, run only in your own account): `aws s3api put-public-access-block --bucket sim-legacy-archive-2019 --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true`
- **S3-03 (high) Bucket ACL grants no public access** — Legacy ACLs granting AllUsers/AuthenticatedUsers quietly make objects public even when the policy looks private. **Fix:** Disable ACLs (Bucket Owner Enforced) and remove AllUsers/AuthenticatedUsers grants.
  - 🛠️ **Example fix** (simulated example — review, replace `<placeholders>`, run only in your own account): `aws s3api put-bucket-ownership-controls --bucket sim-legacy-archive-2019 --ownership-controls Rules=[{ObjectOwnership=BucketOwnerEnforced}] # disables ACLs; then remove AllUsers/AuthenticatedUsers grants`
- **S3-04 (high) Default encryption enabled** — Unencrypted objects rely only on access control; a leaked snapshot or misconfigured share exposes plaintext. **Fix:** Enable default encryption (SSE-KMS preferred, SSE-S3 minimum) so every new object is encrypted at rest.
  - 🛠️ **Example fix** (simulated example — review, replace `<placeholders>`, run only in your own account): `Console: sim-legacy-archive-2019 → Properties → Default encryption → Enable (SSE-KMS), or aws s3api put-bucket-encryption --bucket sim-legacy-archive-2019 --server-side-encryption-configuration file://<encryption.json>`
- **S3-07 (medium) MFA Delete enabled (when versioning on)** — Versioning alone does not stop an attacker with stolen keys deleting every version; MFA Delete adds a second factor. **Fix:** Enable MFA Delete (root user, CLI/API only) for buckets holding irreplaceable data.
  - 🛠️ **Example fix** (simulated example — review, replace `<placeholders>`, run only in your own account): `Root user only, CLI/API: aws s3api put-bucket-versioning --bucket sim-legacy-archive-2019 --versioning-configuration Status=Enabled,MFADelete=Enabled --mfa "<mfa-serial> <code>"`
- **S3-08 (medium) Server access logging enabled** — Without access logs you cannot answer 'who downloaded this, and when?' after an incident. **Fix:** Enable S3 server access logging to a separate, locked-down log bucket (or CloudTrail data events).
  - 🛠️ **Example fix** (simulated example — review, replace `<placeholders>`, run only in your own account): `aws s3api put-bucket-logging --bucket sim-legacy-archive-2019 --bucket-logging-status file://<logging.json>  # target: separate locked-down <log-bucket>`
- **S3-09 (medium) TLS-only bucket policy** — Without an aws:SecureTransport deny, credentials and data can travel over plain HTTP if a client asks for it. **Fix:** Add a Deny statement for aws:SecureTransport=false so only HTTPS requests succeed.
  - 🛠️ **Example fix** (simulated example — review, replace `<placeholders>`, run only in your own account): `Add a Deny statement with Condition Bool aws:SecureTransport=false to the bucket policy, then aws s3api put-bucket-policy --bucket sim-legacy-archive-2019 --policy file://<policy.json>`
- **S3-10 (low) Lifecycle policy configured** — No lifecycle rules means old versions and incomplete uploads pile up forever, quietly raising cost and exposure. **Fix:** Add lifecycle rules: expire non-current versions, abort incomplete multipart uploads, archive cold data.
  - 🛠️ **Example fix** (simulated example — review, replace `<placeholders>`, run only in your own account): `aws s3api put-bucket-lifecycle-configuration --bucket sim-legacy-archive-2019 --lifecycle-configuration file://<lifecycle.json> # expire non-current versions, abort incomplete uploads`

## `sim-ml-training-data` (ap-southeast-2) — 97/100 · risk tier: medium

| Check | Severity | Result | Finding |
|---|---|---|---|
| S3-01 | critical | ✅ PASS | Block Public Access fully enabled |
| S3-02 | critical | ✅ PASS | Bucket policy is not public |
| S3-03 | high | ✅ PASS | Bucket ACL grants no public access |
| S3-04 | high | ✅ PASS | Default encryption enabled |
| S3-05 | medium | ✅ PASS | Encryption uses SSE-KMS (not only SSE-S3) |
| S3-06 | high | ✅ PASS | Versioning enabled |
| S3-07 | medium | ✅ PASS | MFA Delete enabled (when versioning on) |
| S3-08 | medium | ✅ PASS | Server access logging enabled |
| S3-09 | medium | ✅ PASS | TLS-only bucket policy |
| S3-10 | low | ❌ FAIL | Lifecycle policy configured |

### Fix these first

- **S3-10 (low) Lifecycle policy configured** — No lifecycle rules means old versions and incomplete uploads pile up forever, quietly raising cost and exposure. **Fix:** Add lifecycle rules: expire non-current versions, abort incomplete multipart uploads, archive cold data.
  - 🛠️ **Example fix** (simulated example — review, replace `<placeholders>`, run only in your own account): `aws s3api put-bucket-lifecycle-configuration --bucket sim-ml-training-data --lifecycle-configuration file://<lifecycle.json> # expire non-current versions, abort incomplete uploads`

---
_Read-only educational tool. Audit only accounts you own or are explicitly authorised to test. A passing score is not a guarantee of security._
