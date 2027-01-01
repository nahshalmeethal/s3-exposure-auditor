#!/usr/bin/env python3
"""S3 Exposure Auditor — read-only checker for risky S3 bucket settings.

Default mode audits bundled SIMULATED bucket data (no AWS account, no
credentials, no network). Optional ``--live`` mode uses boto3 (import-guarded,
never required) with read-only ``Get*``/``List*`` calls against YOUR OWN AWS
account only. This tool never writes, deletes, or changes any bucket setting.

Stdlib only in simulated mode. Python 3.10+.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

VERSION = "1.11.0"
SEVERITY_WEIGHT = {"critical": 10, "high": 7, "medium": 4, "low": 2}
SEVERITY_ORDER = ["critical", "high", "medium", "low"]
BPA_KEYS = ("block_public_acls", "ignore_public_acls",
            "block_public_policy", "restrict_public_buckets")
_SECRET_PATTERNS = (
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bASIA[0-9A-Z]{16}\b"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
)
PUBLIC_ACL_GROUPS = (
    "http://acs.amazonaws.com/groups/global/AllUsers",
    "http://acs.amazonaws.com/groups/global/AuthenticatedUsers",
)


class ConfigError(ValueError):
    """Raised when input is malformed or contains secret-looking values."""


# ---------------------------------------------------------------- input ----
def load_buckets(path: str | Path) -> dict:
    text = Path(path).read_text(encoding="utf-8")
    for pat in _SECRET_PATTERNS:
        if pat.search(text):
            raise ConfigError(
                "Input appears to contain a real credential/private key. "
                "Remove it — this tool never needs secrets in a file.")
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ConfigError(f"Invalid JSON: {exc}") from exc
    validate(data)
    return data


def validate(data: object) -> None:
    if not isinstance(data, dict):
        raise ConfigError("Input root must be a JSON object.")
    buckets = data.get("buckets")
    if not isinstance(buckets, list) or not buckets:
        raise ConfigError("'buckets' must be a non-empty list.")
    seen = set()
    for b in buckets:
        if not isinstance(b, dict) or not b.get("name"):
            raise ConfigError("Every bucket needs a 'name'.")
        if b["name"] in seen:
            raise ConfigError(f"Duplicate bucket name: {b['name']}")
        seen.add(b["name"])
        bpa = b.get("public_access_block")
        if bpa is not None and not isinstance(bpa, dict):
            raise ConfigError(f"{b['name']}: public_access_block must be object or null.")
        enc = b.get("encryption")
        if enc is not None and not isinstance(enc, dict):
            raise ConfigError(f"{b['name']}: encryption must be an object.")


# --------------------------------------------------------- policy parsing ----
# Condition keys that actually narrow WHO/WHERE a public principal can
# come from. Anything else (notably aws:SecureTransport, which only
# forces HTTPS) leaves the bucket readable by the whole internet.
_RESTRICTIVE_CONDITION_KEYS = (
    "aws:principalorgid", "aws:principalorgpaths", "aws:principalarn",
    "aws:principaltype", "aws:sourcearn", "aws:sourceaccount",
    "aws:sourceip", "aws:sourcevpce", "aws:sourcevpc", "aws:userid",
    "aws:username", "aws:principalservice", "aws:principalservicenames",
)


def _condition_is_restrictive(condition: object) -> bool:
    """True if a Condition limits the caller, not just the transport.

    ``{"Bool": {"aws:SecureTransport": "true"}}`` on a ``Principal: *``
    Allow is still public — anyone can use HTTPS. An org/IP/VPCE/source
    condition genuinely narrows who can get in.
    """
    if not isinstance(condition, dict) or not condition:
        return False
    keys = []
    for operator_block in condition.values():
        if isinstance(operator_block, dict):
            keys.extend(str(k).lower() for k in operator_block)
    return any(k in _RESTRICTIVE_CONDITION_KEYS
               or k.startswith(("aws:source", "aws:principal"))
               for k in keys)


def policy_is_public(policy: dict | None) -> bool | None:
    """True if a bucket-policy document allows a public principal.

    Conservative heuristic for learning: an Allow statement whose Principal
    is '*' (or AWS:'*', including '*' hiding in a list next to specific
    principals) with no *restrictive* Condition counts as public — a
    SecureTransport-only condition does not make it private.
    Returns None when there is no policy document to judge.
    """
    if not policy:
        return None
    statements = policy.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]
    for st in statements:
        if str(st.get("Effect", "")).lower() != "allow":
            continue
        if _principal_is_public(st.get("Principal", {})) \
                and not _condition_is_restrictive(st.get("Condition")):
            return True
    return False


def _principal_is_public(principal: object) -> bool:
    """True for '*', {'AWS': '*'}, or {'AWS': [<specific>, '*', ...]}."""
    if principal == "*":
        return True
    if isinstance(principal, dict):
        aws = principal.get("AWS")
        return aws == "*" or (isinstance(aws, list) and "*" in aws)
    return False


def policy_is_tls_only(policy: dict | None) -> bool | None:
    """True if policy denies non-TLS requests (aws:SecureTransport=false)."""
    if not policy:
        return None
    statements = policy.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]
    for st in statements:
        if str(st.get("Effect", "")).lower() != "deny":
            continue
        cond = json.dumps(st.get("Condition", {})).lower()
        if "aws:securetransport" in cond and '"false"' in cond:
            return True
    return False


def acl_is_public(grants: list | None) -> bool | None:
    if grants is None:
        return None
    for g in grants:
        uri = (g.get("Grantee") or {}).get("URI", "")
        if uri in PUBLIC_ACL_GROUPS:
            return True
    return False


# ---------------------------------------------------------------- checks ----
# Each check: id, severity, title, why, remediation, predicate(bucket)->bool|None
# predicate True = pass, False = fail, None = not applicable / unknown.
def _bpa_ok(b):
    bpa = b.get("public_access_block")
    if bpa is None:
        return False  # no Block Public Access config at all
    return all(bpa.get(k) is True for k in BPA_KEYS)


def _policy_public(b):
    if "policy" in b:
        pub = policy_is_public(b.get("policy"))
        return None if pub is None else not pub
    val = b.get("policy_public")
    return None if val is None else not val


def _tls_only(b):
    if "policy" in b:
        tls = policy_is_tls_only(b.get("policy"))
        return tls
    return b.get("policy_tls_only")


def _acl_ok(b):
    if "acl_grants" in b:
        pub = acl_is_public(b.get("acl_grants"))
        return None if pub is None else not pub
    val = b.get("acl_public")
    return None if val is None else not val


def _enc(b):
    return (b.get("encryption") or {})


def _mfa_delete(b):
    if not b.get("versioning"):
        return None  # MFA Delete only exists with versioning on
    return b.get("mfa_delete")  # may be None = unknown (e.g. no permission)


CHECKS = [
    ("S3-01", "critical", "Block Public Access fully enabled",
     "Without all four Block Public Access switches, one bad policy or ACL can expose every object to the internet.",
     "Enable all four: BlockPublicAcls, IgnorePublicAcls, BlockPublicPolicy, RestrictPublicBuckets (bucket level, and account level too).",
     _bpa_ok),
    ("S3-02", "critical", "Bucket policy is not public",
     "A policy granting Principal '*' lets anyone on the internet read (or write) objects — the classic S3 data-leak cause.",
     "Remove public principals; grant access to specific IAM roles/users, or use CloudFront with Origin Access Control for public websites.",
     _policy_public),
    ("S3-03", "high", "Bucket ACL grants no public access",
     "Legacy ACLs granting AllUsers/AuthenticatedUsers quietly make objects public even when the policy looks private.",
     "Disable ACLs (Bucket Owner Enforced) and remove AllUsers/AuthenticatedUsers grants.",
     _acl_ok),
    ("S3-04", "high", "Default encryption enabled",
     "Unencrypted objects rely only on access control; a leaked snapshot or misconfigured share exposes plaintext.",
     "Enable default encryption (SSE-KMS preferred, SSE-S3 minimum) so every new object is encrypted at rest.",
     lambda b: bool(_enc(b).get("enabled"))),
    ("S3-05", "medium", "Encryption uses SSE-KMS (not only SSE-S3)",
     "SSE-KMS gives you key policies, rotation and CloudTrail key-use auditing; SSE-S3 gives none of that control.",
     "Switch default encryption to SSE-KMS with a customer-managed key for sensitive buckets.",
     lambda b: (_enc(b).get("type") or "").upper() == "SSE-KMS"
     if _enc(b).get("enabled") else None),
    ("S3-06", "high", "Versioning enabled",
     "Without versioning, an accidental delete or ransomware overwrite is permanent — there is no previous copy to restore.",
     "Enable bucket versioning, then add lifecycle rules to expire old versions so cost stays controlled.",
     lambda b: bool(b.get("versioning"))),
    ("S3-07", "medium", "MFA Delete enabled (when versioning on)",
     "Versioning alone does not stop an attacker with stolen keys deleting every version; MFA Delete adds a second factor.",
     "Enable MFA Delete (root user, CLI/API only) for buckets holding irreplaceable data.",
     _mfa_delete),
    ("S3-08", "medium", "Server access logging enabled",
     "Without access logs you cannot answer 'who downloaded this, and when?' after an incident.",
     "Enable S3 server access logging to a separate, locked-down log bucket (or CloudTrail data events).",
     lambda b: bool(b.get("logging"))),
    ("S3-09", "medium", "TLS-only bucket policy",
     "Without an aws:SecureTransport deny, credentials and data can travel over plain HTTP if a client asks for it.",
     "Add a Deny statement for aws:SecureTransport=false so only HTTPS requests succeed.",
     _tls_only),
    ("S3-10", "low", "Lifecycle policy configured",
     "No lifecycle rules means old versions and incomplete uploads pile up forever, quietly raising cost and exposure.",
     "Add lifecycle rules: expire non-current versions, abort incomplete multipart uploads, archive cold data.",
     lambda b: bool(b.get("lifecycle"))),
]


# Example fix step per check (v1.4.0): one concrete AWS CLI / console
# action a learner can adapt. ``{bucket}`` is filled with the audited
# bucket's name; every other value is a ``<placeholder>`` — no real
# account, key or credential is ever baked in. These are examples to
# review and run only in your OWN account; this tool stays read-only
# and never executes them.
REMEDIATION_STEPS = {
    "S3-01": "aws s3api put-public-access-block --bucket {bucket} "
             "--public-access-block-configuration "
             "BlockPublicAcls=true,IgnorePublicAcls=true,"
             "BlockPublicPolicy=true,RestrictPublicBuckets=true",
    "S3-02": "Review the policy first (aws s3api get-bucket-policy "
             "--bucket {bucket}), remove any Principal \"*\" Allow, then "
             "re-apply the corrected policy with put-bucket-policy "
             "--policy file://<policy.json> (or delete-bucket-policy if "
             "no policy is needed).",
    "S3-03": "aws s3api put-bucket-ownership-controls --bucket {bucket} "
             "--ownership-controls Rules=[{{ObjectOwnership=BucketOwnerEnforced}}] "
             "# disables ACLs; then remove AllUsers/AuthenticatedUsers grants",
    "S3-04": "Console: {bucket} → Properties → Default encryption → "
             "Enable (SSE-KMS), or aws s3api put-bucket-encryption "
             "--bucket {bucket} --server-side-encryption-configuration "
             "file://<encryption.json>",
    "S3-05": "Console: {bucket} → Properties → Default encryption → "
             "AWS KMS key (customer-managed <kms-key-id>), so key use is "
             "audited in CloudTrail.",
    "S3-06": "aws s3api put-bucket-versioning --bucket {bucket} "
             "--versioning-configuration Status=Enabled",
    "S3-07": "Root user only, CLI/API: aws s3api put-bucket-versioning "
             "--bucket {bucket} --versioning-configuration "
             "Status=Enabled,MFADelete=Enabled --mfa \"<mfa-serial> <code>\"",
    "S3-08": "aws s3api put-bucket-logging --bucket {bucket} "
             "--bucket-logging-status "
             "file://<logging.json>  # target: separate locked-down "
             "<log-bucket>",
    "S3-09": "Add a Deny statement with Condition "
             "Bool aws:SecureTransport=false to the bucket policy, then "
             "aws s3api put-bucket-policy --bucket {bucket} "
             "--policy file://<policy.json>",
    "S3-10": "aws s3api put-bucket-lifecycle-configuration --bucket "
             "{bucket} --lifecycle-configuration file://<lifecycle.json> "
             "# expire non-current versions, abort incomplete uploads",
}


def example_fix(check_id: str, bucket_name: str) -> str:
    """Example fix step for a failed check, bucket name filled in.
    Empty string for an unknown check id."""
    step = REMEDIATION_STEPS.get(check_id, "")
    return step.format(bucket=bucket_name) if step else ""


RISK_TIERS = ("critical", "high", "medium", "low")


def bucket_risk_tier(score: int, findings: list[dict]) -> str:
    """Plain-English risk tier for one bucket, from its score + failures.

    A single critical failure (e.g. a public policy) makes the bucket
    critical even if everything else passes — exposure is not averaged
    away. Otherwise the tier follows the worst failure / score band.
    Purely a label over existing results; it never changes the score."""
    failed = {f["severity"] for f in findings if f["status"] == "fail"}
    if "critical" in failed or score < 40:
        return "critical"
    if "high" in failed or score < 70:
        return "high"
    if failed or score < 90:
        return "medium"
    return "low"


def audit_bucket(bucket: dict) -> dict:
    findings = []
    for cid, severity, title, why, fix, predicate in CHECKS:
        result = predicate(bucket)
        status = "na" if result is None else ("pass" if result else "fail")
        findings.append({
            "check_id": cid, "severity": severity, "title": title,
            "status": status, "why_it_matters": why, "remediation": fix,
            "example_fix": example_fix(cid, bucket["name"])
            if status == "fail" else "",
        })
    scored = [f for f in findings if f["status"] != "na"]
    total_w = sum(SEVERITY_WEIGHT[f["severity"]] for f in scored)
    pass_w = sum(SEVERITY_WEIGHT[f["severity"]] for f in scored
                 if f["status"] == "pass")
    score = round(100 * pass_w / total_w) if total_w else 100
    return {
        "name": bucket["name"], "region": bucket.get("region", "unknown"),
        "score": score, "risk_tier": bucket_risk_tier(score, findings),
        "passed": sum(1 for f in findings if f["status"] == "pass"),
        "failed": sum(1 for f in findings if f["status"] == "fail"),
        "not_applicable": sum(1 for f in findings if f["status"] == "na"),
        "findings": findings,
    }


def common_failures(buckets: list[dict]) -> list[dict]:
    """Checks failing across the most buckets, worst spread first.

    ``buckets`` are audited bucket dicts (as in the report's
    ``buckets`` list). Each entry names the affected buckets, so a
    systemic gap (e.g. logging off everywhere — fix it once in the
    template/IaC) stands out from a one-bucket mistake. Ties break by
    severity weight, then check id. Purely a view over existing
    findings; it never changes any score."""
    by_check: dict[str, dict] = {}
    for bucket in buckets:
        for finding in bucket["findings"]:
            if finding["status"] != "fail":
                continue
            entry = by_check.setdefault(finding["check_id"], {
                "check_id": finding["check_id"],
                "severity": finding["severity"],
                "title": finding["title"],
                "buckets_affected": 0, "bucket_names": []})
            entry["buckets_affected"] += 1
            entry["bucket_names"].append(bucket["name"])
    return sorted(by_check.values(),
                  key=lambda e: (-e["buckets_affected"],
                                 -SEVERITY_WEIGHT[e["severity"]],
                                 e["check_id"]))


def buckets_by_region(buckets: list[dict]) -> list[dict]:
    """Buckets grouped by region, weakest region first (lowest
    average score, then most failed checks, then region name).
    ``buckets`` are audited bucket dicts. Each entry carries the
    bucket count, average and worst score, the worst bucket's name,
    total failed checks and critical-risk bucket count — so a
    region where exposure is piling up (or nobody is watching)
    stands out. Purely a view over existing results; it never
    changes any score."""
    by_region: dict[str, list[dict]] = {}
    for bucket in buckets:
        by_region.setdefault(bucket.get("region") or "unknown",
                             []).append(bucket)
    summary = []
    for region, region_buckets in by_region.items():
        worst = min(region_buckets, key=lambda b: (b["score"], b["name"]))
        summary.append({
            "region": region,
            "buckets": len(region_buckets),
            "average_score": round(
                sum(b["score"] for b in region_buckets)
                / len(region_buckets)),
            "worst_bucket": worst["name"],
            "worst_score": worst["score"],
            "failed_checks": sum(b["failed"] for b in region_buckets),
            "critical_buckets": sum(
                1 for b in region_buckets
                if b.get("risk_tier") == "critical"),
        })
    return sorted(summary, key=lambda s: (s["average_score"],
                                          -s["failed_checks"],
                                          s["region"]))


SCORE_BANDS = ((90, 100), (75, 89), (50, 74), (0, 49))


def score_band_summary(buckets: list[dict]) -> list[dict]:
    """Buckets grouped into fixed score bands (90-100, 75-89, 50-74,
    0-49), best band first. ``buckets`` are audited bucket dicts.
    Each entry carries the bucket count, its share (%) of all
    buckets and the bucket names (best score first) — so "half our
    buckets sit below 50" is visible at a glance instead of hiding
    behind one average score. All four bands are always present,
    even when empty. Purely a view over existing scores; it never
    changes any score."""
    total = len(buckets)
    summary = []
    for low, high in SCORE_BANDS:
        in_band = sorted(
            (b for b in buckets if low <= b["score"] <= high),
            key=lambda b: (-b["score"], b["name"]))
        summary.append({
            "band": f"{low}-{high}",
            "min_score": low, "max_score": high,
            "count": len(in_band),
            "share_percent": round(100 * len(in_band) / total)
            if total else 0,
            "bucket_names": [b["name"] for b in in_band],
        })
    return summary


def check_pass_rates(buckets: list[dict]) -> list[dict]:
    """Pass/fail/N-A counts and pass-rate % per check across all
    buckets, weakest check first (lowest pass rate, then most
    failures, then severity weight, then check id). ``buckets`` are
    audited bucket dicts. The common-failures view ranks by how many
    buckets fail a check; this also shows the denominator, so a
    check failing on 2 of 2 applicable buckets (0%) is not hidden
    behind one failing on 4 of 20 (80%), and N/A results (e.g. MFA
    Delete without versioning) never count against a check. A
    check with no applicable buckets rates 100%. Purely a view over
    existing findings; it never changes any score."""
    by_check: dict[str, dict] = {}
    for bucket in buckets:
        for finding in bucket["findings"]:
            entry = by_check.setdefault(finding["check_id"], {
                "check_id": finding["check_id"],
                "severity": finding["severity"],
                "title": finding["title"],
                "passed": 0, "failed": 0, "not_applicable": 0})
            if finding["status"] == "pass":
                entry["passed"] += 1
            elif finding["status"] == "fail":
                entry["failed"] += 1
            else:
                entry["not_applicable"] += 1
    summary = []
    for entry in by_check.values():
        applicable = entry["passed"] + entry["failed"]
        summary.append({**entry, "applicable": applicable,
                        "pass_rate_percent": round(
                            100 * entry["passed"] / applicable)
                        if applicable else 100})
    return sorted(summary, key=lambda e: (e["pass_rate_percent"],
                                          -e["failed"],
                                          -SEVERITY_WEIGHT[e["severity"]],
                                          e["check_id"]))


def bucket_fix_priority(buckets: list[dict]) -> list[dict]:
    """Buckets with failures ranked as a fix-first queue: failed
    severity weight (and its share % of all failed weight) first,
    then lowest score, then name. ``buckets`` are audited bucket
    dicts. Each entry carries the failed count, highest failed
    severity and the single heaviest failed check to start with.
    Worst-buckets ranks by score alone and common-failures ranks
    checks across buckets; this ranks *where the lost score sits*
    bucket by bucket, so one bucket carrying half the failed
    weight gets fixed before several lightly-failing ones. Only
    buckets with failures appear; empty when nothing failed.
    Purely a view over existing findings; it never changes any
    score. Shares are rounded to whole percent."""
    entries = []
    for bucket in buckets:
        fails = [f for f in bucket.get("findings", [])
                 if f.get("status") == "fail"]
        if not fails:
            continue
        top = sorted(fails, key=lambda f: (
            -SEVERITY_WEIGHT.get(f.get("severity"), 0),
            f.get("check_id", "")))[0]
        entries.append({
            "name": bucket.get("name", "unknown"),
            "region": bucket.get("region", "unknown"),
            "score": bucket.get("score", 0),
            "risk_tier": bucket.get("risk_tier", "unknown"),
            "failed": len(fails),
            "failed_weight": sum(SEVERITY_WEIGHT.get(f.get("severity"), 0)
                                 for f in fails),
            "highest_failed_severity": min(
                (f.get("severity", "low") for f in fails),
                key=lambda sev: SEVERITY_ORDER.index(sev)
                if sev in SEVERITY_ORDER else len(SEVERITY_ORDER)),
            "top_failed_check": top.get("check_id", ""),
            "top_failed_check_title": top.get("title", ""),
        })
    total_failed_weight = sum(e["failed_weight"] for e in entries)
    for entry in entries:
        entry["share_percent"] = round(
            100 * entry["failed_weight"] / total_failed_weight) \
            if total_failed_weight else 0
    return sorted(entries, key=lambda e: (-e["failed_weight"],
                                          e["score"], e["name"]))


def failed_weight_by_severity(buckets: list[dict]) -> list[dict]:
    """Where the lost score sits by severity: failed count, failed
    weight, that weight's share (%) of all failed weight and how
    many buckets are affected, per severity, biggest share first
    (then severity order). ``buckets`` are audited bucket dicts.
    The severity summary counts passes/failures and the fix
    priority ranks buckets; this shows whether the damage is a few
    critical failures or many medium ones spread everywhere — the
    two need different first moves. All four severities are always
    present, even when empty. Purely a view over existing
    findings; it never changes any score. Shares are rounded to
    whole percent and are all 0 when nothing failed."""
    summary = []
    for severity in SEVERITY_ORDER:
        failed = 0
        affected = 0
        for bucket in buckets:
            hits = sum(1 for f in bucket.get("findings", [])
                       if f.get("status") == "fail"
                       and f.get("severity") == severity)
            failed += hits
            affected += 1 if hits else 0
        summary.append({
            "severity": severity, "failed": failed,
            "failed_weight": failed * SEVERITY_WEIGHT[severity],
            "buckets_affected": affected,
        })
    total_failed_weight = sum(e["failed_weight"] for e in summary)
    for entry in summary:
        entry["share_percent"] = round(
            100 * entry["failed_weight"] / total_failed_weight) \
            if total_failed_weight else 0
    return sorted(summary, key=lambda e: (
        -e["share_percent"], SEVERITY_ORDER.index(e["severity"])))


def unknown_check_summary(buckets: list[dict]) -> list[dict]:
    """Checks that could not be evaluated (N/A), most unknown first.

    ``buckets`` are audited bucket dicts. N/A results never count
    against a score, which is fair — but a check that is unknown on
    most buckets is a blind spot, not a pass: e.g. MFA Delete is
    N/A without versioning, and policy/ACL checks go unknown when
    the auditor lacks permission to read them. Each entry carries
    the unknown count, its share (%) of all buckets and the bucket
    names, so "we cannot see this setting anywhere" stands out
    from a one-bucket gap. Only checks with at least one unknown
    appear; empty when every check was evaluated everywhere.
    Purely a view over existing findings; it never changes any
    score. Shares are rounded to whole percent."""
    by_check: dict[str, dict] = {}
    for bucket in buckets:
        for finding in bucket.get("findings", []):
            if finding.get("status") != "na":
                continue
            entry = by_check.setdefault(finding["check_id"], {
                "check_id": finding["check_id"],
                "severity": finding["severity"],
                "title": finding["title"],
                "unknown": 0, "bucket_names": []})
            entry["unknown"] += 1
            entry["bucket_names"].append(bucket.get("name", "unknown"))
    total = len(buckets)
    summary = [{**entry, "buckets_total": total,
                "unknown_share_percent": round(
                    100 * entry["unknown"] / total) if total else 0}
               for entry in by_check.values()]
    return sorted(summary, key=lambda e: (
        -e["unknown"], -SEVERITY_WEIGHT.get(e["severity"], 0),
        e["check_id"]))


def audit(data: dict) -> dict:
    buckets = [audit_bucket(b) for b in data["buckets"]]
    all_f = [f for b in buckets for f in b["findings"]]
    scored = [f for f in all_f if f["status"] != "na"]
    total_w = sum(SEVERITY_WEIGHT[f["severity"]] for f in scored)
    pass_w = sum(SEVERITY_WEIGHT[f["severity"]] for f in scored
                 if f["status"] == "pass")
    by_sev = {s: {"pass": 0, "fail": 0} for s in SEVERITY_ORDER}
    for f in scored:
        by_sev[f["severity"]][f["status"]] += 1
    worst = sorted(buckets, key=lambda b: b["score"])[:3]
    return {
        "tool": "s3-exposure-auditor", "version": VERSION,
        "simulated": bool((data.get("meta") or {}).get("simulated", True)),
        "account_label": (data.get("meta") or {}).get(
            "account_label", "SIMULATED data"),
        "score": round(100 * pass_w / total_w) if total_w else 100,
        "buckets_audited": len(buckets),
        "checks_run": len(scored),
        "passed": sum(1 for f in scored if f["status"] == "pass"),
        "failed": sum(1 for f in scored if f["status"] == "fail"),
        "by_severity": by_sev,
        "buckets_by_risk_tier": {
            tier: sum(1 for b in buckets if b["risk_tier"] == tier)
            for tier in RISK_TIERS},
        "worst_buckets": [{"name": b["name"], "score": b["score"],
                           "risk_tier": b["risk_tier"]} for b in worst],
        "common_failures": common_failures(buckets),
        "buckets_by_region": buckets_by_region(buckets),
        "score_band_summary": score_band_summary(buckets),
        "check_pass_rates": check_pass_rates(buckets),
        "bucket_fix_priority": bucket_fix_priority(buckets),
        "failed_weight_by_severity": failed_weight_by_severity(buckets),
        "unknown_check_summary": unknown_check_summary(buckets),
        "buckets": buckets,
    }


# ---------------------------------------------------------------- reports ---
def render_markdown(report: dict) -> str:
    label = "SIMULATED data — not a real AWS account" if report["simulated"] \
        else "Live read-only audit of your own account"
    lines = [
        "# 🪣 S3 Exposure Auditor — Report", "",
        f"- **Data:** {label}",
        f"- **Account:** {report['account_label']}",
        f"- **Score:** {report['score']}/100 "
        f"({report['passed']} passed · {report['failed']} failed · "
        f"{report['buckets_audited']} buckets · {report['checks_run']} checks)",
        "", "## Severity summary", "",
        "| Severity | Passed | Failed |", "|---|---|---|",
    ]
    for sev in SEVERITY_ORDER:
        s = report["by_severity"][sev]
        lines.append(f"| {sev} | {s['pass']} | {s['fail']} |")
    tiers = report.get("buckets_by_risk_tier") or {
        tier: sum(1 for b in report["buckets"]
                  if b.get("risk_tier") == tier) for tier in RISK_TIERS}
    lines += ["", "## Risk tiers (buckets)", "",
              "💡 **What this means:** one critical failure (e.g. a public "
              "policy) makes a bucket critical-risk even if the rest passes.",
              "",
              " · ".join(f"**{tier}**: {tiers[tier]}" for tier in RISK_TIERS)]
    common = report.get("common_failures")
    if common is None:
        common = common_failures(report["buckets"])
    lines += ["", "## 🔁 Most common failures (across buckets)", "",
              "💡 **What this means:** a check failing on many buckets is "
              "usually one systemic gap — fix it once in the template/IaC "
              "instead of bucket by bucket.", ""]
    if common:
        lines += ["| Check | Severity | Buckets affected | Bucket names |",
                  "|---|---|---|---|"]
        for entry in common:
            lines.append(f"| {entry['check_id']} {entry['title']} | "
                         f"{entry['severity']} | "
                         f"{entry['buckets_affected']} | "
                         f"{', '.join(entry['bucket_names'])} |")
    else:
        lines.append("No failed checks — nothing is failing anywhere.")
    regions = report.get("buckets_by_region")
    if regions is None:
        regions = buckets_by_region(report["buckets"])
    lines += ["", "## 🌍 Buckets by region (weakest region first)", "",
              "💡 **What this means:** exposure piling up in one region "
              "often means nobody owns that region — start with the "
              "region at the top.", ""]
    if regions:
        lines += ["| Region | Buckets | Average score | Worst bucket | "
                  "Failed checks | Critical buckets |",
                  "|---|---|---|---|---|---|"]
        for entry in regions:
            lines.append(f"| {entry['region']} | {entry['buckets']} | "
                         f"{entry['average_score']}/100 | "
                         f"{entry['worst_bucket']} "
                         f"({entry['worst_score']}/100) | "
                         f"{entry['failed_checks']} | "
                         f"{entry['critical_buckets']} |")
    else:
        lines.append("No buckets audited.")
    bands = report.get("score_band_summary")
    if bands is None:
        bands = score_band_summary(report["buckets"])
    lines += ["", "## 📊 Score bands (best band first)", "",
              "💡 **What this means:** how the buckets spread across "
              "score bands — many buckets in the bottom band is a "
              "systemic problem, even if one perfect bucket pulls "
              "the average up.", "",
              "| Score band | Buckets | Share | Bucket names |",
              "|---|---|---|---|"]
    for entry in bands:
        lines.append(f"| {entry['band']} | {entry['count']} | "
                     f"{entry['share_percent']}% | "
                     f"{', '.join(entry['bucket_names']) or '—'} |")
    rates = report.get("check_pass_rates")
    if rates is None:
        rates = check_pass_rates(report["buckets"])
    lines += ["", "## ✅ Check pass rates (weakest check first)", "",
              "💡 **What this means:** how often each check passes where "
              "it applies — a check at 0% is failing on every bucket it "
              "applies to, so fix that setting everywhere first. N/A "
              "results never count against a check.", ""]
    if rates:
        lines += ["| Check | Severity | Passed | Failed | N/A | Pass rate |",
                  "|---|---|---|---|---|---|"]
        for entry in rates:
            lines.append(f"| {entry['check_id']} {entry['title']} | "
                         f"{entry['severity']} | {entry['passed']} | "
                         f"{entry['failed']} | "
                         f"{entry['not_applicable']} | "
                         f"{entry['pass_rate_percent']}% |")
    else:
        lines.append("No buckets audited.")
    priority = report.get("bucket_fix_priority")
    if priority is None:
        priority = bucket_fix_priority(report["buckets"])
    lines += ["", "## 🧯 Bucket fix priority (biggest failed weight first)", "",
              "💡 **What this means:** where the lost score sits, bucket "
              "by bucket — fix the bucket carrying the biggest share of "
              "failed weight first, starting with its heaviest failed "
              "check.", ""]
    if priority:
        lines += ["| Bucket | Score | Risk tier | Failed | Failed weight | "
                  "Share | Start with |",
                  "|---|---|---|---|---|---|---|"]
        for entry in priority:
            lines.append(f"| {entry['name']} | {entry['score']}/100 | "
                         f"{entry['risk_tier']} | {entry['failed']} | "
                         f"{entry['failed_weight']} | "
                         f"{entry['share_percent']}% | "
                         f"{entry['top_failed_check']} "
                         f"{entry['top_failed_check_title']} |")
    else:
        lines.append("No failed checks — no bucket needs fixing.")
    by_severity_weight = report.get("failed_weight_by_severity")
    if by_severity_weight is None:
        by_severity_weight = failed_weight_by_severity(report["buckets"])
    lines += ["", "## ⚖️ Failed weight by severity (biggest share first)",
              "",
              "💡 **What this means:** whether the lost score is a few "
              "critical failures or many medium ones spread across "
              "buckets — counts alone hide that, because the score "
              "is weighted.", "",
              "| Severity | Failed checks | Failed weight | Share | Buckets affected |",
              "|---|---|---|---|---|"]
    for entry in by_severity_weight:
        lines.append(f"| {entry['severity']} | {entry['failed']} | "
                     f"{entry['failed_weight']} | "
                     f"{entry['share_percent']}% | "
                     f"{entry['buckets_affected']} |")
    unknowns = report.get("unknown_check_summary")
    if unknowns is None:
        unknowns = unknown_check_summary(report["buckets"])
    lines += ["", "## ❓ Unknown checks (N/A blind spots, most unknown first)",
              "",
              "💡 **What this means:** checks that could not be "
              "evaluated never count against the score — but unknown "
              "is not the same as safe. A check unknown on most "
              "buckets is a blind spot to close (permissions or a "
              "prerequisite setting), not a pass.", ""]
    if unknowns:
        lines += ["| Check | Severity | Unknown on | Share of buckets | Bucket names |",
                  "|---|---|---|---|---|"]
        for entry in unknowns:
            lines.append(f"| {entry['check_id']} {entry['title']} | "
                         f"{entry['severity']} | {entry['unknown']} | "
                         f"{entry['unknown_share_percent']}% | "
                         f"{', '.join(entry['bucket_names'])} |")
    else:
        lines.append("No unknown checks — every check could be "
                     "evaluated on every bucket.")
    for b in report["buckets"]:
        lines += ["", f"## `{b['name']}` ({b['region']}) — {b['score']}/100 "
                  f"· risk tier: {b.get('risk_tier', 'unknown')}", "",
                  "| Check | Severity | Result | Finding |",
                  "|---|---|---|---|"]
        for f in b["findings"]:
            mark = {"pass": "✅ PASS", "fail": "❌ FAIL", "na": "➖ N/A"}[f["status"]]
            lines.append(f"| {f['check_id']} | {f['severity']} | {mark} | {f['title']} |")
        fails = [f for f in b["findings"] if f["status"] == "fail"]
        if fails:
            lines += ["", "### Fix these first", ""]
            for f in fails:
                lines.append(f"- **{f['check_id']} ({f['severity']}) {f['title']}** — "
                             f"{f['why_it_matters']} **Fix:** {f['remediation']}")
                step = f.get("example_fix") or example_fix(f["check_id"], b["name"])
                if step:
                    lines.append("  - 🛠️ **Example fix** (simulated example — "
                                 "review, replace `<placeholders>`, run only "
                                 f"in your own account): `{step}`")
    lines += ["", "---",
              "_Read-only educational tool. Audit only accounts you own or are "
              "explicitly authorised to test. A passing score is not a "
              "guarantee of security._", ""]
    return "\n".join(lines)


# ------------------------------------------------------------- live mode ----
def fetch_live_buckets(profile: str | None = None) -> dict:
    """Read-only boto3 collection for YOUR OWN account. Import-guarded."""
    try:
        import boto3  # noqa: PLC0415 — optional dependency, guarded on purpose
    except ImportError as exc:
        raise ConfigError(
            "--live needs boto3: pip install boto3, then configure credentials "
            "for your OWN account (aws configure / AWS_PROFILE). Simulated "
            "mode needs nothing.") from exc
    session = boto3.Session(profile_name=profile) if profile else boto3.Session()
    s3 = session.client("s3")
    buckets = []
    for entry in s3.list_buckets().get("Buckets", []):
        name = entry["Name"]
        b: dict = {"name": name, "region": "unknown"}

        def _call(fn, default=None):
            try:
                return fn()
            except Exception:  # noqa: BLE001 — per-check unknowns, keep going
                return default

        loc = _call(lambda: s3.get_bucket_location(Bucket=name)
                    .get("LocationConstraint"))
        b["region"] = loc or "us-east-1"
        bpa = _call(lambda: s3.get_public_access_block(Bucket=name)
                    ["PublicAccessBlockConfiguration"])
        b["public_access_block"] = None if bpa is None else {
            "block_public_acls": bpa.get("BlockPublicAcls"),
            "ignore_public_acls": bpa.get("IgnorePublicAcls"),
            "block_public_policy": bpa.get("BlockPublicPolicy"),
            "restrict_public_buckets": bpa.get("RestrictPublicBuckets"),
        }
        policy_text = _call(lambda: s3.get_bucket_policy(Bucket=name)["Policy"])
        b["policy"] = json.loads(policy_text) if policy_text else None
        b["acl_grants"] = _call(lambda: s3.get_bucket_acl(Bucket=name)
                                .get("Grants", []))
        enc = _call(lambda: s3.get_bucket_encryption(Bucket=name)
                    ["ServerSideEncryptionConfiguration"]["Rules"][0]
                    ["ApplyServerSideEncryptionByDefault"]["SSEAlgorithm"])
        b["encryption"] = {"enabled": enc is not None,
                           "type": {"aws:kms": "SSE-KMS",
                                    "AES256": "SSE-S3"}.get(enc, enc)}
        ver = _call(lambda: s3.get_bucket_versioning(Bucket=name), {}) or {}
        b["versioning"] = ver.get("Status") == "Enabled"
        b["mfa_delete"] = (ver.get("MFADelete") == "Enabled") \
            if "MFADelete" in ver else None
        b["logging"] = bool(_call(lambda: s3.get_bucket_logging(Bucket=name)
                                  .get("LoggingEnabled")))
        b["lifecycle"] = bool(_call(
            lambda: s3.get_bucket_lifecycle_configuration(Bucket=name)
            .get("Rules")))
        buckets.append(b)
    if not buckets:
        raise ConfigError("No buckets found in this account.")
    return {"meta": {"simulated": False,
                     "account_label": "Your own AWS account (live, read-only)"},
            "buckets": buckets}


# ------------------------------------------------------------------- CLI ----
def gate_failed(report: dict, strict: bool, fail_on: str | None,
                min_score: int | None) -> bool:
    if min_score is not None and report["score"] < min_score:
        return True
    threshold = "low" if strict else fail_on
    if threshold:
        allowed = SEVERITY_ORDER[:SEVERITY_ORDER.index(threshold) + 1]
        return any(f["status"] == "fail" and f["severity"] in allowed
                   for b in report["buckets"] for f in b["findings"])
    return False


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        description="Read-only S3 exposure auditor (simulated by default).")
    p.add_argument("--input", default=str(Path(__file__).with_name(
        "sample_buckets.json")), help="Bucket JSON file (simulated format).")
    p.add_argument("--live", action="store_true",
                   help="Audit YOUR OWN AWS account read-only via boto3.")
    p.add_argument("--profile", help="AWS profile name for --live.")
    p.add_argument("--json-out", help="Write JSON report here.")
    p.add_argument("--md-out", help="Write Markdown report here.")
    p.add_argument("--strict", action="store_true",
                   help="Exit 1 if ANY check fails (CI gate).")
    p.add_argument("--fail-on", choices=SEVERITY_ORDER,
                   help="Exit 1 if a failure at/above this severity exists.")
    p.add_argument("--min-score", type=int,
                   help="Exit 1 if the score is below this value.")
    args = p.parse_args(argv)
    try:
        data = fetch_live_buckets(args.profile) if args.live \
            else load_buckets(args.input)
    except (ConfigError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    report = audit(data)
    label = "SIMULATED" if report["simulated"] else "LIVE (own account)"
    print(f"S3 Exposure Auditor v{VERSION} [{label}] — score "
          f"{report['score']}/100 · {report['passed']} passed · "
          f"{report['failed']} failed · {report['buckets_audited']} buckets")
    for b in report["buckets"]:
        print(f"  {b['score']:>3}/100  {b['name']}  "
              f"({b['passed']} pass · {b['failed']} fail)")
    if report["bucket_fix_priority"]:
        top = report["bucket_fix_priority"][0]
        print(f"  Fix first: {top['name']} — {top['share_percent']}% of "
              f"failed weight ({top['failed_weight']}), start with "
              f"{top['top_failed_check']} {top['top_failed_check_title']}")
    if report["failed_weight_by_severity"] and \
            report["failed_weight_by_severity"][0]["failed_weight"]:
        top_sev = report["failed_weight_by_severity"][0]
        print(f"  Biggest failed-weight severity: {top_sev['severity']} "
              f"— {top_sev['share_percent']}% of failed weight "
              f"({top_sev['failed_weight']}, {top_sev['failed']} failed "
              f"checks on {top_sev['buckets_affected']} buckets)")
    if report["unknown_check_summary"]:
        top_unknown = report["unknown_check_summary"][0]
        unknown_instances = sum(e["unknown"]
                                for e in report["unknown_check_summary"])
        print(f"  Unknown checks: {unknown_instances} N/A result(s) "
              f"across {len(report['unknown_check_summary'])} check(s); "
              f"most unknown {top_unknown['check_id']} "
              f"{top_unknown['title']} ({top_unknown['unknown']}/"
              f"{top_unknown['buckets_total']} buckets, "
              f"{top_unknown['unknown_share_percent']}%)")
    if args.json_out:
        Path(args.json_out).write_text(json.dumps(report, indent=2),
                                        encoding="utf-8")
        print(f"JSON report: {args.json_out}")
    if args.md_out:
        Path(args.md_out).write_text(render_markdown(report), encoding="utf-8")
        print(f"Markdown report: {args.md_out}")
    return 1 if gate_failed(report, args.strict, args.fail_on,
                             args.min_score) else 0


if __name__ == "__main__":
    raise SystemExit(main())
