"""Unit tests for the S3 Exposure Auditor (mocked/simulated data only)."""
import copy
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
import auditor  # noqa: E402

GOOD = {
    "name": "sim-good", "region": "ap-south-1",
    "public_access_block": {k: True for k in auditor.BPA_KEYS},
    "policy_public": False, "policy_tls_only": True, "acl_public": False,
    "encryption": {"enabled": True, "type": "SSE-KMS"},
    "versioning": True, "mfa_delete": True, "logging": True,
    "lifecycle": True,
}
BAD = {
    "name": "sim-bad", "region": "us-east-1", "public_access_block": None,
    "policy_public": True, "policy_tls_only": False, "acl_public": True,
    "encryption": {"enabled": False, "type": None},
    "versioning": False, "mfa_delete": None, "logging": False,
    "lifecycle": False,
}


def statuses(bucket):
    return {f["check_id"]: f["status"]
            for f in auditor.audit_bucket(bucket)["findings"]}


class TestChecks(unittest.TestCase):
    def test_good_bucket_scores_100(self):
        self.assertEqual(auditor.audit_bucket(GOOD)["score"], 100)

    def test_bad_bucket_fails_criticals(self):
        s = statuses(BAD)
        self.assertEqual(s["S3-01"], "fail")
        self.assertEqual(s["S3-02"], "fail")
        self.assertLess(auditor.audit_bucket(BAD)["score"], 20)

    def test_partial_bpa_fails(self):
        b = copy.deepcopy(GOOD)
        b["public_access_block"]["restrict_public_buckets"] = False
        self.assertEqual(statuses(b)["S3-01"], "fail")

    def test_sse_s3_passes_encryption_fails_kms(self):
        b = copy.deepcopy(GOOD)
        b["encryption"] = {"enabled": True, "type": "SSE-S3"}
        s = statuses(b)
        self.assertEqual(s["S3-04"], "pass")
        self.assertEqual(s["S3-05"], "fail")

    def test_kms_check_na_when_unencrypted(self):
        self.assertEqual(statuses(BAD)["S3-05"], "na")

    def test_mfa_delete_na_without_versioning(self):
        self.assertEqual(statuses(BAD)["S3-07"], "na")

    def test_mfa_delete_unknown_is_na(self):
        b = copy.deepcopy(GOOD)
        b["mfa_delete"] = None
        self.assertEqual(statuses(b)["S3-07"], "na")

    def test_every_finding_has_remediation(self):
        for f in auditor.audit_bucket(BAD)["findings"]:
            self.assertTrue(f["remediation"])
            self.assertTrue(f["why_it_matters"])
            self.assertIn(f["severity"], auditor.SEVERITY_WEIGHT)

    def test_ten_checks_defined(self):
        self.assertEqual(len(auditor.CHECKS), 10)


class TestPolicyParsing(unittest.TestCase):
    def test_public_principal_star(self):
        pol = {"Statement": [{"Effect": "Allow", "Principal": "*",
                              "Action": "s3:GetObject"}]}
        self.assertTrue(auditor.policy_is_public(pol))

    def test_public_aws_star(self):
        pol = {"Statement": [{"Effect": "Allow",
                              "Principal": {"AWS": "*"}}]}
        self.assertTrue(auditor.policy_is_public(pol))

    def test_conditioned_public_not_flagged(self):
        pol = {"Statement": [{"Effect": "Allow", "Principal": "*",
                              "Condition": {"StringEquals":
                                            {"aws:SourceVpce": "vpce-x"}}}]}
        self.assertFalse(auditor.policy_is_public(pol))

    def test_deny_statement_not_public(self):
        pol = {"Statement": [{"Effect": "Deny", "Principal": "*"}]}
        self.assertFalse(auditor.policy_is_public(pol))

    def test_no_policy_is_none(self):
        self.assertIsNone(auditor.policy_is_public(None))
        self.assertIsNone(auditor.policy_is_tls_only(None))

    def test_tls_only_detected(self):
        pol = {"Statement": [{"Effect": "Deny", "Principal": "*",
                              "Condition": {"Bool":
                                            {"aws:SecureTransport": "false"}}}]}
        self.assertTrue(auditor.policy_is_tls_only(pol))

    def test_tls_only_absent(self):
        pol = {"Statement": [{"Effect": "Allow",
                              "Principal": {"AWS": "arn:aws:iam::1:user/x"}}]}
        self.assertFalse(auditor.policy_is_tls_only(pol))

    def test_single_statement_dict(self):
        pol = {"Statement": {"Effect": "Allow", "Principal": "*"}}
        self.assertTrue(auditor.policy_is_public(pol))


class TestAclParsing(unittest.TestCase):
    def test_allusers_grant_public(self):
        grants = [{"Grantee": {"URI": auditor.PUBLIC_ACL_GROUPS[0]}}]
        self.assertTrue(auditor.acl_is_public(grants))

    def test_authenticated_users_public(self):
        grants = [{"Grantee": {"URI": auditor.PUBLIC_ACL_GROUPS[1]}}]
        self.assertTrue(auditor.acl_is_public(grants))

    def test_owner_only_private(self):
        grants = [{"Grantee": {"Type": "CanonicalUser", "ID": "abc"}}]
        self.assertFalse(auditor.acl_is_public(grants))

    def test_none_grants_unknown(self):
        self.assertIsNone(auditor.acl_is_public(None))


class TestAuditAndReports(unittest.TestCase):
    def setUp(self):
        self.report = auditor.audit(
            {"meta": {"simulated": True}, "buckets": [GOOD, BAD]})

    def test_report_shape(self):
        self.assertEqual(self.report["buckets_audited"], 2)
        self.assertTrue(self.report["simulated"])
        self.assertEqual(self.report["passed"] + self.report["failed"],
                         self.report["checks_run"])

    def test_score_between_bucket_scores(self):
        self.assertGreater(self.report["score"], 13)
        self.assertLess(self.report["score"], 100)

    def test_worst_bucket_listed_first(self):
        self.assertEqual(self.report["worst_buckets"][0]["name"], "sim-bad")

    def test_markdown_report_content(self):
        md = auditor.render_markdown(self.report)
        for needle in ("SIMULATED", "S3-01", "Fix:", "sim-bad", "❌ FAIL"):
            self.assertIn(needle, md)

    def test_json_serialisable(self):
        json.dumps(self.report)

    def test_sample_file_audits(self):
        data = auditor.load_buckets(
            Path(auditor.__file__).with_name("sample_buckets.json"))
        report = auditor.audit(data)
        self.assertEqual(report["buckets_audited"], 8)
        self.assertTrue(report["simulated"])


class TestValidationAndGates(unittest.TestCase):
    def _write(self, obj):
        f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
        f.write(obj if isinstance(obj, str) else json.dumps(obj))
        f.close()
        return f.name

    def test_secret_in_input_refused(self):
        path = self._write('{"buckets":[{"name":"' + "AKIA" + "X" * 16 + '"}]}')
        with self.assertRaises(auditor.ConfigError):
            auditor.load_buckets(path)

    def test_invalid_json_refused(self):
        with self.assertRaises(auditor.ConfigError):
            auditor.load_buckets(self._write("{not json"))

    def test_empty_buckets_refused(self):
        with self.assertRaises(auditor.ConfigError):
            auditor.validate({"buckets": []})

    def test_duplicate_names_refused(self):
        with self.assertRaises(auditor.ConfigError):
            auditor.validate({"buckets": [GOOD, GOOD]})

    def test_missing_name_refused(self):
        with self.assertRaises(auditor.ConfigError):
            auditor.validate({"buckets": [{"region": "x"}]})

    def test_strict_gate(self):
        report = auditor.audit({"buckets": [GOOD, BAD]})
        self.assertTrue(auditor.gate_failed(report, True, None, None))
        good_only = auditor.audit({"buckets": [GOOD]})
        self.assertFalse(auditor.gate_failed(good_only, True, None, None))

    def test_fail_on_severity_gate(self):
        b = copy.deepcopy(GOOD)
        b["lifecycle"] = False  # low only
        report = auditor.audit({"buckets": [b]})
        self.assertFalse(auditor.gate_failed(report, False, "critical", None))
        self.assertTrue(auditor.gate_failed(report, False, "low", None))

    def test_min_score_gate(self):
        report = auditor.audit({"buckets": [BAD]})
        self.assertTrue(auditor.gate_failed(report, False, None, 90))
        self.assertFalse(auditor.gate_failed(report, False, None, 0))

    def test_cli_exit_codes(self):
        good = self._write({"buckets": [GOOD]})
        bad = self._write({"buckets": [BAD]})
        self.assertEqual(auditor.main(["--input", good, "--strict"]), 0)
        self.assertEqual(auditor.main(["--input", bad, "--strict"]), 1)
        self.assertEqual(auditor.main(["--input", "/nope.json"]), 2)

    def test_live_without_boto3_is_clean_error(self):
        if "boto3" in sys.modules:
            self.skipTest("boto3 installed in this env")
        try:
            import boto3  # noqa: F401
            self.skipTest("boto3 installed in this env")
        except ImportError:
            with self.assertRaises(auditor.ConfigError):
                auditor.fetch_live_buckets()


class TestPublicPrincipalListV11(unittest.TestCase):
    """v1.1.0: '*' hiding in a principal list next to specific ARNs."""

    def test_star_mixed_into_principal_list_is_public(self):
        pol = {"Statement": [{"Effect": "Allow",
                              "Principal": {"AWS": [
                                  "arn:aws:iam::REDACTED:user/sim-user",
                                  "*"]},
                              "Action": "s3:GetObject"}]}
        self.assertTrue(auditor.policy_is_public(pol))

    def test_specific_principal_list_is_not_public(self):
        pol = {"Statement": [{"Effect": "Allow",
                              "Principal": {"AWS": [
                                  "arn:aws:iam::REDACTED:user/sim-user",
                                  "arn:aws:iam::REDACTED:role/sim-role"]},
                              "Action": "s3:GetObject"}]}
        self.assertFalse(auditor.policy_is_public(pol))

    def test_conditioned_mixed_list_still_not_flagged(self):
        pol = {"Statement": [{"Effect": "Allow",
                              "Principal": {"AWS": ["*", "sim-user"]},
                              "Action": "s3:GetObject",
                              "Condition": {"StringEquals": {
                                  "aws:PrincipalOrgID": "o-simulated"}}}]}
        self.assertFalse(auditor.policy_is_public(pol))

    def test_mixed_list_fails_s3_02_check(self):
        b = copy.deepcopy(GOOD)
        b["policy"] = {"Statement": [{"Effect": "Allow",
                                      "Principal": {"AWS": ["sim", "*"]},
                                      "Action": "s3:GetObject"}]}
        self.assertEqual(statuses(b)["S3-02"], "fail")



class TestSecureTransportIsNotPrivateV12(unittest.TestCase):
    """v1.2.0: Principal:* + SecureTransport-only condition is still public."""

    def pol(self, condition):
        return {"Statement": [{"Effect": "Allow", "Principal": "*",
                               "Action": "s3:GetObject",
                               "Condition": condition}]}

    def test_secure_transport_only_is_public(self):
        pol = self.pol({"Bool": {"aws:SecureTransport": "true"}})
        self.assertTrue(auditor.policy_is_public(pol))

    def test_org_condition_is_not_public(self):
        pol = self.pol({"StringEquals": {"aws:PrincipalOrgID": "o-simulated"}})
        self.assertFalse(auditor.policy_is_public(pol))

    def test_source_ip_condition_is_not_public(self):
        pol = self.pol({"IpAddress": {"aws:SourceIp": "203.0.113.0/24"}})
        self.assertFalse(auditor.policy_is_public(pol))

    def test_mixed_transport_and_org_is_not_public(self):
        pol = self.pol({"Bool": {"aws:SecureTransport": "true"},
                        "StringEquals": {"aws:PrincipalOrgID": "o-simulated"}})
        self.assertFalse(auditor.policy_is_public(pol))

    def test_secure_transport_only_fails_s3_02_check(self):
        b = copy.deepcopy(GOOD)
        b["policy"] = self.pol({"Bool": {"aws:SecureTransport": "true"}})
        self.assertEqual(statuses(b)["S3-02"], "fail")


class TestRiskTierV13(unittest.TestCase):
    """v1.3.0: per-bucket risk tier + summary counts."""

    def test_good_bucket_is_low_and_bad_is_critical(self):
        self.assertEqual(auditor.audit_bucket(GOOD)["risk_tier"], "low")
        self.assertEqual(auditor.audit_bucket(BAD)["risk_tier"], "critical")

    def test_single_critical_failure_is_critical_despite_high_score(self):
        b = copy.deepcopy(GOOD)
        b["policy_public"] = True  # S3-02 critical, everything else passes
        result = auditor.audit_bucket(b)
        self.assertGreater(result["score"], 70)
        self.assertEqual(result["risk_tier"], "critical")

    def test_high_only_failure_is_high_and_medium_only_is_medium(self):
        b = copy.deepcopy(GOOD)
        b["versioning"] = False  # S3-06 high
        self.assertEqual(auditor.audit_bucket(b)["risk_tier"], "high")
        b = copy.deepcopy(GOOD)
        b["logging"] = False  # S3-08 medium
        self.assertEqual(auditor.audit_bucket(b)["risk_tier"], "medium")

    def test_summary_counts_and_markdown(self):
        report = auditor.audit({"buckets": [GOOD, BAD]})
        self.assertEqual(report["buckets_by_risk_tier"]["low"], 1)
        self.assertEqual(report["buckets_by_risk_tier"]["critical"], 1)
        self.assertEqual(report["worst_buckets"][0]["risk_tier"], "critical")
        md = auditor.render_markdown(report)
        self.assertIn("## Risk tiers (buckets)", md)
        self.assertIn("risk tier: critical", md)



class TestRemediationStepsV14(unittest.TestCase):
    """v1.4.0: example fix step per failed check in report output."""

    def test_every_check_has_an_example_step(self):
        self.assertEqual(set(auditor.REMEDIATION_STEPS),
                         {c[0] for c in auditor.CHECKS})
        for step in auditor.REMEDIATION_STEPS.values():
            self.assertTrue(step.strip())

    def test_failed_finding_step_names_the_bucket(self):
        findings = {f["check_id"]: f
                    for f in auditor.audit_bucket(BAD)["findings"]}
        self.assertIn("put-public-access-block", findings["S3-01"]["example_fix"])
        self.assertIn("sim-bad", findings["S3-01"]["example_fix"])
        self.assertIn("put-bucket-versioning", findings["S3-06"]["example_fix"])

    def test_passing_and_na_findings_have_no_step(self):
        for f in auditor.audit_bucket(GOOD)["findings"]:
            self.assertEqual(f["example_fix"], "")
        na = {f["check_id"]: f for f in auditor.audit_bucket(BAD)["findings"]}
        self.assertEqual(na["S3-05"]["example_fix"], "")  # N/A, not failed

    def test_markdown_shows_step_with_simulated_warning(self):
        report = auditor.audit({"buckets": [BAD]})
        md = auditor.render_markdown(report)
        self.assertIn("Example fix", md)
        self.assertIn("simulated example", md)
        self.assertIn("put-public-access-block", md)
        # No real credential/account material in any example step.
        for step in auditor.REMEDIATION_STEPS.values():
            self.assertNotIn("AKIA", step)

class TestCommonFailuresV15(unittest.TestCase):
    """v1.5.0: checks failing across the most buckets, names included."""

    def test_most_widespread_failure_first_with_bucket_names(self):
        no_log = copy.deepcopy(GOOD)
        no_log["name"] = "sim-no-logging"
        no_log["logging"] = False  # S3-08, also failing on BAD
        report = auditor.audit({"buckets": [BAD, no_log]})
        top = report["common_failures"][0]
        self.assertEqual(top["check_id"], "S3-08")
        self.assertEqual(top["buckets_affected"], 2)
        self.assertEqual(top["bucket_names"], ["sim-bad", "sim-no-logging"])

    def test_ties_break_by_severity_then_check_id(self):
        common = auditor.audit({"buckets": [GOOD, BAD]})["common_failures"]
        self.assertTrue(all(e["buckets_affected"] == 1 for e in common))
        self.assertEqual([e["check_id"] for e in common[:2]],
                         ["S3-01", "S3-02"])  # the two criticals first

    def test_no_failures_gives_empty_list(self):
        report = auditor.audit({"buckets": [GOOD]})
        self.assertEqual(report["common_failures"], [])
        self.assertEqual(auditor.common_failures([]), [])

    def test_markdown_section_and_score_unchanged(self):
        report = auditor.audit({"buckets": [GOOD, BAD]})
        self.assertEqual(report["common_failures"],
                         auditor.common_failures(report["buckets"]))
        md = auditor.render_markdown(report)
        self.assertIn("## 🔁 Most common failures (across buckets)", md)
        self.assertIn("S3-01", md)
        self.assertIn("sim-bad", md)



class TestBucketsByRegionV16(unittest.TestCase):
    """v1.6.0: buckets grouped by region, weakest region first."""

    def test_weakest_region_first_with_worst_bucket(self):
        report = auditor.audit({"buckets": [GOOD, BAD]})
        regions = report["buckets_by_region"]
        self.assertEqual([r["region"] for r in regions],
                         ["us-east-1", "ap-south-1"])  # BAD, then GOOD
        self.assertEqual(regions[0]["worst_bucket"], "sim-bad")
        self.assertEqual(regions[0]["critical_buckets"], 1)
        self.assertEqual(regions[1]["average_score"], 100)
        self.assertEqual(regions[1]["failed_checks"], 0)

    def test_same_region_averages_and_counts_add_up(self):
        extra = copy.deepcopy(GOOD)
        extra["name"] = "sim-good-2"
        extra["logging"] = False  # one failure, same region as GOOD
        report = auditor.audit({"buckets": [GOOD, extra, BAD]})
        regions = {r["region"]: r for r in report["buckets_by_region"]}
        self.assertEqual(regions["ap-south-1"]["buckets"], 2)
        self.assertEqual(regions["ap-south-1"]["failed_checks"], 1)
        self.assertEqual(sum(r["buckets"] for r in regions.values()),
                         report["buckets_audited"])
        self.assertLess(regions["ap-south-1"]["average_score"], 100)

    def test_empty_and_missing_region(self):
        self.assertEqual(auditor.buckets_by_region([]), [])
        summary = auditor.buckets_by_region(
            [{"name": "sim-x", "score": 50, "failed": 2,
              "risk_tier": "high"}])
        self.assertEqual(summary[0]["region"], "unknown")

    def test_markdown_section_and_score_unchanged(self):
        report = auditor.audit({"buckets": [GOOD, BAD]})
        md = auditor.render_markdown(report)
        self.assertIn("## 🌍 Buckets by region (weakest region first)", md)
        self.assertIn("| us-east-1 | 1 |", md)
        self.assertIn("sim-bad", md)



class TestScoreBandSummaryV17(unittest.TestCase):
    """v1.7.0: buckets grouped into fixed score bands."""

    def test_bands_counts_shares_and_names_best_first(self):
        buckets = [{"name": "sim-a", "score": 100},
                   {"name": "sim-b", "score": 90},
                   {"name": "sim-c", "score": 80},
                   {"name": "sim-d", "score": 13}]
        bands = auditor.score_band_summary(buckets)
        self.assertEqual([b["band"] for b in bands],
                         ["90-100", "75-89", "50-74", "0-49"])
        self.assertEqual([b["count"] for b in bands], [2, 1, 0, 1])
        self.assertEqual([b["share_percent"] for b in bands],
                         [50, 25, 0, 25])
        self.assertEqual(bands[0]["bucket_names"], ["sim-a", "sim-b"])
        self.assertEqual(bands[2]["bucket_names"], [])

    def test_empty_gives_all_four_zero_bands(self):
        bands = auditor.score_band_summary([])
        self.assertEqual(len(bands), 4)
        self.assertTrue(all(b["count"] == 0 and b["share_percent"] == 0
                            and b["bucket_names"] == [] for b in bands))

    def test_band_boundaries(self):
        buckets = [{"name": f"sim-{s}", "score": s}
                   for s in (100, 90, 89, 75, 74, 50, 49, 0)]
        bands = auditor.score_band_summary(buckets)
        self.assertEqual([b["count"] for b in bands], [2, 2, 2, 2])
        self.assertEqual(sum(b["count"] for b in bands), len(buckets))

    def test_report_integration_markdown_and_score_unchanged(self):
        report = auditor.audit({"buckets": [GOOD, BAD]})
        self.assertEqual(report["version"], "1.11.0")
        bands = report["score_band_summary"]
        self.assertEqual(bands[0]["bucket_names"], ["sim-good"])
        self.assertEqual(bands[-1]["bucket_names"], ["sim-bad"])
        self.assertEqual(sum(b["count"] for b in bands),
                         report["buckets_audited"])
        md = auditor.render_markdown(report)
        self.assertIn("## 📊 Score bands (best band first)", md)
        self.assertIn("| 90-100 | 1 | 50% | sim-good |", md)

class TestCheckPassRatesV18(unittest.TestCase):
    """v1.8.0: per-check pass rate across buckets, weakest check first."""

    def test_good_and_bad_buckets(self):
        rates = auditor.audit({"buckets": [GOOD, BAD]})["check_pass_rates"]
        self.assertEqual(len(rates), len(auditor.CHECKS))
        by_id = {r["check_id"]: r for r in rates}
        # S3-01: good passes, bad fails -> 50% of 2 applicable.
        self.assertEqual((by_id["S3-01"]["passed"], by_id["S3-01"]["failed"],
                          by_id["S3-01"]["applicable"],
                          by_id["S3-01"]["pass_rate_percent"]), (1, 1, 2, 50))
        # Weakest first: every rate is non-decreasing down the list.
        percents = [r["pass_rate_percent"] for r in rates]
        self.assertEqual(percents, sorted(percents))

    def test_na_never_counts_against_a_check(self):
        # BAD has versioning off, so MFA Delete (S3-07) is N/A there;
        # only GOOD applies and it passes -> 100%, not 50%.
        rates = auditor.check_pass_rates(
            [auditor.audit_bucket(GOOD), auditor.audit_bucket(BAD)])
        s307 = next(r for r in rates if r["check_id"] == "S3-07")
        self.assertEqual((s307["passed"], s307["not_applicable"],
                          s307["applicable"], s307["pass_rate_percent"]),
                         (1, 1, 1, 100))

    def test_empty_and_all_na(self):
        self.assertEqual(auditor.check_pass_rates([]), [])
        rates = auditor.check_pass_rates([{"name": "sim-x", "findings": [
            {"check_id": "S3-07", "severity": "medium",
             "title": "MFA Delete", "status": "na"}]}])
        self.assertEqual(rates[0]["applicable"], 0)
        self.assertEqual(rates[0]["pass_rate_percent"], 100)

    def test_report_integration_markdown_and_score_unchanged(self):
        report = auditor.audit({"buckets": [GOOD, BAD]})
        self.assertEqual(report["version"], "1.11.0")
        self.assertEqual(
            sum(r["passed"] + r["failed"]
                for r in report["check_pass_rates"]),
            report["checks_run"])
        md = auditor.render_markdown(report)
        self.assertIn("## ✅ Check pass rates (weakest check first)", md)
        self.assertIn("S3-01 Block Public Access fully enabled", md)


class TestBucketFixPriorityV19(unittest.TestCase):
    """v1.9.0: buckets ranked as a fix-first queue by failed weight."""

    def test_only_failing_buckets_and_top_check(self):
        priority = auditor.audit(
            {"buckets": [GOOD, BAD]})["bucket_fix_priority"]
        self.assertEqual([e["name"] for e in priority], ["sim-bad"])
        entry = priority[0]
        self.assertEqual(entry["share_percent"], 100)
        self.assertEqual(entry["highest_failed_severity"], "critical")
        # Heaviest failed check first; S3-01/S3-02 tie at critical,
        # lowest check id wins.
        self.assertEqual(entry["top_failed_check"], "S3-01")
        self.assertGreater(entry["failed_weight"], 0)

    def test_heavy_bucket_outranks_many_light_failures(self):
        def bucket(name, score, severities):
            return {"name": name, "region": "sim-region", "score": score,
                    "risk_tier": "medium",
                    "findings": [{"check_id": f"S3-{i:02d}",
                                  "severity": sev, "title": "t",
                                  "status": "fail"}
                                 for i, sev in enumerate(severities, 1)]}
        priority = auditor.bucket_fix_priority([
            bucket("sim-light", 80, ["low", "low", "low"]),   # weight 6
            bucket("sim-heavy", 90, ["critical"]),            # weight 10
        ])
        # Failed weight beats score: the 90/100 bucket is fixed first.
        self.assertEqual([e["name"] for e in priority],
                         ["sim-heavy", "sim-light"])
        self.assertEqual([e["share_percent"] for e in priority], [62, 38])

    def test_empty_and_nothing_failed(self):
        self.assertEqual(auditor.bucket_fix_priority([]), [])
        self.assertEqual(auditor.bucket_fix_priority(
            [auditor.audit_bucket(GOOD)]), [])

    def test_report_integration_markdown_and_score_unchanged(self):
        report = auditor.audit({"buckets": [GOOD, BAD]})
        self.assertEqual(report["version"], "1.11.0")
        self.assertEqual(
            sum(e["failed"] for e in report["bucket_fix_priority"]),
            report["failed"])
        md = auditor.render_markdown(report)
        self.assertIn(
            "## 🧯 Bucket fix priority (biggest failed weight first)", md)
        self.assertIn("| sim-bad |", md)
        self.assertIn("100%", md)


class TestFailedWeightBySeverityV110(unittest.TestCase):
    """v1.10.0: failed weight/share per severity, biggest share first."""

    def test_biggest_share_first_and_buckets_affected(self):
        def bucket(name, severities):
            return {"name": name, "findings": [
                {"check_id": f"S3-{i:02d}", "severity": sev,
                 "title": "t", "status": "fail"}
                for i, sev in enumerate(severities, 1)]}
        entries = auditor.failed_weight_by_severity([
            bucket("sim-a", ["critical", "medium", "medium"]),
            bucket("sim-b", ["medium", "low"]),
        ])
        # Weights: critical 10, medium 3x4=12, low 2 -> total 24.
        self.assertEqual(
            [(e["severity"], e["failed"], e["failed_weight"],
              e["share_percent"], e["buckets_affected"])
             for e in entries],
            [("medium", 3, 12, 50, 2), ("critical", 1, 10, 42, 1),
             ("low", 1, 2, 8, 1), ("high", 0, 0, 0, 0)])

    def test_empty_and_nothing_failed_all_zero(self):
        for buckets in ([], [auditor.audit_bucket(GOOD)]):
            entries = auditor.failed_weight_by_severity(buckets)
            self.assertEqual(len(entries), 4)  # all severities present
            self.assertTrue(all(e["share_percent"] == 0
                                and e["failed_weight"] == 0
                                for e in entries))

    def test_report_integration_markdown_and_score_unchanged(self):
        report = auditor.audit({"buckets": [GOOD, BAD]})
        self.assertEqual(report["version"], "1.11.0")
        entries = report["failed_weight_by_severity"]
        self.assertEqual(sum(e["failed"] for e in entries),
                         report["failed"])
        # BAD's 3 high failures (weight 21) outweigh its 2 critical
        # ones (weight 20) — share, not severity rank, decides.
        self.assertEqual((entries[0]["severity"],
                          entries[0]["failed_weight"]), ("high", 21))
        md = auditor.render_markdown(report)
        self.assertIn(
            "## ⚖️ Failed weight by severity (biggest share first)", md)
        self.assertIn("| critical |", md)



class TestUnknownCheckSummaryV111(unittest.TestCase):
    """v1.11.0: N/A (unknown) checks per check, most unknown first."""

    def test_most_unknown_first_with_share_and_names(self):
        def bucket(name, na_checks):
            return {"name": name, "findings": [
                {"check_id": cid, "severity": sev, "title": "t",
                 "status": "na" if cid in na_checks else "pass"}
                for cid, sev in (("S3-05", "medium"), ("S3-07", "medium"),
                                 ("S3-01", "critical"))]}
        entries = auditor.unknown_check_summary([
            bucket("sim-a", {"S3-05", "S3-07"}),
            bucket("sim-b", {"S3-07"}),
            bucket("sim-c", {"S3-07"}),
            bucket("sim-d", set()),
        ])
        # S3-07 unknown on 3/4 buckets (75%), S3-05 on 1/4 (25%);
        # S3-01 was evaluated everywhere, so it does not appear.
        self.assertEqual(
            [(e["check_id"], e["unknown"], e["buckets_total"],
              e["unknown_share_percent"], e["bucket_names"])
             for e in entries],
            [("S3-07", 3, 4, 75, ["sim-a", "sim-b", "sim-c"]),
             ("S3-05", 1, 4, 25, ["sim-a"])])

    def test_empty_and_nothing_unknown(self):
        self.assertEqual(auditor.unknown_check_summary([]), [])
        self.assertEqual(auditor.unknown_check_summary(
            [auditor.audit_bucket(GOOD)]), [])

    def test_report_integration_markdown_and_score_unchanged(self):
        report = auditor.audit({"buckets": [GOOD, BAD]})
        self.assertEqual(report["version"], "1.11.0")
        entries = report["unknown_check_summary"]
        # BAD has no versioning (S3-07 N/A) and no encryption
        # (S3-05 N/A); tie on count breaks by check id.
        self.assertEqual(
            [(e["check_id"], e["unknown"], e["unknown_share_percent"])
             for e in entries],
            [("S3-05", 1, 50), ("S3-07", 1, 50)])
        md = auditor.render_markdown(report)
        self.assertIn(
            "## ❓ Unknown checks (N/A blind spots, most unknown first)",
            md)
        self.assertIn("| S3-07", md)

if __name__ == "__main__":
    unittest.main()
