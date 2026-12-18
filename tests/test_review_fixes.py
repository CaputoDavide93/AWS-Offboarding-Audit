"""Regression tests for the December 2026 review: each one fails without its fix."""

import csv
import json
import os
import stat
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import MagicMock, patch

from botocore.exceptions import ClientError

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import aws_offboarding_audit as collector
from audit_analyst import _redact
from audit_intel import detect_content, detect_sequences
from aws_audit_report import enrich
from aws_cloudtrail_lake import (
    build_query,
    execute_query,
    keep_source_row,
    lake_cells_to_dict,
    normalize_lake_row,
)
from aws_current_state import reconcile_event

START = datetime(2026, 8, 1, tzinfo=timezone.utc)
END = datetime(2026, 8, 31, tzinfo=timezone.utc)

# The shape GetQueryResults returns: a list of rows, each a list of single-key maps.
LAKE_ROW = [
    {"eventTime": "2026-08-10 09:30:00.000"},
    {"eventID": "evt-1"},
    {"eventSource": "iam.amazonaws.com"},
    {"eventName": "CreateUser"},
    {"awsRegion": "us-east-1"},
    {"recipientAccountId": "111122223333"},
    {"userIdentity": json.dumps({
        "type": "IAMUser", "userName": "leaver@example.com",
        "arn": "arn:aws:iam::111122223333:user/leaver@example.com",
    })},
    {"sourceIPAddress": "192.0.2.10"},
    {"userAgent": "aws-cli"},
    {"errorCode": ""},
    {"resources": "[]"},
    {"requestParameters": "{\"userName\":\"x\"}"},
    {"eventCategory": "Management"},
    {"readOnly": "false"},
]


class LakeShapeTests(unittest.TestCase):
    def test_real_get_query_results_row_parses(self):
        row = lake_cells_to_dict(LAKE_ROW)
        self.assertEqual(row["eventName"], "CreateUser")
        self.assertEqual(row["recipientAccountId"], "111122223333")

    def test_legacy_field_value_cells_still_parse(self):
        self.assertEqual(lake_cells_to_dict([{"Field": "eventName", "Value": "X"}]),
                         {"eventName": "X"})

    def test_paginated_query_yields_events(self):
        client = MagicMock()
        client.start_query.return_value = {"QueryId": "q1"}
        client.get_query_results.side_effect = [
            {"QueryStatus": "FINISHED", "QueryResultRows": [LAKE_ROW], "NextToken": "t"},
            {"QueryStatus": "FINISHED", "QueryResultRows": [LAKE_ROW]},
        ]
        with patch("aws_cloudtrail_lake.boto3.client", return_value=client):
            _, rows = execute_query("SELECT 1", "eu-west-1")
        self.assertEqual(len(rows), 2)
        event = normalize_lake_row(rows[0], ["leaver@example.com"], False, 32768)
        self.assertIsNotNone(event)
        self.assertEqual(event["event_name"], "CreateUser")


class LakeFilterTests(unittest.TestCase):
    def source(self, **over):
        row = lake_cells_to_dict(LAKE_ROW)
        row.update(over)
        return row

    def test_window_is_enforced_on_import(self):
        self.assertTrue(keep_source_row(self.source(), START, END, False, "management"))
        old = self.source(eventTime="2020-01-01 00:00:00.000")
        self.assertFalse(keep_source_row(old, START, END, False, "management"))

    def test_reads_dropped_unless_requested(self):
        read = self.source(readOnly="true")
        self.assertFalse(keep_source_row(read, START, END, False, "management"))
        self.assertTrue(keep_source_row(read, START, END, True, "management"))

    def test_management_scope_drops_data_events(self):
        data = self.source(eventCategory="Data")
        self.assertFalse(keep_source_row(data, START, END, False, "management"))
        self.assertTrue(keep_source_row(data, START, END, False, "management-and-data"))

    def test_scope_reaches_the_sql(self):
        sql = build_query("abcd-1234", START, END, ["x"], False, "management")
        self.assertIn("eventCategory = 'Management'", sql)
        sql = build_query("abcd-1234", START, END, ["x"], False)
        self.assertNotIn("eventCategory =", sql)


class CurrentStateTests(unittest.TestCase):
    def test_ipv6_open_security_group_is_still_active(self):
        ec2 = MagicMock()
        ec2.describe_security_groups.return_value = {"SecurityGroups": [{
            "IpPermissions": [{"IpRanges": [], "Ipv6Ranges": [{"CidrIpv6": "::/0"}]}],
        }]}
        clients = {("ec2", "eu-west-1"): ec2, "credentials": {}}
        row = {"target_type": "security-group", "target_id": "sg-1",
               "event_name": "AuthorizeSecurityGroupIngress", "region": "eu-west-1"}
        result = reconcile_event(row, clients)
        self.assertEqual(result["status"], "active")


class DiscoveryTests(unittest.TestCase):
    def sso(self, roles_by_account):
        sso = MagicMock()
        accounts = [{"accountId": a, "accountName": a} for a in roles_by_account]

        def paginator(name):
            pag = MagicMock()
            if name == "list_accounts":
                pag.paginate.return_value = [{"accountList": accounts}]
            else:
                def paginate(accessToken, accountId):
                    roles = roles_by_account[accountId]
                    if isinstance(roles, Exception):
                        raise roles
                    return [{"roleList": [{"roleName": r} for r in roles]}]
                pag.paginate.side_effect = paginate
            return pag
        sso.get_paginator.side_effect = paginator
        return sso

    def test_fallback_needs_the_flag(self):
        sso = self.sso({"111111111111": ["Billing"], "222222222222": ["SecurityAudit"]})
        with patch.object(collector.boto3, "client", return_value=sso):
            failures: list = []
            found = collector.discover_accounts("t", "eu-west-1", ["SecurityAudit"], failures)
            self.assertEqual([a["accountId"] for a in found], ["222222222222"])
            self.assertEqual(failures[0]["account_id"], "111111111111")
            self.assertEqual(failures[0]["error_code"], "NoPreferredRole")
            found = collector.discover_accounts(
                "t", "eu-west-1", ["SecurityAudit"], [], allow_fallback_role=True)
            self.assertEqual({a["accountId"]: a["roleName"] for a in found},
                             {"111111111111": "Billing", "222222222222": "SecurityAudit"})

    def test_fallback_skips_admin_even_when_it_sorts_first(self):
        roles = ["AdministratorAccess", "AdministratorAccess-Amplify", "PowerUserAccess", "Billing", "ViewOnly"]
        self.assertEqual(collector.fallback_role(roles), "Billing")
        self.assertIsNone(collector.fallback_role(["AdministratorAccess", "IAMFullAccess"]))
        self.assertFalse(collector.is_privileged_role("AdministratorAccessory"))
        sso = self.sso({"111111111111": roles, "222222222222": ["AdministratorAccess"]})
        with patch.object(collector.boto3, "client", return_value=sso):
            failures: list = []
            found = collector.discover_accounts(
                "t", "eu-west-1", ["SecurityAudit"], failures, allow_fallback_role=True)
        self.assertEqual([(a["accountId"], a["roleName"]) for a in found], [("111111111111", "Billing")])
        self.assertEqual(failures[0]["account_id"], "222222222222")
        self.assertIn("never picks", failures[0]["error_message"])

    def test_default_role_preference_has_no_admin_and_admin_needs_opt_in(self):
        defaults = collector.build_parser().parse_args(["--user", "leaver@example.com"]).role_preference
        self.assertEqual(defaults, collector.DEFAULT_ROLE_PREFERENCE)
        self.assertFalse([r for r in defaults if "admin" in r.lower()])
        sso = self.sso({"111111111111": ["AdministratorAccess"]})
        with patch.object(collector.boto3, "client", return_value=sso):
            failures: list = []
            self.assertEqual(collector.discover_accounts("t", "eu-west-1", defaults, failures), [])
            self.assertEqual(failures[0]["error_code"], "NoPreferredRole")
            self.assertEqual(collector.discover_accounts(
                "t", "eu-west-1", defaults, [], allow_fallback_role=True), [])
            found = collector.discover_accounts(
                "t", "eu-west-1", [*defaults, "AdministratorAccess"], [])
            self.assertEqual(found[0]["roleName"], "AdministratorAccess")

    def test_role_listing_failure_is_reported(self):
        err = ClientError({"Error": {"Code": "AccessDenied", "Message": "no"}}, "ListAccountRoles")
        sso = self.sso({"111111111111": err})
        failures: list = []
        with patch.object(collector.boto3, "client", return_value=sso):
            self.assertEqual(collector.discover_accounts("t", "eu-west-1", ["X"], failures), [])
        self.assertEqual(failures[0]["phase"], "role_discovery")

    def test_all_regions_never_narrows_silently(self):
        ec2 = MagicMock()
        ec2.describe_regions.side_effect = ClientError(
            {"Error": {"Code": "UnauthorizedOperation", "Message": "no"}}, "DescribeRegions")
        with patch.object(collector.boto3, "client", return_value=ec2):
            with self.assertRaises(ClientError):
                collector.regions_for({}, True, None)


class MainCoverageTests(unittest.TestCase):
    """Drive main() with mocked AWS to check what the manifest says."""

    def run_main(self, tmp, extra=None, failures=(), accounts=None, resume_args=()):
        accounts = accounts if accounts is not None else [
            {"accountId": "111122223333", "accountName": "prod", "roleName": "SecurityAudit"}]

        def fake_discover(token, region, pref, fails, allow_fallback_role=False):
            fails.extend(failures)
            return list(accounts)

        def fake_sweep(token, region, account, start, end, needles, args, checkpoint=None):
            unit = {"account_id": account["accountId"], "account_name": account["accountName"],
                    "role_name": "SecurityAudit", "region": "eu-west-1", "status": "success",
                    "event_count": 0}
            result = {"rows": [], "unit": unit}
            if checkpoint:
                checkpoint.record(result)
            return {"rows": [], "units": [unit]}

        out = os.path.join(tmp, "audit")
        argv = ["--user", "leaver@example.com", "--sso-session", "s", "--out", out,
                *(extra or []), *resume_args]
        with patch.object(collector, "load_sso_token", return_value=("tok", "eu-west-1")), \
                patch.object(collector, "discover_accounts", side_effect=fake_discover), \
                patch.object(collector, "sweep_account", side_effect=fake_sweep):
            code = collector.main(argv)
        self.assertEqual(code, 0)
        return out, json.loads(Path(out + ".manifest.json").read_text())

    def test_uncovered_account_makes_the_run_partial(self):
        failure = {"account_id": "999900001111", "account_name": "locked", "phase": "role_selection",
                   "error_code": "NoPreferredRole", "error_message": "none"}
        with tempfile.TemporaryDirectory() as tmp:
            _, manifest = self.run_main(tmp, failures=[failure])
        self.assertEqual(manifest["status"], "partial")
        self.assertEqual(manifest["uncovered_accounts"], ["999900001111"])
        self.assertEqual(manifest["failed_units"], 1)
        self.assertEqual(manifest["requested_units"], 2)

    def test_requested_but_unreachable_account_is_reported(self):
        with tempfile.TemporaryDirectory() as tmp:
            _, manifest = self.run_main(tmp, extra=["--accounts", "111122223333", "555566667777"])
        self.assertEqual(manifest["status"], "partial")
        self.assertEqual(manifest["uncovered_accounts"], ["555566667777"])

    def test_clean_run_is_complete(self):
        with tempfile.TemporaryDirectory() as tmp:
            _, manifest = self.run_main(tmp)
        self.assertEqual(manifest["status"], "complete")
        self.assertEqual(manifest["uncovered_accounts"], [])

    def test_resume_accepts_its_own_rolling_window_checkpoint(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.run_main(tmp)
            # A second run moves "now"; without the saved window the hash differs.
            with patch.object(collector, "datetime") as fake:
                fake.now.return_value = datetime(2030, 1, 1, tzinfo=timezone.utc)
                fake.fromisoformat.side_effect = datetime.fromisoformat
                self.run_main(tmp, resume_args=["--resume"])


class OutputTests(unittest.TestCase):
    def test_csv_formula_prefixes_are_neutralised(self):
        row = {"time_utc": "2026-08-01T00:00:00+00:00", "event_name": "X",
               "user_agent": "=HYPERLINK(\"http://x\")", "resources": "+1", "error_code": "-2",
               "source_ip": "@SUM(A1)", "matched_on": "\tx", "principal_arn": "\rx",
               "request_params_original_length": 5}
        with tempfile.TemporaryDirectory() as tmp:
            out = os.path.join(tmp, "o")
            _, json_path = collector.write_outputs([dict(row)], out)
            with open(out + ".csv", newline="", encoding="utf-8") as fh:
                got = next(csv.DictReader(fh))
            saved = json.loads(Path(json_path).read_text())
        for key in ("user_agent", "resources", "error_code", "source_ip", "matched_on",
                    "principal_arn"):
            self.assertTrue(got[key].startswith("'"), key)
        self.assertEqual(saved[0]["user_agent"], row["user_agent"])  # JSON keeps the original

    @unittest.skipIf(os.name == "nt", "POSIX permissions")
    def test_evidence_files_are_owner_only_whatever_the_umask(self):
        old = os.umask(0o022)
        try:
            with tempfile.TemporaryDirectory() as tmp:
                out = os.path.join(tmp, "o")
                csv_path, json_path = collector.write_outputs([], out)
                archive = collector.create_archive([csv_path, json_path], out + ".tar.gz")
                for path in (csv_path, json_path, archive):
                    self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600, path)
        finally:
            os.umask(old)


class IntelTests(unittest.TestCase):
    def row(self, name, params, **over):
        base = {
            "event_id": name, "time_utc": "2026-08-01T10:00:00+00:00", "account_id": "111122223333",
            "account_name": "p", "region": "eu-west-1", "event_source": "s3.amazonaws.com",
            "event_name": name, "matched_on": "leaver", "principal_arn": "arn:x", "source_ip": "",
            "error_code": "", "resources": "", "request_params": json.dumps(params),
        }
        base.update(over)
        return base

    def test_deny_statement_is_not_a_public_grant(self):
        policy = {"Version": "2012-10-17", "Statement": [{
            "Effect": "Deny", "Principal": "*", "Action": "s3:*", "Resource": "*",
            "Condition": {"Bool": {"aws:SecureTransport": "false"}}}]}
        row = self.row("PutBucketPolicy", {"bucketName": "b", "policy": json.dumps(policy)})
        titles = {f["title"] for f in detect_content(row, set())}
        self.assertNotIn("Grants access to any principal", titles)
        self.assertNotIn("Policy grants all actions", titles)

    def test_allow_statement_is_still_a_public_grant(self):
        policy = {"Statement": [{"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject"}]}
        row = self.row("PutBucketPolicy", {"bucketName": "b", "policy": json.dumps(policy)})
        titles = {f["title"] for f in detect_content(row, set())}
        self.assertIn("Grants access to any principal", titles)

    def test_failed_requests_are_not_a_backdoor_sequence(self):
        rows = [
            self.row("CreateUser", {"userName": "u"}, error_code="AccessDenied",
                     event_source="iam.amazonaws.com"),
            self.row("CreateAccessKey", {"userName": "u"}, error_code="AccessDenied",
                     time_utc="2026-08-01T11:00:00+00:00", event_source="iam.amazonaws.com"),
        ]
        rows = enrich(rows, {}, timezone.utc, None, None, 8, 19, set())
        self.assertFalse(any(s["title"].startswith("IAM user created")
                             for s in detect_sequences(rows)))

    def test_successful_requests_still_are(self):
        rows = [
            self.row("CreateUser", {"userName": "u"}, event_source="iam.amazonaws.com"),
            self.row("CreateAccessKey", {"userName": "u"},
                     time_utc="2026-08-01T11:00:00+00:00", event_source="iam.amazonaws.com"),
        ]
        rows = enrich(rows, {}, timezone.utc, None, None, 8, 19, set())
        self.assertTrue(any(s["title"].startswith("IAM user created")
                            for s in detect_sequences(rows)))

    def test_ipv6_addresses_are_redacted(self):
        text = ("from 2001:db8:85a3::8a2e:370:7334 and 2001:db8::1 and ::1 "
                "at 10:30:00 arn:aws:iam::111122223333:role/x")
        out = _redact(text, "salt")
        self.assertNotIn("2001:db8", out)
        self.assertNotIn("8a2e", out)
        self.assertIn("10:30:00", out)  # a clock time is not an address
        self.assertIn("arn:aws:iam::", out)


if __name__ == "__main__":
    unittest.main()
