"""身份/账号快照确定性检测规则与固定集门禁单测。"""
from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from bench.identity_gate import run_gate
from engine import main as engine_main
from engine.connectors.identity import (
    IdentityPolicy,
    IdentitySnapshot,
    IdentityUser,
)
from engine.detect.identity import (
    IDENTITY_RULES,
    IdentityDetector,
    identity_rules_fingerprint,
)


def _snapshot(*, domain="hospital.example", users=(), policy=None,
              identity_key=None):
    data = {
        "schema_version": "1.0",
        "source": "iam-export",
        "observed_at": "2026-12-20T08:00:00Z",
        "domain": domain,
        "idp": "ldap",
        "users": [
            {"name": user.name, "role": user.role, "enabled": user.enabled,
             "mfa": user.mfa, **(
                 {"password_age_days": user.password_age_days}
                 if user.password_age_days is not None else {}), **(
                 {"last_login_days": user.last_login_days}
                 if user.last_login_days is not None else {})}
            for user in users
        ],
        "policy": policy or {},
    }
    if identity_key:
        data["identity_key"] = identity_key
    return IdentitySnapshot.from_dict(data)


def _user(name, role="user", enabled=True, mfa=True, age=None, last=None):
    return IdentityUser(name=name, role=role, enabled=enabled, mfa=mfa,
                        password_age_days=age, last_login_days=last)


class IdentityRuleTest(unittest.TestCase):
    def test_rule_table_and_fingerprint_are_stable(self):
        self.assertEqual(len(IDENTITY_RULES), 6)
        self.assertEqual(identity_rules_fingerprint(), "49cb0a912f20e6d0")
        self.assertEqual(IdentityDetector().fingerprint, "49cb0a912f20e6d0")
        self.assertEqual(IdentityDetector().count, 6)

    def test_weak_password_policy_requires_explicit_weak_length(self):
        detector = IdentityDetector()
        weak = _snapshot(users=[_user("nurse01", age=10, last=1)],
                         policy={"min_password_length": 6})
        self.assertEqual([f.rule_id for f in detector.detect([weak])],
                         ["weak_password_policy"])
        finding = detector.detect([weak])[0]
        self.assertEqual(finding.evidence, "最小口令长度 6，低于 8")
        self.assertEqual(finding.severity, "high")
        self.assertEqual(finding.verification_status, "UNCONFIRMED")
        self.assertTrue(finding.finding_id.startswith("idf-"))
        # 0 视为未导出，不猜测为弱配置
        unknown = _snapshot(users=[_user("nurse01", age=10, last=1)],
                            policy={"min_password_length": 0})
        self.assertEqual(detector.detect([unknown]), ())
        boundary = _snapshot(users=[_user("nurse01", age=10, last=1)],
                             policy={"min_password_length": 8})
        self.assertEqual(detector.detect([boundary]), ())

    def test_lockout_threshold(self):
        detector = IdentityDetector()
        snap = _snapshot(users=[_user("nurse01", age=10, last=1)],
                         policy={"lockout_threshold": 10})
        findings = detector.detect([snap])
        self.assertEqual([f.rule_id for f in findings], ["weak_lockout_policy"])
        self.assertEqual(findings[0].evidence, "锁定阈值 10 次")
        ok = _snapshot(users=[_user("nurse01", age=10, last=1)],
                       policy={"lockout_threshold": 5})
        self.assertEqual(detector.detect([ok]), ())

    def test_admin_without_mfa_ignores_disabled(self):
        detector = IdentityDetector()
        enabled = _snapshot(users=[_user("ops-admin", role="admin", mfa=False,
                                         age=10, last=1)])
        findings = detector.detect([enabled])
        self.assertEqual([f.rule_id for f in findings], ["admin_without_mfa"])
        self.assertEqual(findings[0].evidence, "管理员 ops-admin 未启用 MFA")
        disabled = _snapshot(users=[_user("ops-admin", role="admin",
                                          enabled=False, mfa=False,
                                          age=10, last=1)])
        self.assertEqual(detector.detect([disabled]), ())
        # 普通用户无 MFA 不在规则口径内
        plain = _snapshot(users=[_user("nurse01", mfa=False, age=10, last=1)])
        self.assertEqual(detector.detect([plain]), ())

    def test_default_account_enabled_case_insensitive(self):
        detector = IdentityDetector()
        snap = _snapshot(users=[_user("Guest", role="guest", age=10, last=1)])
        findings = detector.detect([snap])
        self.assertEqual([f.rule_id for f in findings],
                         ["default_account_enabled"])
        self.assertEqual(findings[0].evidence, "启用中的通用/默认账号 Guest")
        named = _snapshot(users=[_user("nurse01", age=10, last=1)])
        self.assertEqual(detector.detect([named]), ())

    def test_stale_password_boundary_and_missing_age(self):
        detector = IdentityDetector()
        stale = _snapshot(users=[
            _user("a", age=181, last=1), _user("b", age=10, last=1)])
        findings = detector.detect([stale])
        self.assertEqual([f.rule_id for f in findings], ["stale_password"])
        self.assertEqual(findings[0].evidence, "口令超过 90 天未更换：a（181 天）")
        boundary = _snapshot(users=[_user("a", age=90, last=1)])
        self.assertEqual(detector.detect([boundary]), ())
        missing = _snapshot(users=[_user("a", age=None, last=1)])
        self.assertEqual(detector.detect([missing]), ())

    def test_dormant_privileged_account(self):
        detector = IdentityDetector()
        snap = _snapshot(users=[_user("ops-admin", role="admin", age=10,
                                      last=120)])
        findings = detector.detect([snap])
        self.assertEqual([f.rule_id for f in findings],
                         ["dormant_privileged_account"])
        self.assertEqual(findings[0].evidence,
                         "超过 90 天未登录的管理员：ops-admin（120 天）")
        recent = _snapshot(users=[_user("ops-admin", role="admin", age=10,
                                        last=30)])
        self.assertEqual(detector.detect([recent]), ())

    def test_evidence_lists_cap_at_five_names(self):
        detector = IdentityDetector()
        users = [_user(f"u{i}", age=200, last=1) for i in range(7)]
        findings = detector.detect([_snapshot(users=users)])
        self.assertEqual([f.rule_id for f in findings], ["stale_password"])
        self.assertIn("等 7 个", findings[0].evidence)
        self.assertEqual(findings[0].evidence.count("（200 天）"), 5)

    def test_finding_id_stable_and_per_identity_domain(self):
        detector = IdentityDetector()
        users = [_user("ops-admin", role="admin", mfa=False, age=10, last=1)]
        a = _snapshot(domain="a.example", users=users)
        b = _snapshot(domain="b.example", users=users)
        f1 = detector.detect([a])[0]
        f2 = detector.detect([a])[0]
        f3 = detector.detect([b])[0]
        self.assertEqual(f1.finding_id, f2.finding_id)
        self.assertNotEqual(f1.finding_id, f3.finding_id)
        self.assertEqual(f1.identity_key, a.identity_key)

    def test_detector_order_follows_rule_table_and_snapshot_order(self):
        detector = IdentityDetector()
        snap = _snapshot(users=[_user("admin", role="admin", mfa=False,
                                      age=200, last=150)],
                         policy={"min_password_length": 4,
                                 "lockout_threshold": 10})
        other = _snapshot(domain="lab.example",
                          users=[_user("root", role="admin", mfa=False,
                                       age=10, last=1)])
        findings = detector.detect([snap, other])
        self.assertEqual([f.rule_id for f in findings], [
            "weak_password_policy", "weak_lockout_policy",
            "admin_without_mfa", "default_account_enabled",
            "stale_password", "dormant_privileged_account",
            "admin_without_mfa", "default_account_enabled",
        ])
        self.assertEqual(findings[0].domain, "hospital.example")
        self.assertEqual(findings[-1].domain, "lab.example")

    def test_custom_rules_subset(self):
        detector = IdentityDetector(rules=IDENTITY_RULES[:1])
        self.assertEqual(detector.count, 1)
        snap = _snapshot(users=[_user("admin", role="admin", mfa=False,
                                      age=200, last=150)],
                         policy={"min_password_length": 4})
        self.assertEqual([f.rule_id for f in detector.detect([snap])],
                         ["weak_password_policy"])


class IdentityGateTest(unittest.TestCase):
    def test_fixed_set_gate_passes(self):
        result = run_gate()
        self.assertTrue(result["ok"], result["mismatches"])
        self.assertEqual(result["fingerprint"], "49cb0a912f20e6d0")
        self.assertEqual(result["rule_count"], 6)
        self.assertEqual(result["case_count"], 13)
        self.assertEqual(result["passed"], 13)
        self.assertEqual(result["failed"], 0)


class IdentityCliTest(unittest.TestCase):
    def _run(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = engine_main.run(argv)
        return code, out.getvalue(), err.getvalue()

    def test_identity_example_text_and_json(self):
        code, out, err = self._run([
            "identity", "examples/identity-snapshots.jsonl", "--json"])
        self.assertEqual(code, 1, err)
        report = json.loads(out)
        self.assertEqual(report["detector"]["rule_count"], 6)
        self.assertEqual(report["detector"]["rules_fingerprint"],
                         "49cb0a912f20e6d0")
        self.assertEqual(report["summary"]["identity_domains"], 2)
        self.assertEqual(report["summary"]["users"], 6)
        self.assertEqual(report["summary"]["findings"], 4)
        self.assertEqual(report["summary"]["by_severity"],
                         {"high": 2, "medium": 2})
        self.assertEqual(report["summary"]["by_rule"], {
            "admin_without_mfa": 1, "default_account_enabled": 1,
            "stale_password": 1, "weak_password_policy": 1,
        })
        first = report["findings"][0]
        self.assertEqual(first["rule_id"], "weak_password_policy")
        self.assertEqual(first["domain"], "hospital.example")
        self.assertEqual(first["verification_status"], "UNCONFIRMED")
        code, out, _ = self._run([
            "identity", "examples/identity-snapshots.jsonl"])
        self.assertEqual(code, 1)
        self.assertIn("[high] 弱口令策略", out)
        self.assertIn("身份域 2 个 · 账号 6 个 · 发现 4 条 · 规则 6 条", out)
        self.assertIn("49cb0a912f20e6d0", out)

    def test_identity_lab_domain_clean_exits_ok(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "lab.jsonl"
            path.write_text(json.dumps({
                "schema_version": "1.0", "source": "iam-export",
                "observed_at": "2026-12-20T08:00:00Z", "domain": "lab.example",
                "idp": "oidc",
                "users": [{"name": "researcher01", "role": "user",
                           "enabled": True, "mfa": True,
                           "password_age_days": 10, "last_login_days": 1}],
                "policy": {"min_password_length": 12, "lockout_threshold": 5,
                           "mfa_required": True,
                           "password_max_age_days": 90},
            }) + "\n", encoding="utf-8")
            code, out, _ = self._run(["identity", str(path)])
        self.assertEqual(code, 0)
        self.assertIn("发现 0 条", out)

    def test_identity_usage_errors(self):
        code, _, err = self._run(["identity"])
        self.assertEqual(code, 2)
        self.assertIn("需要指定身份快照文件", err)
        code, _, err = self._run([
            "identity", "examples/identity-snapshots.jsonl",
            "--max-records", "0"])
        self.assertEqual(code, 2)
        self.assertIn("必须为正", err)
        with tempfile.TemporaryDirectory() as td:
            bad = Path(td) / "bad.jsonl"
            bad.write_text("{broken secret=x\n", encoding="utf-8")
            code, _, err = self._run(["identity", str(bad)])
        self.assertEqual(code, 2)
        self.assertIn("快照不可用", err)
        self.assertNotIn("secret=x", err)

    def test_identity_max_records_limits_snapshots(self):
        code, out, _ = self._run([
            "identity", "examples/identity-snapshots.jsonl",
            "--max-records", "1", "--json"])
        self.assertEqual(code, 1)
        report = json.loads(out)
        self.assertEqual(report["summary"]["identity_domains"], 1)
        self.assertTrue(all(f["domain"] == "hospital.example"
                            for f in report["findings"]))


if __name__ == "__main__":
    unittest.main()
