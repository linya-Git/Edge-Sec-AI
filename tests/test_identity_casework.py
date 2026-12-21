"""身份/账号快照规则命中接入 casework：Case 装配、策略门、trace 与回放单测。"""
from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from engine import main as engine_main
from engine.casework.identity_case import IDENTITY_BACKEND, run_identity_case
from engine.casework.trace import build_trace, replay_record
from engine.connectors.identity import IDENTITY_SCHEMA_VERSION, IdentitySnapshot
from engine.detect.identity import IdentityDetector


def _snapshot(**overrides) -> IdentitySnapshot:
    base = {
        "schema_version": IDENTITY_SCHEMA_VERSION,
        "source": "iam-export",
        "observed_at": "2026-12-20T08:00:00Z",
        "domain": "hospital.example",
        "idp": "ldap",
        "users": [
            {"name": "admin", "role": "admin", "enabled": True, "mfa": False,
             "password_age_days": 180, "last_login_days": 1},
        ],
        "policy": {"min_password_length": 6, "lockout_threshold": 5,
                   "mfa_required": False, "password_max_age_days": 0},
    }
    base.update(overrides)
    return IdentitySnapshot.from_dict(base)


class _DenyGate:
    def __init__(self):
        self.requests = []

    def check(self, request):
        from engine.policy import PolicyDecision

        self.requests.append(request)
        return PolicyDecision(False, "测试拒绝")


class IdentityCaseTest(unittest.TestCase):
    def test_case_is_metadata_only_and_replayable(self):
        snapshot = _snapshot()
        finding = IdentityDetector().detect([snapshot])[0]
        case = run_identity_case(
            finding, rule_version=IdentityDetector().fingerprint, snapshot=snapshot)
        payload = case.payload()
        text = json.dumps(payload, ensure_ascii=False)
        self.assertEqual(payload["alert"]["source"], "identity")
        self.assertEqual(payload["detection"]["rule"], "weak_password_policy")
        self.assertEqual(payload["adjudication"]["verdict"], "attack")
        self.assertEqual(payload["adjudication"]["backend"], IDENTITY_BACKEND)
        self.assertTrue(payload["plan"]["dry_run"])
        self.assertTrue(payload["plan"]["requires_approval"])
        self.assertEqual(payload["plan"]["level"], "L1")
        self.assertEqual(payload["plan"]["target"], "hospital.example")
        self.assertEqual(payload["contracts"]["finding"]["verification_status"],
                         "UNCONFIRMED")
        self.assertEqual(len(payload["evidence"]), 2)
        self.assertTrue(all(ev["evidence_id"].startswith("ev-")
                            for ev in payload["evidence"]))
        self.assertNotIn("password_age_days", text)
        self.assertNotIn("identity_key", text)
        self.assertEqual(case.failures, ())
        status, _ = replay_record(build_trace(case))
        self.assertEqual(status, "match")

    def test_case_id_stable_and_index_varies(self):
        snapshot = _snapshot()
        finding = IdentityDetector().detect([snapshot])[0]
        first = run_identity_case(
            finding, rule_version="fp", snapshot=snapshot, index=0)
        again = run_identity_case(
            finding, rule_version="fp", snapshot=snapshot, index=0)
        other = run_identity_case(
            finding, rule_version="fp", snapshot=snapshot, index=1)
        self.assertEqual(first.case_id, again.case_id)
        self.assertNotEqual(first.case_id, other.case_id)

    def test_policy_denied_drops_evidence_and_records_failure(self):
        snapshot = _snapshot()
        finding = IdentityDetector().detect([snapshot])[0]
        gate = _DenyGate()
        case = run_identity_case(
            finding, rule_version="fp", snapshot=snapshot, policy=gate)
        self.assertEqual(len(gate.requests), 1)
        self.assertEqual(gate.requests[0].asset_id, "hospital.example")
        self.assertEqual(gate.requests[0].side_effect, "read-only")
        self.assertEqual(case.evidence, ())
        self.assertEqual(case.failures, ("identity_rules:policy_denied",))
        self.assertIn("工具失败", case.summary.text)
        status, _ = replay_record(build_trace(case))
        self.assertEqual(status, "match")

    def test_rule_evidence_uses_detector_fingerprint(self):
        snapshot = _snapshot()
        finding = IdentityDetector().detect([snapshot])[0]
        fingerprint = IdentityDetector().fingerprint
        case = run_identity_case(
            finding, rule_version=fingerprint, snapshot=snapshot)
        rule_ev = case.contracts["evidence"][1]
        self.assertEqual(rule_ev["rule_version"], fingerprint)
        self.assertEqual(rule_ev["kind"], "identity_rule_hit")


class IdentityCaseCliTest(unittest.TestCase):
    def _run(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = engine_main.run(argv)
        return code, out.getvalue(), err.getvalue()

    def test_trace_and_replay_roundtrip(self):
        with tempfile.TemporaryDirectory() as td:
            trace = Path(td) / "trace.jsonl"
            code, _, _ = self._run([
                "identity", "examples/identity-snapshots.jsonl",
                "--trace", str(trace),
            ])
            self.assertEqual(code, 1)
            lines = trace.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), 4)
            record = json.loads(lines[0])
            self.assertEqual(record["trace_version"], "case-trace/1")
            self.assertIn("contracts", record["case"])
            code, out, _ = self._run(["case", "--replay", str(trace)])
            self.assertEqual(code, 0)
            self.assertIn("回放通过", out)
            code, out, _ = self._run([
                "identity", "--replay", str(trace), "--json",
            ])
            self.assertEqual(code, 0)
            report = json.loads(out)
            self.assertEqual(report["checked"], 4)
            self.assertEqual(report["matched"], 4)

    def test_replay_detects_tampering_and_rejects_input(self):
        with tempfile.TemporaryDirectory() as td:
            trace = Path(td) / "trace.jsonl"
            self._run(["identity", "examples/identity-snapshots.jsonl",
                       "--trace", str(trace)])
            record = json.loads(trace.read_text(encoding="utf-8").splitlines()[0])
            record["case"]["plan"]["level"] = "L0"
            trace.write_text(json.dumps(record, ensure_ascii=False) + "\n",
                             encoding="utf-8")
            code, out, _ = self._run(["identity", "--replay", str(trace)])
            self.assertEqual(code, 1)
            self.assertIn("不一致", out)
            code, _, err = self._run([
                "identity", "examples/identity-snapshots.jsonl",
                "--replay", str(trace),
            ])
            self.assertEqual(code, 2)
            self.assertIn("不接受 input", err)
            code, _, err = self._run([
                "identity", "--replay", str(Path(td) / "missing.jsonl"),
            ])
            self.assertEqual(code, 2)
            self.assertIn("trace 不可回放", err)


if __name__ == "__main__":
    unittest.main()
