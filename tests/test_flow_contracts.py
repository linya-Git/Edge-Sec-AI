"""网络流规则发现接入 V1.0 契约对象单测。"""
from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from engine import main as engine_main
from engine.connectors.flows import FlowRecord
from engine.contracts import Asset, Finding, Plan, Verdict
from engine.contracts.flows import (
    aggregate_asset,
    flow_asset,
    flow_contracts,
)
from engine.detect.flows import FlowDetector


def _flow(**overrides) -> FlowRecord:
    base = {
        "schema_version": "1.0",
        "source": "mirror-port",
        "observed_at": "2026-12-20T08:00:00Z",
        "src_ip": "192.0.2.30",
        "src_port": 51514,
        "dst_ip": "192.0.2.10",
        "dst_port": 104,
        "protocol": "tcp",
        "bytes": 4200,
        "packets": 18,
        "duration_ms": 320,
    }
    base.update(overrides)
    return FlowRecord.from_dict(base)


class FlowContractsTest(unittest.TestCase):
    def test_asset_ids_are_stable_and_kind_host(self):
        flow = _flow()
        self.assertEqual(flow_asset(flow).asset_id,
                         flow_asset(_flow(dst_port=23)).asset_id)
        self.assertNotEqual(flow_asset(flow).asset_id,
                            aggregate_asset("192.0.2.30").asset_id)
        self.assertEqual(flow_asset(flow).kind, "host")
        self.assertEqual(aggregate_asset("192.0.2.30").identifiers,
                         ("192.0.2.30",))

    def test_per_flow_contract_bundle_is_consistent(self):
        flow = _flow(dst_port=23)
        finding = FlowDetector().detect([flow])[0]
        bundle = flow_contracts(
            finding, rule_version=FlowDetector().fingerprint, flow=flow)
        self.assertEqual(set(bundle),
                         {"asset", "evidence", "verdict", "finding", "plan"})
        self.assertEqual(bundle["verdict"]["verdict"], "attack")
        self.assertEqual(bundle["verdict"]["verification_status"], "UNKNOWN")
        self.assertEqual(bundle["finding"]["verification_status"], "UNCONFIRMED")
        evidence_ids = [ev["evidence_id"] for ev in bundle["evidence"]]
        self.assertEqual(bundle["finding"]["evidence"], evidence_ids)
        self.assertEqual(bundle["plan"]["finding_id"],
                         bundle["finding"]["finding_id"])
        self.assertTrue(bundle["plan"]["dry_run"])
        self.assertTrue(all(action["requires_approval"]
                            for action in bundle["plan"]["actions"]))
        self.assertEqual(bundle["plan"]["actions"][0]["command_text"], "")
        self.assertEqual(bundle["evidence"][1]["rule_version"],
                         FlowDetector().fingerprint)
        json.dumps(bundle, ensure_ascii=False)
        self.assertEqual(Asset.from_dict(bundle["asset"]).to_dict(),
                         bundle["asset"])
        self.assertEqual(Finding.from_dict(bundle["finding"]).to_dict(),
                         bundle["finding"])
        self.assertEqual(Verdict.from_dict(bundle["verdict"]).to_dict(),
                         bundle["verdict"])
        self.assertEqual(Plan.from_dict(bundle["plan"]).to_dict(),
                         bundle["plan"])

    def test_aggregate_contract_uses_source_asset_and_aggregate_evidence(self):
        flows = [_flow(dst_port=8080 + i, src_port=50000 + i,
                       dst_ip=f"192.0.2.{50 + i}") for i in range(8)]
        finding = FlowDetector().detect(flows)[0]
        self.assertEqual(finding.rule_id, "port_scan_suspect")
        ports = {flow.dst_port for flow in flows}
        bundle = flow_contracts(
            finding, rule_version=FlowDetector().fingerprint, flow=None,
            src_ports=ports)
        self.assertEqual(bundle["asset"]["name"], "192.0.2.30")
        self.assertEqual(bundle["evidence"][0]["kind"], "flow_aggregate")
        self.assertIn("8", bundle["evidence"][0]["summary"])
        self.assertEqual(bundle["plan"]["actions"][0]["target"], "192.0.2.30")
        self.assertEqual(bundle["finding"]["verification_status"], "UNCONFIRMED")


class FlowContractsCliTest(unittest.TestCase):
    def _run(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = engine_main.run(argv)
        return code, out.getvalue(), err.getvalue()

    def test_flow_json_includes_contract_bundles_for_flow_and_aggregate(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "flows.jsonl"
            rows = [_flow(dst_port=23).to_dict()]
            rows += [_flow(dst_port=8080 + i, src_port=50000 + i,
                           dst_ip=f"192.0.2.{50 + i}").to_dict()
                     for i in range(8)]
            path.write_text("".join(json.dumps(row) + "\n" for row in rows),
                            encoding="utf-8")
            code, out, _ = self._run(["flow", str(path), "--json"])
        self.assertEqual(code, 1)
        report = json.loads(out)
        by_rule = {row["rule_id"]: row for row in report["findings"]}
        self.assertIn("telnet_flow", by_rule)
        self.assertIn("port_scan_suspect", by_rule)
        self.assertEqual(
            by_rule["telnet_flow"]["contracts"]["evidence"][1]["rule_version"],
            report["detector"]["rules_fingerprint"])
        self.assertEqual(
            by_rule["port_scan_suspect"]["contracts"]["evidence"][0]["kind"],
            "flow_aggregate")
        for row in report["findings"]:
            self.assertEqual(
                row["contracts"]["finding"]["verification_status"],
                "UNCONFIRMED")
            self.assertTrue(row["contracts"]["plan"]["dry_run"])


if __name__ == "__main__":
    unittest.main()
