"""管线与 CLI 集成测试：四阶段串联、预算标记、事件结构、退出码。"""
import io
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

from engine.adjudicate.adjudicator import Adjudication
from engine.ingest.ingest import Deduper
from engine.main import main
from engine.pipeline import Pipeline


class _Backend:
    name = "fake"

    def __init__(self, verdict="attack", latency_ms=100):
        self.verdict = verdict
        self.latency_ms = latency_ms

    def adjudicate(self, alert):
        return Adjudication(
            self.verdict, "medium", "", "模型研判", self.name, self.latency_ms
        )


def _pipeline(verdict="attack", latency_ms=100):
    from engine.adjudicate.adjudicator import RuleFirstAdjudicator
    from engine.detect.detector import Detector
    from engine.config import load

    detector = Detector()
    backend = _Backend(verdict, latency_ms)
    adjudicator = RuleFirstAdjudicator(detector, backend)
    return Pipeline(detector=detector, adjudicator=adjudicator, config=load({}))


class PipelineTest(unittest.TestCase):
    def test_rule_hit_uses_rule_verdict(self):
        event = _pipeline().process(_make_alert("Failed password for root from 1.2.3.4"))
        self.assertEqual(event.adjudication["verdict"], "attack")
        self.assertEqual(event.adjudication["backend"], "rule")
        self.assertEqual(event.detection["category"], "暴力破解")
        self.assertEqual(event.plan["action"], "block_ip")

    def test_normal_line_no_plan(self):
        event = _pipeline(verdict="benign").process(_make_alert("cron job started normally"))
        self.assertEqual(event.detection, None)
        self.assertEqual(event.plan["action"], "none")

    def test_budgets_present(self):
        event = _pipeline().process(_make_alert("nmap -sS target"))
        self.assertIn("detect", event.budgets)
        self.assertIn("adjudicate", event.budgets)
        for stage in ("detect", "adjudicate"):
            self.assertIn("elapsed_ms", event.budgets[stage])
            self.assertIn("in_budget", event.budgets[stage])

    def test_process_payload_batch(self):
        payload = "Failed password for root from 1.2.3.4\ncron started\nnmap -sS 5.6.7.8"
        events = _pipeline().process_payload(payload)
        self.assertEqual(len(events), 3)

    def test_payload_does_not_silently_drop_after_batch_limit(self):
        pipeline = _pipeline()
        payload = "\n".join(f"unique normal event {i}" for i in range(125))
        alerts, suppressed = pipeline.prepare_payload(payload, Deduper(0))
        self.assertEqual(len(alerts), 125)
        self.assertEqual(suppressed, 0)
        self.assertEqual(len(pipeline.process_payload(payload)), 125)
        events, suppressed = pipeline.process_deduped(payload, Deduper(0))
        self.assertEqual(len(events), 125)
        self.assertEqual(suppressed, 0)

    def test_deduped(self):
        pipeline = _pipeline()
        deduper = Deduper(60)
        payload = "Failed password for root from 1.2.3.4\nFailed password for root from 1.2.3.4"
        events, suppressed = pipeline.process_deduped(payload, deduper)
        self.assertEqual(len(events), 1)
        self.assertGreaterEqual(suppressed, 1)

    def test_to_dict_is_plain(self):
        event = _pipeline().process(_make_alert("Failed password for root from 1.2.3.4"))
        data = event.to_dict()
        self.assertIn("disclaimer", data)
        self.assertTrue(data["plan"]["dry_run"])

    def test_contracts_for_event_maps_all_four(self):
        pipeline = _pipeline()
        event = pipeline.process(_make_alert("Failed password for root from 1.2.3.4"))
        contracts = pipeline.contracts_for(event)
        self.assertEqual(
            set(contracts), {"asset", "evidence", "finding", "verdict"}
        )
        for item in contracts.values():
            self.assertEqual(item["schema_version"], "1.0")
        self.assertEqual(contracts["verdict"]["finding_id"], contracts["finding"]["finding_id"])
        self.assertEqual(contracts["finding"]["evidence"], [contracts["evidence"]["evidence_id"]])

    def test_contracts_for_missed_rule_is_empty(self):
        pipeline = _pipeline()
        event = pipeline.process(_make_alert("cron started cleanly"))
        self.assertIsNone(event.detection)
        self.assertEqual(pipeline.contracts_for(event), {})


def _make_alert(msg):
    from engine.ingest.ingest import Alert

    return Alert(1, "sshd", "high", "2026-12-04T10:00:00Z", msg, msg)


class CliTest(unittest.TestCase):
    def call_main(self, argv, stdin="", backend=None):
        out, err = io.StringIO(), io.StringIO()
        patcher = mock.patch(
            "engine.cli.factory.build_backend",
            return_value=backend or _Backend("attack"),
        )
        patcher.start()
        self.addCleanup(patcher.stop)
        stdin_patcher = mock.patch("sys.stdin", io.StringIO(stdin))
        stdin_patcher.start()
        self.addCleanup(stdin_patcher.stop)
        with redirect_stdout(out), redirect_stderr(err):
            code = main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_findings_exit_code(self):
        code, out, _ = self.call_main(["-"], stdin="Failed password for root from 1.2.3.4")
        self.assertEqual(code, 1)
        self.assertIn("限时封禁源 IP", out)
        self.assertIn("iptables -I INPUT", out)

    def test_clean_exit_code(self):
        code, _, _ = self.call_main(["-"], stdin="cron job started normally", backend=_Backend("benign"))
        self.assertEqual(code, 0)

    def test_json_output(self):
        code, out, _ = self.call_main(["-", "--json"], stdin="Failed password for root from 1.2.3.4")
        self.assertEqual(code, 1)
        event = json.loads(out.strip())
        self.assertEqual(event["plan"]["action"], "block_ip")
        self.assertTrue(event["plan"]["dry_run"])
        self.assertIn("budgets", event)
        self.assertNotIn("contracts", event)

    def test_json_contracts_opt_in(self):
        code, out, _ = self.call_main(
            ["-", "--json", "--contracts"], stdin="Failed password for root from 1.2.3.4"
        )
        self.assertEqual(code, 1)
        event = json.loads(out.strip())
        contracts = event["contracts"]
        self.assertEqual(contracts["finding"]["schema_version"], "1.0")
        self.assertEqual(
            contracts["verdict"]["finding_id"], contracts["finding"]["finding_id"]
        )

    def test_contracts_report_written(self):
        import os
        import tempfile
        from pathlib import Path

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        report = Path(tmp.name) / "contracts.md"

        code, out, _ = self.call_main(
            ["-", "--contracts-report", str(report)],
            stdin="Failed password for root from 1.2.3.4",
        )
        self.assertEqual(code, 1)
        text = report.read_text(encoding="utf-8")
        self.assertIn("# Sec-AI 契约报告", text)
        self.assertIn("| attack |", text)
        self.assertIn("## 一致性", text)
        self.assertIn("## 证据聚合", text)
        self.assertIn("| 处置计划 | 1 |", text)
        self.assertNotIn("Failed password", text)  # 不落原文
        self.assertEqual(report.stat().st_mode & 0o777, 0o640)

        code, _, err = self.call_main(
            ["-", "--contracts-report", str(report)],
            stdin="Failed password for root from 1.2.3.4",
        )
        self.assertEqual(code, 2)
        self.assertIn("--force", err)

        code, _, _ = self.call_main(
            ["-", "--contracts-report", str(report), "--force"],
            stdin="Failed password for root from 1.2.3.4",
        )
        self.assertEqual(code, 1)

    def test_contracts_report_audited(self):
        import tempfile
        from pathlib import Path

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        report = Path(tmp.name) / "contracts.md"

        audit = mock.Mock()
        patcher = mock.patch("engine.cli.alert.build_audit", return_value=audit)
        patcher.start()
        self.addCleanup(patcher.stop)

        code, _, _ = self.call_main(
            ["-", "--contracts-report", str(report)],
            stdin="Failed password for root from 1.2.3.4",
        )
        self.assertEqual(code, 1)
        rows = [c for c in audit.record.call_args_list
                if c.args and c.args[0] == "contracts_report"]
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0].kwargs["findings"], 1)
        self.assertEqual(rows[0].kwargs["plans"], 1)
        self.assertEqual(rows[0].kwargs["ledger_inconsistent"], 0)
        self.assertEqual(rows[0].kwargs["evidence_inconsistent"], 0)

    def test_contracts_store_written_and_validated(self):
        import tempfile
        from pathlib import Path

        from engine.contracts.store import load_contracts

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = Path(tmp.name) / "contracts.ndjson"

        code, out, _ = self.call_main(
            ["-", "--contracts-store", str(path)],
            stdin="Failed password for root from 1.2.3.4",
        )
        self.assertEqual(code, 1)
        loaded = load_contracts(path)
        self.assertEqual(len(loaded["finding"]), 1)
        self.assertEqual(len(loaded["verdict"]), 1)
        self.assertEqual(len(loaded["evidence"]), 1)
        self.assertEqual(len(loaded["plan"]), 1)
        text = path.read_text(encoding="utf-8")
        self.assertNotIn("Failed password", text)  # 不落原文
        self.assertEqual(path.stat().st_mode & 0o777, 0o640)

        code, _, err = self.call_main(
            ["-", "--contracts-store", str(path)],
            stdin="Failed password for root from 1.2.3.4",
        )
        self.assertEqual(code, 2)
        self.assertIn("--force", err)

    def test_contracts_report_with_assets(self):
        import json
        import tempfile
        from pathlib import Path

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        assets = Path(tmp.name) / "assets.json"
        assets.write_text(
            json.dumps([{"asset_id": "asset-other", "kind": "host", "name": "x"}]),
            encoding="utf-8",
        )
        report = Path(tmp.name) / "r.md"
        code, _, _ = self.call_main(
            ["-", "--contracts-report", str(report), "--assets", str(assets)],
            stdin="Failed password for root from 1.2.3.4",
        )
        self.assertEqual(code, 1)
        text = report.read_text(encoding="utf-8")
        self.assertIn("资产清单 | 1 项（匹配 0）", text)

    def test_contracts_report_bad_assets(self):
        import tempfile
        from pathlib import Path

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        assets = Path(tmp.name) / "assets.json"
        assets.write_text('{"asset_id":"a","kind":"host","bogus":1}', encoding="utf-8")
        report = Path(tmp.name) / "r.md"
        code, _, err = self.call_main(
            ["-", "--contracts-report", str(report), "--assets", str(assets)],
            stdin="Failed password for root from 1.2.3.4",
        )
        self.assertEqual(code, 2)
        self.assertIn("bogus", err)

    def test_authorization_gate_attached(self):
        import json
        import tempfile
        from pathlib import Path

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        auth = Path(tmp.name) / "auth.json"
        auth.write_text(
            json.dumps({"assets": ["asset-1"], "tools": ["trivy"],
                        "networks": ["1.2.3.0/24"]}),
            encoding="utf-8",
        )
        code, out, _ = self.call_main(
            ["-", "--json", "--authorization", str(auth)],
            stdin="Failed password for root from 1.2.3.4",
        )
        self.assertEqual(code, 1)
        event = json.loads(out.strip())
        policy = event["policy"]
        self.assertEqual(policy["status"], "needs_approval")
        self.assertEqual(policy["approval_level"], "L1")

    def test_authorization_gate_denies_out_of_scope(self):
        import json
        import tempfile
        from pathlib import Path

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        auth = Path(tmp.name) / "auth.json"
        # 限定其它网段，10.0.0.1 不在其中 → denied
        auth.write_text(
            json.dumps({"assets": ["asset-1"], "tools": ["trivy"],
                        "networks": ["192.168.0.0/16"]}),
            encoding="utf-8",
        )
        code, out, _ = self.call_main(
            ["-", "--json", "--authorization", str(auth)],
            stdin="Failed password for root from 1.2.3.4",
        )
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(out.strip())["policy"]["status"], "denied")

    def test_policy_counts_audited(self):
        import json
        import tempfile
        from pathlib import Path

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        auth = Path(tmp.name) / "auth.json"
        auth.write_text(
            json.dumps({"assets": ["asset-1"], "tools": ["trivy"],
                        "networks": ["192.168.0.0/16"]}),
            encoding="utf-8",
        )
        audit = mock.Mock()
        patcher = mock.patch("engine.cli.alert.build_audit", return_value=audit)
        patcher.start()
        self.addCleanup(patcher.stop)

        code, _, _ = self.call_main(
            ["-", "--authorization", str(auth)],
            stdin="Failed password for root from 1.2.3.4",
        )
        self.assertEqual(code, 1)
        rows = [c for c in audit.record.call_args_list
                if c.args and c.args[0] == "policy_check"]
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0].kwargs["denied"], 1)
        self.assertEqual(rows[0].kwargs["allowed"], 0)

    def test_authorization_bad_json_is_usage_error(self):
        import tempfile
        from pathlib import Path

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        auth = Path(tmp.name) / "auth.json"
        auth.write_text('{"assets":["a"],"tools":["t"],"bogus":true}', encoding="utf-8")
        code, _, err = self.call_main(
            ["-", "--authorization", str(auth)], stdin="cron ok"
        )
        self.assertEqual(code, 2)
        self.assertIn("bogus", err)

    def test_contracts_store_with_authorization_persists_policy(self):
        import json
        import tempfile
        from pathlib import Path

        from engine.contracts.store import load_contracts

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        auth = Path(tmp.name) / "auth.json"
        auth.write_text(
            json.dumps({"assets": ["asset-1"], "tools": ["trivy"],
                        "networks": ["1.2.3.0/24"]}),
            encoding="utf-8",
        )
        store = Path(tmp.name) / "c.ndjson"
        code, _, _ = self.call_main(
            ["-", "--contracts-store", str(store), "--authorization", str(auth)],
            stdin="Failed password for root from 1.2.3.4",
        )
        self.assertEqual(code, 1)
        loaded = load_contracts(store)
        self.assertEqual(len(loaded["plan"]), 1)
        self.assertEqual(len(loaded["policy"]), 1)
        self.assertEqual(loaded["policy"][0].status, "needs_approval")
        self.assertEqual(loaded["policy"][0].plan_id, loaded["plan"][0].plan_id)

    def test_duplicate_alerts_deduped_in_store_and_report(self):
        import tempfile
        from pathlib import Path

        from engine.contracts.store import load_contracts

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        store = Path(tmp.name) / "c.ndjson"
        report = Path(tmp.name) / "c.md"
        line = "Failed password for root from 1.2.3.4 port 22 ssh2"
        stdin = line + "\n" + line

        code, _, _ = self.call_main(
            ["-", "--contracts-store", str(store), "--contracts-report", str(report)],
            stdin=stdin,
        )
        self.assertEqual(code, 1)
        loaded = load_contracts(store)
        # 内容相同的重复告警是同一个 Finding/处置计划，不应重复入库
        self.assertEqual(len(loaded["finding"]), 1)
        self.assertEqual(len(loaded["plan"]), 1)
        text = report.read_text(encoding="utf-8")
        self.assertIn("| Finding 数 | 1 |", text)
        self.assertIn("| 处置计划 | 1 |", text)

    def test_follow_rejects_contracts_dump(self):
        code, _, err = self.call_main(
            ["-", "--follow", "--contracts-store", "/tmp/never.ndjson"]
        )
        self.assertEqual(code, 2)
        self.assertIn("--follow", err)

    def test_contracts_report_includes_plan_decision(self):
        import json
        import tempfile
        from pathlib import Path

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        auth = Path(tmp.name) / "auth.json"
        auth.write_text(
            json.dumps({"assets": ["asset-1"], "tools": ["trivy"],
                        "networks": ["1.2.3.0/24"]}),
            encoding="utf-8",
        )
        report = Path(tmp.name) / "r.md"
        code, _, _ = self.call_main(
            ["-", "--contracts-report", str(report), "--authorization", str(auth)],
            stdin="Failed password for root from 1.2.3.4",
        )
        self.assertEqual(code, 1)
        text = report.read_text(encoding="utf-8")
        self.assertIn("## 处置计划", text)
        self.assertIn("needs_approval", text)

    def test_contracts_report_empty_batch(self):
        import tempfile
        from pathlib import Path

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        report = Path(tmp.name) / "empty.md"

        code, _, _ = self.call_main(
            ["-", "--contracts-report", str(report)],
            stdin="cron started cleanly",
            backend=_Backend("benign"),
        )
        self.assertEqual(code, 0)
        self.assertIn("未记录任何 Finding", report.read_text(encoding="utf-8"))

    def test_follow_authorization_annotates(self):
        import json
        import tempfile
        from pathlib import Path

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        log = Path(tmp.name) / "app.log"
        log.write_text("", encoding="utf-8")
        auth = Path(tmp.name) / "auth.json"
        auth.write_text(
            json.dumps({"assets": ["asset-1"], "tools": ["trivy"],
                        "networks": ["1.2.3.0/24"]}),
            encoding="utf-8",
        )

        class _FakeTailer:
            def __init__(self, *a, **k):
                pass

            def follow(self, handle, **kwargs):
                handle(["Failed password for root from 1.2.3.4"])
                raise KeyboardInterrupt

            def close(self):
                pass

        patcher = mock.patch("engine.cli.follow.LogFollower", _FakeTailer)
        patcher.start()
        self.addCleanup(patcher.stop)

        code, out, _ = self.call_main(
            [str(log), "--follow", "--json", "--authorization", str(auth)], stdin=""
        )
        self.assertEqual(code, 1)
        event = json.loads(out.strip().splitlines()[0])
        self.assertEqual(event["policy"]["status"], "needs_approval")

    def test_follow_missing_log(self):
        code, _, err = self.call_main(["/nonexistent/app.log", "--follow"], stdin="")
        self.assertEqual(code, 2)
        self.assertIn("不存在", err)

    def test_follow_batch_error_does_not_stop_next_batch(self):
        import os
        import tempfile
        from pathlib import Path

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        log = Path(tmp.name) / "app.log"
        log.write_text("", encoding="utf-8")

        class _FakeTailer:
            def __init__(self, *a, **k):
                pass

            def follow(self, handle, **kwargs):
                handle(["first batch"])
                handle(["second batch"])
                raise KeyboardInterrupt

            def close(self):
                pass

        tailer_patcher = mock.patch("engine.cli.follow.LogFollower", _FakeTailer)
        tailer_patcher.start()
        self.addCleanup(tailer_patcher.stop)
        pipeline_patcher = mock.patch(
            "engine.pipeline.Pipeline.process_deduped",
            side_effect=[RuntimeError("simulated batch failure"), ([], 0)],
        )
        pipeline_mock = pipeline_patcher.start()
        self.addCleanup(pipeline_patcher.stop)
        audit = mock.Mock()
        audit_patcher = mock.patch("engine.cli.alert.build_audit", return_value=audit)
        audit_patcher.start()
        self.addCleanup(audit_patcher.stop)

        code, _, err = self.call_main([str(log), "--follow", "--json"], stdin="")
        self.assertEqual(code, 0)
        self.assertIn("本批研判失败，已跳过", err)
        self.assertEqual(pipeline_mock.call_count, 2)
        outcomes = [call.kwargs["outcome"] for call in audit.record.call_args_list
                    if call.args and call.args[0] == "follow_batch"]
        self.assertEqual(outcomes, ["error", "ok"])

    def test_follow_runs_until_signal(self):
        import os
        import tempfile
        from pathlib import Path
        from engine.ingest.tailer import LogFollower

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        log = Path(tmp.name) / "app.log"
        log.write_text("", encoding="utf-8")

        # 用假的 LogFollower：只吐一批，然后触发 Ctrl-C 路径
        class _FakeTailer:
            def __init__(self, *a, **k):
                pass

            def follow(self, handle, **kwargs):
                handle(["Failed password for root from 1.2.3.4"])
                raise KeyboardInterrupt

            def close(self):
                pass

        patcher = mock.patch("engine.cli.follow.LogFollower", _FakeTailer)
        patcher.start()
        self.addCleanup(patcher.stop)

        code, out, err = self.call_main([str(log), "--follow", "--json"], stdin="")
        self.assertEqual(code, 1)  # 有攻击 → EXIT_FINDINGS
        event = json.loads(out.strip().splitlines()[0])
        self.assertEqual(event["plan"]["action"], "block_ip")
        self.assertIn("已停止", err)

    def test_missing_file(self):
        code, _, err = self.call_main(["/nonexistent/xyz.log"])
        self.assertEqual(code, 2)
        self.assertIn("不存在", err)


if __name__ == "__main__":
    unittest.main()
