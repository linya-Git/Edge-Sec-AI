"""最小检测靶场测试：只验证配置安全与纯解析逻辑，不构建/启动 Docker。"""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

_REPO = Path(__file__).resolve().parent.parent
_LAB = _REPO / "lab"
sys.path.insert(0, str(_LAB))

import collect  # noqa: E402
import labrun  # noqa: E402
import panel  # noqa: E402
import webui  # noqa: E402

from engine.connectors.base import ConnectorError  # noqa: E402
from engine.detect.host import HostDetector  # noqa: E402
from engine.detect.web import WebDetector  # noqa: E402


class ComposeSafetyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.text = (_LAB / "docker-compose.yml").read_text(encoding="utf-8")

    def test_network_is_internal(self) -> None:
        self.assertIn("internal: true", self.text)

    def test_no_privileged_or_host_network(self) -> None:
        self.assertNotIn("privileged: true", self.text)
        self.assertNotIn("network_mode: host", self.text)

    def test_caps_dropped_and_minimal_cap_added(self) -> None:
        self.assertIn("cap_drop:", self.text)
        self.assertIn("- ALL", self.text)
        self.assertIn("NET_BIND_SERVICE", self.text)

    def test_behaviors_mounted_read_only(self) -> None:
        self.assertIn("./behaviors:/lab/behaviors:ro", self.text)

    def test_no_arbitrary_host_mounts(self) -> None:
        # 只允许 behaviors 一处只读挂载，不允许挂 /、/etc、/var/run 之类。
        for line in self.text.splitlines():
            stripped = line.strip()
            if stripped.startswith("- ") and ":/" in stripped and "/lab/behaviors" not in stripped:
                self.fail(f"发现非预期挂载：{stripped}")


class CollectParseTests(unittest.TestCase):
    SS = (
        "tcp   LISTEN 0      511    0.0.0.0:80         0.0.0.0:*\n"
        "tcp   LISTEN 0      5      0.0.0.0:23         0.0.0.0:*\n"
        "tcp   LISTEN 0      5      127.0.0.1:8080     0.0.0.0:*\n"
        "udp   UNCONN 0      0      0.0.0.0:38058      0.0.0.0:*\n"
        "tcp   LISTEN 0      511    [::]:443            [::]:*\n"
        "tcp   LISTEN 0      511    0.0.0.0:80         0.0.0.0:*\n"
        "this is not an ss line\n"
    )

    def test_parse_ss_entries(self) -> None:
        entries = collect.parse_ss(self.SS)
        keys = {(e["port"], e["proto"], e["bind"]) for e in entries}
        self.assertIn((80, "tcp", "0.0.0.0"), keys)
        self.assertIn((23, "tcp", "0.0.0.0"), keys)
        self.assertIn((8080, "tcp", "127.0.0.1"), keys)
        self.assertIn((38058, "udp", "0.0.0.0"), keys)
        self.assertIn((443, "tcp", "::"), keys)
        # 80/tcp 重复行只保留一条
        self.assertEqual(len([e for e in entries if e["port"] == 80]), 1)

    def test_parse_ss_empty(self) -> None:
        self.assertEqual(collect.parse_ss(""), [])

    def test_build_snapshot_validates(self) -> None:
        snapshot = collect.build_host_snapshot(
            [{"port": 23, "proto": "tcp", "bind": "0.0.0.0"}],
            observed_at="2026-12-21T00:00:00+00:00",
        )
        self.assertEqual(snapshot["schema_version"], "1.0")
        self.assertEqual(snapshot["listening"][0]["port"], 23)

    def test_build_snapshot_rejects_bad_port(self) -> None:
        with self.assertRaises(ConnectorError):
            collect.build_host_snapshot(
                [{"port": 70000, "proto": "tcp", "bind": "0.0.0.0"}],
                observed_at="2026-12-21T00:00:00+00:00",
            )

    def test_parse_nginx_skips_invalid(self) -> None:
        good = json.dumps({
            "remote_addr": "10.0.0.5",
            "time_iso8601": "2026-12-21T10:00:00+00:00",
            "request_method": "GET",
            "host": "lab-target",
            "request_uri": "/?id=1%27%20OR%20%271%27%3D%271",
            "status": 200,
            "body_bytes_sent": 12,
            "http_user_agent": "curl/8.5.0",
        })
        text = "\n".join([
            good,
            "not json at all",
            json.dumps({"time_iso8601": "2026-12-21T10:00:00+00:00"}),  # 缺 remote_addr
            json.dumps({**json.loads(good), "status": 999}),  # 状态码越界
        ])
        records, skipped = collect.parse_nginx_jsonl(text)
        self.assertEqual(len(records), 1)
        self.assertEqual(skipped, [2, 3, 4])

    def test_host_detector_flags_plaintext_admin(self) -> None:
        entries = collect.parse_ss(self.SS)
        snapshot = collect.build_host_snapshot(
            entries, observed_at="2026-12-21T00:00:00+00:00"
        )
        from engine.connectors.host import HostSnapshot

        findings = HostDetector().detect([HostSnapshot.from_dict(snapshot)])
        rule_ids = {f.rule_id for f in findings}
        self.assertIn("plaintext_admin_port", rule_ids)

    def test_web_detector_flags_sqli(self) -> None:
        good = json.dumps({
            "remote_addr": "10.0.0.5",
            "time_iso8601": "2026-12-21T10:00:00+00:00",
            "request_method": "GET",
            "host": "lab-target",
            "request_uri": "/?id=1%27%20OR%20%271%27%3D%271",
            "status": 200,
            "body_bytes_sent": 12,
            "http_user_agent": "curl/8",
        })
        records, _ = collect.parse_nginx_jsonl(good)
        from engine.connectors.web import WebAccessRecord

        findings = WebDetector().detect(
            [WebAccessRecord.from_dict(r) for r in records]
        )
        rule_ids = {f.rule_id for f in findings}
        self.assertIn("web_sqli_path", rule_ids)


class CollectCliTests(unittest.TestCase):
    def test_main_writes_jsonl(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            ss = tmp_path / "ss.txt"
            ss.write_text(
                "tcp LISTEN 0 5 0.0.0.0:23 0.0.0.0:*\n", encoding="utf-8"
            )
            access = tmp_path / "access.log"
            access.write_text("", encoding="utf-8")
            out = tmp_path / "out"
            code = collect.main([
                "--ss-file", str(ss),
                "--access-log", str(access),
                "--out-dir", str(out),
                "--hostname", "lab-target",
            ])
            self.assertEqual(code, 0)
            host_lines = (out / "host.jsonl").read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(host_lines), 1)
            self.assertEqual(json.loads(host_lines[0])["hostname"], "lab-target")
            self.assertEqual((out / "web.jsonl").read_text(encoding="utf-8"), "")


class LabRunnerHelpersTests(unittest.TestCase):
    def test_available_behaviors_sorted(self) -> None:
        names = labrun.available_behaviors()
        self.assertIn("20_web_sqli.sh", names)
        self.assertEqual(names, sorted(names))

    def test_behavior_label_reads_comment(self) -> None:
        label = labrun.behavior_label("20_web_sqli.sh")
        self.assertTrue(label)
        self.assertNotEqual(label, "20_web_sqli.sh")

    def test_select_behaviors_filters_and_warns(self) -> None:
        messages: list[str] = []
        out = labrun._select_behaviors(
            ["20_web_sqli.sh", "nope.sh"], messages.append)
        self.assertEqual(out, ["20_web_sqli.sh"])
        self.assertTrue(any("nope.sh" in m for m in messages))

    def test_select_behaviors_defaults_to_all(self) -> None:
        self.assertEqual(
            labrun._select_behaviors(None, lambda m: None),
            labrun.available_behaviors(),
        )

    def test_select_behaviors_empty_list_selects_none(self) -> None:
        self.assertEqual(labrun._select_behaviors([], lambda m: None), [])

    def test_new_run_dir_is_unique(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            original = labrun.RUNS_DIR
            labrun.RUNS_DIR = Path(td)
            try:
                first = labrun._new_run_dir()
                second = labrun._new_run_dir()
                self.assertNotEqual(first, second)
                self.assertTrue(first.is_dir() and second.is_dir())
            finally:
                labrun.RUNS_DIR = original

    def test_panel_scenarios_match_behaviors(self) -> None:
        items = panel.scenario_items()
        self.assertEqual([name for name, _ in items], labrun.available_behaviors())
        self.assertTrue(all(label for _, label in items))


class WebUiHelperTests(unittest.TestCase):
    def test_behavior_payload_matches_behaviors(self) -> None:
        payload = webui.behavior_payload()
        names = [item["name"] for item in payload["behaviors"]]
        self.assertEqual(names, labrun.available_behaviors())
        self.assertTrue(all(item["label"] for item in payload["behaviors"]))

    def test_index_html_exists(self) -> None:
        self.assertTrue(webui.INDEX_HTML.exists())
        text = webui.INDEX_HTML.read_text(encoding="utf-8")
        self.assertIn("Sec-AI", text)
        self.assertIn("/api/run", text)

    def test_safe_script_name(self) -> None:
        self.assertEqual(webui.safe_script_name("demo"), "demo.sh")
        self.assertEqual(webui.safe_script_name("my_test.sh"), "my_test.sh")
        for bad in ("", "a/b.sh", "../x.sh", "bad name.sh"):
            with self.assertRaises(ValueError):
                webui.safe_script_name(bad)

    def test_save_behavior_writes_and_dedupes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            dest = Path(td)
            name = webui.save_behavior("demo", "#!/bin/sh\necho hi", dest)
            self.assertEqual(name, "demo.sh")
            self.assertTrue((dest / "demo.sh").read_text(encoding="utf-8").endswith("\n"))
            again = webui.save_behavior("demo", "echo x", dest)
            self.assertEqual(again, "demo_1.sh")

    def test_save_behavior_rejects_empty(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(ValueError):
                webui.save_behavior("x.sh", "   ", Path(td))

    def test_request_allowed_accepts_same_origin_json(self) -> None:
        ok, _, _ = webui.request_allowed({
            "Content-Type": "application/json",
            "Origin": "http://127.0.0.1:8765",
            "Host": "127.0.0.1:8765",
        })
        self.assertTrue(ok)

    def test_request_allowed_rejects_cross_site_and_non_json(self) -> None:
        self.assertFalse(webui.request_allowed({
            "Content-Type": "application/json",
            "Origin": "http://evil.example",
            "Host": "127.0.0.1:8765",
        })[0])
        self.assertFalse(webui.request_allowed({"Content-Type": "text/plain"})[0])
        self.assertFalse(webui.request_allowed({
            "Content-Type": "application/json",
            "Sec-Fetch-Site": "cross-site",
        })[0])

    def test_index_html_does_not_inject_label_via_innerhtml(self) -> None:
        text = webui.INDEX_HTML.read_text(encoding="utf-8")
        self.assertNotIn("${b.label}", text)
        self.assertIn("label.textContent = b.label", text)


if __name__ == "__main__":
    unittest.main()
