"""检测层单测：默认规则召回、目录加载、类别区分、热替换。"""
import json
import tempfile
import unittest
from pathlib import Path

from engine.detect.detector import DEFAULT_RULES, Detection, Detector
from engine.ingest.ingest import Alert


def _alert(msg, source="waf"):
    return Alert(1, source, "high", "", msg, msg)


class DefaultRulesTest(unittest.TestCase):
    def test_default_rule_count(self):
        self.assertEqual(len(DEFAULT_RULES), 21)  # 16 类底座 + SSI/CRLF/管理路径/路径变体/备份文件探测补充（2026-12-20）

    def test_no_duplicate_names(self):
        names = [rule.name for rule in DEFAULT_RULES]
        self.assertEqual(len(names), len(set(names)))

    def test_normal_pubkey_is_low(self):
        hit = Detector().detect(_alert("accepted publickey for deploy"))
        self.assertEqual(hit.category, "正常公钥登录")
        self.assertEqual(hit.severity, "low")


class DetectTest(unittest.TestCase):
    def setUp(self):
        self.detector = Detector()

    def test_brute_force(self):
        hit = self.detector.detect(_alert("Failed password for root from 1.2.3.4"))
        self.assertEqual(hit.category, "暴力破解")

    def test_sqli(self):
        hit = self.detector.detect(_alert("GET /?id=1' UNION SELECT 1--"))
        self.assertEqual(hit.category, "SQL 注入")

    def test_sqli_stacked_query(self):
        hit = self.detector.detect(_alert("GET /?id=1'; DROP TABLE users; SELECT * FROM t--"))
        self.assertEqual(hit.category, "SQL 注入")

    def test_stacked_query_requires_quote(self):
        # 普通日志里的「; select」不应当成注入
        self.assertIsNone(self.detector.detect(_alert("job done; select next step")))

    def test_ssrf_metadata(self):
        hit = self.detector.detect(_alert("fetch http://169.254.169.254/latest/meta-data"))
        self.assertEqual(hit.category, "SSRF")

    def test_xxe_inline_doctype(self):
        hit = self.detector.detect(_alert('<!DOCTYPE foo [<!ENTITY x SYSTEM "file:///etc/passwd">]>'))
        self.assertEqual(hit.category, "XXE")

    def test_webshell(self):
        hit = self.detector.detect(_alert("<?php eval($_POST['cmd']); ?>"))
        self.assertEqual(hit.category, "WebShell")

    def test_lateral_movement(self):
        hit = self.detector.detect(_alert("wmic /node:10.0.0.5 process call create"))
        self.assertEqual(hit.category, "横向移动")

    def test_normal_line_no_hit(self):
        self.assertIsNone(self.detector.detect(_alert("cron job started normally")))

    def test_detection_is_data(self):
        hit = self.detector.detect(_alert("nmap -sS target"))
        self.assertIsInstance(hit, Detection)
        self.assertEqual(hit.rule, "port_scan")
        self.assertIn("reason", hit.to_dict())

    def test_url_encoded_payload(self):
        hit = self.detector.detect(_alert("GET /?id=1%20UNION%20SELECT%201--"))
        self.assertEqual(hit.category, "SQL 注入")

    def test_path_probe_variant(self):
        hit = self.detector.detect(
            _alert("GET /tienda1/global/menum.jsp/6909030637832563290.jsp.Old?"))
        self.assertEqual(hit.category, "路径遍历")
        self.assertEqual(hit.severity, "medium")
        # 普通 .jsp 路径不命中
        self.assertIsNone(self.detector.detect(
            _alert("GET /tienda1/publico/registro.jsp?provincia=barcelona")))

    def test_backup_file_probe(self):
        for text in ("GET /static/app.js.bak HTTP/1.1",
                     "/tienda1/miembros/index.jsp.INC?",
                     "/tienda1/publico/caracteristicas.jsp.Old?"):
            hit = self.detector.detect(_alert(text))
            self.assertEqual(hit.rule, "backup_file_probe")
            self.assertEqual(hit.category, "路径遍历")
        # 正常静态资源与普通页面不命中
        for text in ("GET /tienda1/imagenes/logo.gif HTTP/1.1",
                     "GET /tienda1/publico/registro.jsp HTTP/1.1"):
            self.assertIsNone(self.detector.detect(_alert(text)))


class DirLoadTest(unittest.TestCase):
    def test_loads_json_rules(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            (path / "custom.json").write_text(
                json.dumps(
                    [{"name": "custom", "category": "自定义", "pattern": "badword", "reason": "测试"}]
                ),
                encoding="utf-8",
            )
            detector = Detector.from_dir(path)
            self.assertEqual(detector.count, 1)
            hit = detector.detect(_alert("this is badword"))
            self.assertEqual(hit.category, "自定义")

    def test_invalid_files_ignored(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            (path / "bad.json").write_text("not json", encoding="utf-8")
            (path / "empty.json").write_text("{}", encoding="utf-8")
            detector = Detector.from_dir(path)
            self.assertEqual(detector.count, len(DEFAULT_RULES))

    def test_missing_dir_falls_back_to_defaults(self):
        detector = Detector.from_dir(Path("/nonexistent/xyz"))
        self.assertEqual(detector.count, len(DEFAULT_RULES))

    def test_reload(self):
        detector = Detector()
        detector.reload([])
        self.assertIsNone(detector.detect(_alert("failed password for root")))


if __name__ == "__main__":
    unittest.main()
