"""共用 JSON / NDJSON 读取单测：文件、stdin、解析错误与根类型。"""
import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from bench.real.jsonl import load_rows
from engine.jsonio import read_json_object
from engine.main import main


class ReadJsonObjectTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)

    def _write(self, text):
        path = self.dir / "input.json"
        path.write_text(text, encoding="utf-8")
        return str(path)

    def test_reads_file_object(self):
        path = self._write('{"a": 1, "b": "中文"}')
        self.assertEqual(read_json_object(path), {"a": 1, "b": "中文"})

    def test_dash_reads_stdin(self):
        with mock.patch("sys.stdin", io.StringIO('{"a": 2}')):
            self.assertEqual(read_json_object("-"), {"a": 2})

    def test_parse_error_names_path(self):
        path = self._write("{not json")
        with self.assertRaises(ValueError) as ctx:
            read_json_object(path)
        self.assertIn(path, str(ctx.exception))
        self.assertIn("JSON 解析失败", str(ctx.exception))

    def test_root_must_be_object(self):
        path = self._write("[1, 2]")
        with self.assertRaises(ValueError) as ctx:
            read_json_object(path)
        self.assertIn("根必须是对象", str(ctx.exception))

    def test_policy_cli_maps_error_to_usage_exit(self):
        auth = self._write('{"assets": []}')
        bad = self._write("[1]")
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(["policy", "check", "--authorization", auth, "--task", bad])
        self.assertEqual(code, 2)
        self.assertIn("根必须是对象", err.getvalue())


class LoadRowsTest(unittest.TestCase):
    def test_skips_blank_lines(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "rows.jsonl"
            path.write_text(
                '{"id": 1}\n\n  \n{"id": 2}\n',
                encoding="utf-8",
            )
            self.assertEqual(load_rows(path), [{"id": 1}, {"id": 2}])

    def test_accepts_str_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "rows.jsonl"
            path.write_text(json.dumps({"id": "a"}) + "\n", encoding="utf-8")
            self.assertEqual(load_rows(str(path)), [{"id": "a"}])

    def test_bad_line_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "rows.jsonl"
            path.write_text("{bad\n", encoding="utf-8")
            with self.assertRaises(json.JSONDecodeError):
                load_rows(path)


if __name__ == "__main__":
    unittest.main()