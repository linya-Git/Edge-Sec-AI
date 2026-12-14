"""资产采集测试：JSON/NDJSON 读入、字段校验、标识符归一与去重冲突。"""
import json
import tempfile
import unittest
from pathlib import Path

from engine.connectors.assets import load_assets, parse_assets


class ParseAssetsTest(unittest.TestCase):
    def test_valid_records(self):
        assets = parse_assets([
            {"asset_id": "a1", "kind": "host", "name": "srv", "criticality": "high",
             "identifiers": ["ip:10.0.0.1"]},
        ])
        self.assertEqual(len(assets), 1)
        self.assertEqual(assets[0].identifiers, ("ip:10.0.0.1",))
        self.assertEqual(assets[0].criticality, "high")

    def test_dedupes_identical(self):
        record = {"asset_id": "a1", "kind": "host"}
        self.assertEqual(len(parse_assets([record, dict(record)])), 1)

    def test_rejects_conflicting_duplicate(self):
        with self.assertRaises(ValueError):
            parse_assets([
                {"asset_id": "a1", "kind": "host"},
                {"asset_id": "a1", "kind": "switch"},
            ])

    def test_rejects_unknown_field(self):
        with self.assertRaises(ValueError) as ctx:
            parse_assets([{"asset_id": "a1", "kind": "host", "owner": "x"}])
        self.assertIn("owner", str(ctx.exception))

    def test_rejects_missing_id(self):
        with self.assertRaises(ValueError):
            parse_assets([{"kind": "host"}])

    def test_rejects_bad_identifiers_type(self):
        with self.assertRaises(ValueError):
            parse_assets([{"asset_id": "a1", "kind": "host", "identifiers": "ip:1"}])

    def test_rejects_bad_criticality(self):
        with self.assertRaises(ValueError):
            parse_assets([{"asset_id": "a1", "kind": "host", "criticality": "urgent"}])

    def test_rejects_non_dict_record(self):
        with self.assertRaises(ValueError):
            parse_assets(["not-a-dict"])


class LoadAssetsTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)

    def test_json_array(self):
        path = self.dir / "assets.json"
        path.write_text(json.dumps([
            {"asset_id": "a1", "kind": "host"},
            {"asset_id": "a2", "kind": "switch"},
        ]), encoding="utf-8")
        self.assertEqual(len(load_assets(path)), 2)

    def test_ndjson(self):
        path = self.dir / "assets.ndjson"
        lines = [
            json.dumps({"asset_id": "a1", "kind": "host"}),
            "",
            json.dumps({"asset_id": "a2", "kind": "switch"}),
        ]
        path.write_text("\n".join(lines), encoding="utf-8")
        self.assertEqual(len(load_assets(path)), 2)

    def test_empty_file(self):
        path = self.dir / "empty.json"
        path.write_text("  \n", encoding="utf-8")
        self.assertEqual(load_assets(path), ())

    def test_bad_json_line_names_location(self):
        path = self.dir / "bad.ndjson"
        path.write_text('{"asset_id":"a1","kind":"host"}\n{not json}\n', encoding="utf-8")
        with self.assertRaises(ValueError) as ctx:
            load_assets(path)
        self.assertIn("bad.ndjson", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
