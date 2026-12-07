"""CVEfixes 加载器的纯函数与临时 SQLite 单测（不联网、不下载数据）。"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from bench.real.fetch_cvefixes import (
    CvefixesError,
    build_cases,
    check_schema,
    is_modify,
    main,
    normalize_cwe,
    parse_parents,
    repo_slug,
)

SCHEMA = """
CREATE TABLE cve (cve_id TEXT PRIMARY KEY, description TEXT);
CREATE TABLE fixes (cve_id TEXT, hash TEXT, repo_url TEXT);
CREATE TABLE commits (hash TEXT, repo_url TEXT, parents TEXT, author_date TEXT);
CREATE TABLE file_change (
  file_change_id INTEGER PRIMARY KEY, hash TEXT, filename TEXT, old_path TEXT,
  new_path TEXT, change_type TEXT, diff TEXT, diff_parsed TEXT,
  num_lines_added INTEGER, num_lines_deleted INTEGER, code_after TEXT,
  code_before TEXT, nloc INTEGER, complexity REAL, token_count INTEGER,
  programming_language TEXT
);
CREATE TABLE cwe_classification (cve_id TEXT, cwe_id TEXT);
"""


def seed_db(path: Path) -> None:
    conn = sqlite3.connect(path)
    conn.executescript(SCHEMA)
    before = "x = 1\n" * 120
    after = "x = 2\n" * 120
    diff = "@@ -10,1 +10,2 @@\n-x = 1\n+x = 2"
    conn.execute("INSERT INTO cve VALUES ('CVE-2020-1', 'SQL injection in query builder')")
    conn.execute("INSERT INTO cve VALUES ('CVE-2020-2', 'SQL injection and command injection')")
    conn.execute("INSERT INTO fixes VALUES ('CVE-2020-1','h1','https://github.com/acme/app')")
    conn.execute("INSERT INTO fixes VALUES ('CVE-2020-2','h2','https://github.com/acme/app')")
    conn.execute("INSERT INTO commits VALUES ('h1','https://github.com/acme/app',\"['p1']\",'2020-01-01')")
    conn.execute("INSERT INTO commits VALUES ('h2','https://github.com/acme/app','p2','2020-01-02')")
    rows = [
        # 正常一条
        (1, "h1", "app/db.py", "app/db.py", "app/db.py", "ModificationType.MODIFY", diff,
         None, 1, 1, after, before, 100, 1.0, 50, "Python"),
        # 同一路径重复行，应被去重
        (2, "h1", "app/db.py", "app/db.py", "app/db.py", "modified", diff,
         None, 1, 1, after, before, 100, 1.0, 50, "Python"),
        # 多类 CWE，应跳过
        (3, "h2", "app/db.py", "app/db.py", "app/db.py", "modified", diff,
         None, 1, 1, after, before, 100, 1.0, 50, "Python"),
        # 测试路径，应跳过
        (4, "h1", "tests/test_db.py", "tests/test_db.py", "tests/test_db.py",
         "modified", diff, None, 1, 1, after, before, 100, 1.0, 50, "Python"),
        # 非 Python，SQL 就过滤
        (5, "h1", "src/main.c", "src/main.c", "src/main.c", "modified", diff,
         None, 1, 1, after, before, 100, 1.0, 50, "C"),
        # change_type 不是 modified，应跳过
        (6, "h1", "app/new.py", None, "app/new.py", "added", diff,
         None, 1, 1, after, before, 100, 1.0, 50, "Python"),
    ]
    conn.executemany("INSERT INTO file_change VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", rows)
    conn.execute("INSERT INTO cwe_classification VALUES ('CVE-2020-1','CWE-89')")
    conn.execute("INSERT INTO cwe_classification VALUES ('CVE-2020-2','CWE-89')")
    conn.execute("INSERT INTO cwe_classification VALUES ('CVE-2020-2','CWE-78')")
    conn.commit()
    conn.close()


class NormalizeTest(unittest.TestCase):
    def test_cwe_forms(self):
        self.assertEqual(normalize_cwe(89), "CWE-89")
        self.assertEqual(normalize_cwe("89"), "CWE-89")
        self.assertEqual(normalize_cwe("cwe-89"), "CWE-89")
        self.assertIsNone(normalize_cwe(None))

    def test_change_type_enum_and_plain(self):
        self.assertTrue(is_modify("ModificationType.MODIFY"))
        self.assertTrue(is_modify("modified"))
        self.assertFalse(is_modify("ModificationType.ADD"))
        self.assertFalse(is_modify("ModificationType.DELETE"))
        self.assertFalse(is_modify(None))

    def test_parse_parents(self):
        self.assertEqual(parse_parents("['a','b']"), ["a", "b"])
        self.assertEqual(parse_parents("[]"), [])
        self.assertEqual(parse_parents(""), [])

    def test_repo_slug(self):
        self.assertEqual(repo_slug("https://github.com/acme/app.git"), "acme/app")
        self.assertEqual(repo_slug("https://gitlab.com/a/b"), "a/b")
        self.assertEqual(repo_slug(""), "unknown")


class SchemaTest(unittest.TestCase):
    def test_empty_db_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "empty.db"
            sqlite3.connect(db).close()
            conn = sqlite3.connect(db)
            with self.assertRaises(CvefixesError):
                check_schema(conn)
            conn.close()

    def test_missing_column_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "bad.db"
            conn = sqlite3.connect(db)
            conn.executescript(SCHEMA)
            conn.execute("ALTER TABLE file_change RENAME TO file_change_old")
            conn.execute("CREATE TABLE file_change (hash TEXT)")
            conn.commit()
            with self.assertRaises(CvefixesError):
                check_schema(conn)
            conn.close()


class BuildCasesTest(unittest.TestCase):
    def _build(self, tmp: Path, **kwargs):
        db = tmp / "CVEfixes.db"
        seed_db(db)
        conn = sqlite3.connect(db)
        cases, stats = build_cases(
            conn,
            per_type=5,
            max_bytes=200_000,
            corpus_dir=tmp / "corpus",
            **kwargs,
        )
        conn.close()
        return cases, stats

    def test_filters_and_writes_corpus(self):
        with tempfile.TemporaryDirectory() as tmp:
            cases, stats = self._build(Path(tmp))
            self.assertEqual(len(cases), 1)
            case = cases[0]
            self.assertEqual(case["vuln_type"], "SQL注入")
            self.assertEqual(case["advisory"], "CVE-2020-1")
            self.assertEqual(case["repo"], "acme/app")
            self.assertEqual(case["parent"], "p1")
            self.assertEqual(case["changed_lines"]["vulnerable"], [10])
            self.assertEqual(stats["dup_skip"], 1)
            self.assertEqual(stats["cwe_multi"], 1)
            self.assertEqual(stats["path_skip"], 1)
            self.assertEqual(stats["change_skip"], 1)  # added 那一条
            vuln = (Path(tmp) / "corpus" / case["id"] / "vulnerable.py").read_bytes()
            fixed = (Path(tmp) / "corpus" / case["id"] / "fixed.py").read_bytes()
            self.assertEqual(case["vulnerable"]["sha256"], hashlib.sha256(vuln).hexdigest())
            self.assertEqual(case["fixed"]["sha256"], hashlib.sha256(fixed).hexdigest())
            self.assertNotEqual(vuln, fixed)

    def test_hint_filter_can_reject(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "CVEfixes.db"
            seed_db(db)
            conn = sqlite3.connect(db)
            conn.execute("UPDATE cve SET description='unrelated text'")
            conn.commit()
            cases, stats = build_cases(
                conn, per_type=5, max_bytes=200_000, corpus_dir=Path(tmp) / "corpus"
            )
            conn.close()
            self.assertEqual(cases, [])
            self.assertEqual(stats["hint_miss"], 1)

    def test_existing_manifest_dedup(self):
        with tempfile.TemporaryDirectory() as tmp:
            manifest = Path(tmp) / "manifest.json"
            manifest.write_text(
                json.dumps(
                    {
                        "cases": [
                            {"repo": "acme/app", "commit": "h1", "path": "app/db.py",
                             "advisory": "CVE-2020-1"}
                        ]
                    }
                ),
                encoding="utf-8",
            )
            cases, stats = self._build(Path(tmp), existing_manifest=manifest)
            self.assertEqual(cases, [])
            self.assertEqual(stats["existing_skip"], 1)


class MainTest(unittest.TestCase):
    def test_missing_db_returns_2(self):
        with tempfile.TemporaryDirectory() as tmp:
            code = main(
                [
                    "--db", str(Path(tmp) / "none.db"),
                    "--out", str(Path(tmp) / "out.json"),
                    "--corpus", str(Path(tmp) / "corpus"),
                ]
            )
            self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()