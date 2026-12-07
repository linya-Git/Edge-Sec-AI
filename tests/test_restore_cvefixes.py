"""CVEfixes SQL dump 流式还原的纯函数与临时库单测（不联网、不用 sqlite3 CLI）。"""
from __future__ import annotations

import gzip
import sqlite3
import tempfile
import unittest
from pathlib import Path

from bench.real.restore_cvefixes import iter_statements, main, restore

DUMP = (
    "PRAGMA foreign_keys=OFF;\n"
    "BEGIN TRANSACTION;\n"
    "CREATE TABLE t (id INTEGER PRIMARY KEY, code TEXT);\n"
    "INSERT INTO t VALUES (1, 'a;b\nc');\n"
    "INSERT INTO t VALUES (2, 'd');\n"
    "COMMIT;\n"
)


def chunked(text: str, size: int):
    for i in range(0, len(text), size):
        yield text[i : i + size]


class StatementsTest(unittest.TestCase):
    def test_split_across_chunks_keeps_semicolon_in_string(self):
        stats: dict = {}
        stmts = list(iter_statements(chunked(DUMP, 5), stats=stats))
        self.assertEqual(len(stmts), 6)
        self.assertIn("'a;b\nc'", stmts[3])
        self.assertEqual(stats["statements"], 6)

    def test_one_char_chunks_with_escaped_quote(self):
        dump = "CREATE TABLE t(x TEXT);\nINSERT INTO t VALUES ('it''s;ok');\n"
        stmts = list(iter_statements(chunked(dump, 1)))
        self.assertEqual(len(stmts), 2)
        self.assertTrue(stmts[1].endswith("'it''s;ok');"))

    def test_unterminated_tail_rejected(self):
        with self.assertRaises(ValueError):
            list(iter_statements(["CREATE TABLE t (x);\nINSERT INTO t VALUES (1"]))


class RestoreTest(unittest.TestCase):
    def test_restore_and_query(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "out.db"
            stats = restore(chunked(DUMP, 3), db, quiet=True)
            self.assertEqual(stats["tables"], 1)
            conn = sqlite3.connect(db)
            rows = conn.execute("SELECT id, code FROM t ORDER BY id").fetchall()
            conn.close()
            self.assertEqual(rows, [(1, "a;b\nc"), (2, "d")])

    def test_gzip_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            gz = Path(tmp) / "dump.sql.gz"
            with gzip.open(gz, "wt", encoding="utf-8") as f:
                f.write(DUMP)
            db = Path(tmp) / "out.db"
            self.assertEqual(main(["--sql", str(gz), "--db", str(db), "--quiet"]), 0)
            conn = sqlite3.connect(db)
            self.assertEqual(conn.execute("SELECT count(*) FROM t").fetchone()[0], 2)
            conn.close()

    def test_existing_db_refused_without_force(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "out.db"
            db.write_text("x", encoding="utf-8")
            with self.assertRaises(FileExistsError):
                restore(iter(["CREATE TABLE t (x);\n"]), db)

    def test_missing_dump_returns_2(self):
        with tempfile.TemporaryDirectory() as tmp:
            code = main(
                ["--sql", str(Path(tmp) / "none.sql"), "--db", str(Path(tmp) / "o.db")]
            )
            self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()