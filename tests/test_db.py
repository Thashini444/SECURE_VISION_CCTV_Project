import ast
import sqlite3
import tempfile
import unittest
from pathlib import Path

from securevision.db import APPLICATION_ID, SCHEMA_VERSION, Database, DatabaseError

SRC = Path(__file__).resolve().parents[1] / "src" / "securevision"


class DatabaseTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.path = Path(self._tmp.name) / "sv.db"

    def make(self):
        db = Database(self.path, create=True)
        db.close()

    def test_create_then_open(self):
        self.make()
        db = Database(self.path)
        self.addCleanup(db.close)
        self.assertEqual(db.query("PRAGMA user_version"), [(SCHEMA_VERSION,)])

    def test_missing_database_fails_closed(self):
        with self.assertRaises(DatabaseError):
            Database(self.path)
        self.assertFalse(self.path.exists())

    def test_create_refuses_existing(self):
        self.make()
        with self.assertRaises(DatabaseError):
            Database(self.path, create=True)

    def test_readonly_cannot_write_or_create(self):
        self.make()
        db = Database(self.path, readonly=True)
        self.addCleanup(db.close)
        with self.assertRaises(DatabaseError):
            db.execute("INSERT INTO meta(key, value) VALUES (?, ?)", ("a", "b"))
        with self.assertRaises(DatabaseError):
            Database(self.path, create=True, readonly=True)

    def test_corrupt_file_fails_closed(self):
        self.path.write_bytes(b"this is not a sqlite database" * 50)
        with self.assertRaises(DatabaseError):
            Database(self.path)

    def test_truncated_database_fails_closed(self):
        self.make()
        data = self.path.read_bytes()
        self.path.write_bytes(data[: len(data) // 3])
        with self.assertRaises(DatabaseError):
            Database(self.path)

    def test_foreign_sqlite_file_refused(self):
        con = sqlite3.connect(self.path)
        con.execute("CREATE TABLE t (x)")
        con.commit()
        con.close()
        with self.assertRaises(DatabaseError):
            Database(self.path)

    def test_newer_schema_refused(self):
        self.make()
        con = sqlite3.connect(self.path)
        con.execute("PRAGMA user_version=%d" % (SCHEMA_VERSION + 1))
        con.commit()
        con.close()
        with self.assertRaises(DatabaseError):
            Database(self.path)

    def test_missing_table_refused(self):
        self.make()
        con = sqlite3.connect(self.path)
        con.execute("DROP TABLE health_state")
        con.commit()
        con.close()
        with self.assertRaises(DatabaseError):
            Database(self.path)

    def test_missing_append_only_trigger_refused(self):
        self.make()
        con = sqlite3.connect(self.path)
        con.execute("DROP TRIGGER events_no_delete")
        con.commit()
        con.close()
        with self.assertRaises(DatabaseError):
            Database(self.path)

    def test_application_id_set(self):
        self.make()
        con = sqlite3.connect(self.path)
        self.assertEqual(con.execute("PRAGMA application_id").fetchone()[0], APPLICATION_ID)
        con.close()

    def test_events_and_lifecycle_are_append_only(self):
        self.make()
        db = Database(self.path)
        self.addCleanup(db.close)
        db.execute("INSERT INTO events(seq, event_id, record_json, prev_hash, entry_hash) VALUES (1, ?, ?, ?, ?)", ("e", "{}", "0", "1"))
        db.execute("INSERT INTO lifecycle_records(timestamp_utc, kind, subject, detail) VALUES (?, ?, ?, ?)", ("t", "k", "s", "d"))
        for sql in ("UPDATE events SET event_id='x'", "DELETE FROM events",
                    "UPDATE lifecycle_records SET kind='x'", "DELETE FROM lifecycle_records"):
            with self.assertRaises(DatabaseError, msg=sql):
                db.execute(sql)
        self.assertEqual(db.query("SELECT COUNT(*) FROM events"), [(1,)])

    def test_transaction_rolls_back_on_error(self):
        self.make()
        db = Database(self.path)
        self.addCleanup(db.close)
        with self.assertRaises(RuntimeError):
            with db.transaction() as tx:
                tx.execute("INSERT INTO meta(key, value) VALUES (?, ?)", ("k", "v"))
                raise RuntimeError("boom")
        self.assertEqual(db.query("SELECT COUNT(*) FROM meta"), [(0,)])

    def test_injection_text_is_inert_with_parameters(self):
        self.make()
        db = Database(self.path)
        self.addCleanup(db.close)
        evil = "x'); DROP TABLE meta;--"
        db.execute("INSERT INTO meta(key, value) VALUES (?, ?)", (evil, "v"))
        self.assertEqual(db.query("SELECT key FROM meta WHERE key = ?", (evil,)), [(evil,)])
        self.assertEqual(db.query("SELECT COUNT(*) FROM sqlite_master WHERE name='meta'"), [(1,)])

    def test_errors_do_not_leak_parameters(self):
        self.make()
        db = Database(self.path)
        self.addCleanup(db.close)
        db.execute("INSERT INTO meta(key, value) VALUES (?, ?)", ("dup", "SECRET-VALUE"))
        with self.assertRaises(DatabaseError) as ctx:
            db.execute("INSERT INTO meta(key, value) VALUES (?, ?)", ("dup", "SECRET-VALUE"))
        self.assertNotIn("SECRET-VALUE", str(ctx.exception))


class SqlParameterisationTests(unittest.TestCase):
    """Static check: no SQL passed to execute/query/executemany is built from strings at the call site."""

    def test_no_dynamic_sql_in_source(self):
        offenders = []
        for path in sorted(SRC.glob("*.py")):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)):
                    continue
                if node.func.attr not in {"execute", "executemany", "query", "executescript"} or not node.args:
                    continue
                first = node.args[0]
                dynamic = isinstance(first, (ast.JoinedStr, ast.BinOp)) or (
                    isinstance(first, ast.Call) and isinstance(first.func, ast.Attribute) and first.func.attr in {"format", "join"}
                )
                if dynamic:
                    offenders.append(f"{path.name}:{node.lineno}")
        self.assertEqual(offenders, [])


if __name__ == "__main__":
    unittest.main()
