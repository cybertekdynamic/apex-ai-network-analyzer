import tempfile
import unittest
from pathlib import Path

import main


class SearchLogIdTests(unittest.TestCase):
    def test_search_log_id_parses_hash_and_id_prefix(self) -> None:
        self.assertEqual(main.search_log_id("#42"), 42)
        self.assertEqual(main.search_log_id("  id:105 "), 105)
        self.assertEqual(main.search_log_id("ID: 7"), 7)
        self.assertIsNone(main.search_log_id("#0"))
        self.assertIsNone(main.search_log_id("42"))
        self.assertIsNone(main.search_log_id("port:443"))

    def test_query_logs_filters_exact_id(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = main.Database(str(Path(tmp) / "test.db"))
            db.open()
            try:
                now = main.utc_now_iso()
                with db._write_lock:
                    first_id = int(
                        db._writer.execute(
                            "INSERT INTO logs(received_at, source_host, log_format, raw_message, summary_raw, status) "
                            "VALUES(?, 'fw', 'syslog', 'first event', 'first event', 'open')",
                            (now,),
                        ).lastrowid
                    )
                    second_id = int(
                        db._writer.execute(
                            "INSERT INTO logs(received_at, source_host, log_format, raw_message, summary_raw, status) "
                            "VALUES(?, 'fw', 'syslog', 'second event', 'second event', 'open')",
                            (now,),
                        ).lastrowid
                    )
                rows_hash, _ = db.query_logs(main.LogFilter(q=f"#{first_id}"), status="all", limit=50)
                self.assertEqual([r["id"] for r in rows_hash], [first_id])

                rows_prefix, _ = db.query_logs(main.LogFilter(q=f"id:{second_id}"), status="all", limit=50)
                self.assertEqual([r["id"] for r in rows_prefix], [second_id])
            finally:
                db.close()


if __name__ == "__main__":
    unittest.main()
