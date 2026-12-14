import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import main


class SystemFilterTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db = main.Database(str(Path(tmp.name) / "test.db"))
        self.db.open()
        self.addCleanup(self.db.close)

    def add_event(self, label, role, fmt="raw", triaged=0, host=None):
        self.db._writer.execute(
            "INSERT INTO logs (received_at, raw_message, log_format, device_label, device_type, triaged, source_host) "
            "VALUES (?, '', ?, ?, ?, ?, ?)",
            (main.utc_now_iso(), fmt, label, role, triaged, host),
        )

    def test_catalog_is_global_but_findings_match_the_exact_badge(self):
        self.add_event("Edge & Core", "firewall", triaged=2)
        self.add_event("Edge & Core", "firewall")
        self.add_event("Edge", "firewall", triaged=2)
        self.assertEqual(self.db.stats()["device_labels"], ["Edge", "Edge & Core"])
        self.add_event("all", "host")
        self.assertEqual(self.db.stats()["device_labels"], ["Edge", "Edge & Core", "all"])

        f = main._build_filter(device_label="Edge & Core", triage_scope="findings")
        rows, _ = self.db.query_logs(f)
        self.assertEqual([r["device_label"] for r in rows], ["Edge & Core"])
        self.assertEqual(self.db.chat_digest(f)["matched"]["rows"], 1)
        self.assertEqual(len(self.db.query_logs(main._build_filter(device_label="all"))[0]), 1)

    def test_legacy_badges_are_selectable_before_backfill(self):
        self.add_event(None, None, fmt="filterlog")
        self.add_event("", "switch")
        with patch.dict(main.DEVICE_MAP, clear=True):
            rows, _ = self.db.query_logs()
            badges = sorted(r["device_label"] for r in rows)
            self.assertEqual(self.db.stats()["device_labels"], badges)
            for label in badges:
                matches, _ = self.db.query_logs(main._build_filter(device_label=label))
                self.assertEqual([r["device_label"] for r in matches], [label])
            self.db.backfill_devices()
            self.assertEqual(self.db.stats()["device_labels"], badges)

    def test_hosts_sharing_a_generic_badge_are_listed_and_filtered_one_by_one(self):
        for host, triaged in (("Tower", 2), ("Tower", 0), ("proxmox", 0), ("homeassistant", 0), ("", 0), (None, 0)):
            self.add_event("Network Host", "host", triaged=triaged, host=host)
        self.add_event("OPNsense Firewall", "firewall", fmt="filterlog", host="OPNsense.localdomain")
        stats = self.db.stats()
        self.assertEqual(stats["device_labels"], ["Network Host", "OPNsense Firewall"])
        self.assertEqual(stats["source_hosts"], ["homeassistant", "OPNsense.localdomain", "proxmox", "Tower"])

        rows, _ = self.db.query_logs(main._build_filter(source_host="Tower"))
        self.assertEqual([r["source_host"] for r in rows], ["Tower", "Tower"])
        findings = main._build_filter(source_host="Tower", triage_scope="findings")
        self.assertEqual(self.db.chat_digest(findings)["matched"]["rows"], 1)
        self.assertEqual(len(self.db.query_logs(main._build_filter(device_label="Network Host"))[0]), 6)
        with patch.object(main, "SOURCE_HOSTS_MAX", 2):
            self.assertEqual(len(self.db.stats()["source_hosts"]), 2)
