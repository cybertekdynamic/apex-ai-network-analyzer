import asyncio
import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import httpx

import main


class ThreatIntelTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = str(Path(tmp.name) / "threat_intel.json")
        self.intel = main.ThreatIntel(self.path, enabled=True)

    def test_feed_parsers(self):
        drop = '{"cidr":"1.10.16.0/20","sblid":"SBL1"}\n{"cidr":"2.56.192.0/22"}\n{"type":"metadata","records":2}\n'
        self.assertEqual(main.parse_spamhaus_drop(drop), ["1.10.16.0/20", "2.56.192.0/22"])
        feodo = "# Feodo Tracker\n# comment\n50.16.16.211\n\n162.243.103.246 # note\n"
        self.assertEqual(main.parse_ip_blocklist(feodo), ["50.16.16.211", "162.243.103.246"])

    def test_cidr_and_ip_matching_prefers_c2_and_ignores_private_or_broad_entries(self):
        self.intel.load_entries({
            main.SPAMHAUS_FEED: ["1.10.16.0/20", "50.16.0.0/16", "8.0.0.0/4", "10.0.0.0/8"],
            main.FEODO_FEED: ["50.16.16.211", "not-an-ip"],
        })
        self.assertEqual(self.intel.match("1.10.31.255"), (main.SPAMHAUS_FEED, "1.10.31.255"))
        self.assertIsNone(self.intel.match("1.10.32.0"))
        self.assertEqual(self.intel.match("192.168.1.5", "50.16.16.211"), (main.FEODO_FEED, "50.16.16.211"))
        self.assertEqual(self.intel.match("50.16.99.1"), (main.SPAMHAUS_FEED, "50.16.99.1"))
        self.assertIsNone(self.intel.match("9.9.9.9"))  # the /4 entry is rejected as too broad
        self.assertIsNone(self.intel.match("10.1.2.3"))
        self.intel.enabled = False
        self.assertIsNone(self.intel.match("1.10.16.1"))

    def test_refresh_keeps_failed_feed_and_writes_a_reloadable_cache(self):
        self.intel.load_entries({main.FEODO_FEED: ["50.16.16.211"], main.SPAMHAUS_FEED: []})

        def handler(request):
            if "spamhaus" in request.url.host:
                return httpx.Response(200, text='{"cidr":"1.10.16.0/20"}\n')
            return httpx.Response(503)

        real = httpx.AsyncClient
        with mock.patch.object(main.httpx, "AsyncClient",
                               lambda **kw: real(transport=httpx.MockTransport(handler), **kw)):
            result = asyncio.run(self.intel.refresh())
        self.assertEqual((result["status"], result["fetched"]), ("updated", [main.SPAMHAUS_FEED]))
        self.assertEqual(self.intel.match("50.16.16.211")[0], main.FEODO_FEED)  # kept from before

        reloaded = main.ThreatIntel(self.path, enabled=True)
        self.assertTrue(reloaded.load_cache())
        self.assertEqual(reloaded.match("1.10.20.1")[0], main.SPAMHAUS_FEED)
        self.assertEqual(reloaded.match("50.16.16.211")[0], main.FEODO_FEED)

    def test_offline_refresh_never_raises(self):
        def handler(request):
            raise httpx.ConnectError("offline", request=request)

        real = httpx.AsyncClient
        with mock.patch.object(main.httpx, "AsyncClient",
                               lambda **kw: real(transport=httpx.MockTransport(handler), **kw)):
            result = asyncio.run(self.intel.refresh())
        self.assertEqual(result["status"], "error")
        self.assertFalse(Path(self.path).exists())
        self.assertIsNone(self.intel.match("1.10.16.1"))

    def test_intel_hit_elevates_untriaged_event_to_priority_one(self):
        self.intel.load_entries({main.SPAMHAUS_FEED: ["1.10.16.0/20"]})
        parsed = main.parse_syslog(
            "<134>1 2026-11-24T20:00:00-06:00 OPNsense.local filterlog 123 - - "
            "82,,,abc,igb0,match,pass,out,4,0x0,,64,0,0,DF,6,tcp,60,192.168.1.9,1.10.16.5,40000,443,0,S,1,,64240,,mss",
            "10.0.0.1",
        )
        decision = main.assess(parsed, "firewall")
        self.assertFalse(decision.eligible)
        fake = SimpleNamespace(stats=main.PipelineStats())
        with mock.patch.object(main, "THREAT_INTEL", self.intel):
            elevated = main.IngestPipeline._intel_decision(fake, parsed, decision)
        self.assertEqual((elevated.eligible, elevated.priority), (True, 1))
        self.assertIn(main.SPAMHAUS_FEED, elevated.reason)
        self.assertEqual(fake.stats.threat_intel_hits, 1)


class AssetsAndDigestTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db = main.Database(str(Path(tmp.name) / "test.db"))
        self.db.open()
        self.addCleanup(self.db.close)

    def test_assets_listed_newest_first_and_ack_toggles(self):
        now = datetime.now(timezone.utc)
        self.db.upsert_asset("aa:bb:cc:00:00:01", "192.168.1.10", "nas", "Synology", "OPNsense",
                             main.iso_utc(now - timedelta(hours=2)))
        self.db.upsert_asset("aa:bb:cc:00:00:02", "192.168.1.11", None, None, "Switch", main.iso_utc(now))
        assets, total = self.db.list_assets()
        self.assertEqual((total, [a["mac"] for a in assets]), (2, ["aa:bb:cc:00:00:02", "aa:bb:cc:00:00:01"]))
        self.assertFalse(assets[0]["is_acknowledged"])
        self.assertTrue(self.db.set_asset_ack("aa:bb:cc:00:00:01", True)["is_acknowledged"])
        self.assertFalse(self.db.set_asset_ack("aa:bb:cc:00:00:01", False)["is_acknowledged"])
        self.assertIsNone(self.db.set_asset_ack("aa:bb:cc:00:00:09", True))

    def test_digest_due_only_once_inside_the_catch_up_window(self):
        tz = timezone(timedelta(hours=-6))
        at = lambda h, m=0: datetime(2026, 11, 24, h, m, tzinfo=tz)  # noqa: E731
        self.assertFalse(main.digest_due(at(7, 59), 8, None))
        self.assertTrue(main.digest_due(at(8, 0), 8, None))
        self.assertTrue(main.digest_due(at(9, 30), 8, 20261123))
        self.assertFalse(main.digest_due(at(9, 30), 8, 20261124))  # already sent today
        self.assertFalse(main.digest_due(at(14, 0), 8, None))  # missed by too long: wait for tomorrow
        self.assertFalse(main.digest_due(at(8, 0), -1, None))

    def test_digest_stats_fallback_summary_and_discord_post(self):
        now = datetime.now(timezone.utc)
        for sev in ("Critical", "High", "High", "Medium"):
            self.db.insert_finding({"app_name": "x", "ai_severity": sev, "src_ip": "8.8.8.8"})
        self.db.insert_finding({"app_name": "x", "ai_severity": "Critical",
                                "received_at": main.iso_utc(now - timedelta(hours=30))})
        self.db.upsert_asset("aa:bb:cc:00:00:01", None, None, None, "OPNsense", main.iso_utc(now))

        posted = []

        async def post(payload):
            posted.append(payload)

        notifier = SimpleNamespace(enabled=True, post=post)
        ollama = SimpleNamespace(chat=mock.AsyncMock(side_effect=main.OllamaUnavailable("down")))
        enricher = SimpleNamespace(geoip=SimpleNamespace(enabled=False))
        digest = main.DigestService(self.db, enricher, ollama, notifier)
        result = asyncio.run(digest.send())

        stats = result["stats"]
        self.assertEqual((stats["critical_count"], stats["high_count"], stats["new_macs"]), (1, 2, 1))
        self.assertFalse(result["ai_summary"])
        self.assertEqual(result["summary"].count(". "), 2)  # three sentences
        embed = posted[0]["embeds"][0]
        self.assertTrue(embed["title"].startswith("Daily security digest"))
        fields = {f["name"]: f["value"] for f in embed["fields"]}
        self.assertEqual((fields["Critical"], fields["High"], fields["New devices"]), ("1", "2", "1"))
        self.assertEqual(fields["Top blocked countries"], "GeoIP not configured")

    def test_digest_uses_ollama_summary_when_available(self):
        ollama = SimpleNamespace(chat=mock.AsyncMock(return_value="One. Two. Three."))
        digest = main.DigestService(self.db, SimpleNamespace(geoip=SimpleNamespace(enabled=False)), ollama,
                                    SimpleNamespace(enabled=True))
        stats = asyncio.run(digest.compute())
        summary, ai = asyncio.run(digest.summarize(stats))
        self.assertEqual((summary, ai), ("One. Two. Three.", True))
        prompt = ollama.chat.call_args.args[0][1]["content"]
        self.assertIn('"total_events"', prompt)
        self.assertEqual(json.loads(prompt.split("\n", 1)[1])["new_macs"], 0)


if __name__ == "__main__":
    unittest.main()
