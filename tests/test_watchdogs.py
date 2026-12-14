import asyncio
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

import main


def filterlog_block(src, port, dst="198.51.100.2"):
    return main.parse_syslog(
        "<134>1 2026-11-24T20:00:00-06:00 OPNsense.local filterlog 123 - - "
        f"82,,,abc,igb0,match,block,in,4,0x0,,64,0,0,DF,6,tcp,60,{src},{dst},40000,{port},0,S,1,,64240,,mss",
        "10.0.0.1",
    )


class FakeClock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


class BurstCorrelatorTest(unittest.TestCase):
    def setUp(self):
        self.clock = FakeClock()
        self.corr = main.BurstCorrelator(clock=self.clock)

    def feed(self, parsed, device_type="firewall", peer="10.0.0.1"):
        return self.corr.observe(parsed, "Edge", device_type, peer)

    def test_port_scan_trips_above_15_distinct_ports_once_per_cooldown(self):
        fired = [f for port in range(1, 16) for f in self.feed(filterlog_block("203.0.113.9", port))]
        fired += [f for _ in range(3) for f in self.feed(filterlog_block("203.0.113.9", 1))]  # repeats, not distinct
        self.assertEqual(fired, [])
        fired = self.feed(filterlog_block("203.0.113.9", 16))
        self.assertEqual(len(fired), 1)
        self.assertEqual((fired[0]["app_name"], fired[0]["ai_severity"], fired[0]["src_ip"]),
                         ("apex-correlator", "High", "203.0.113.9"))
        self.assertEqual(self.feed(filterlog_block("203.0.113.9", 17)), [])  # cooldown
        self.clock.now += main.CORRELATION_COOLDOWN_SECONDS + 1
        self.assertEqual(self.feed(filterlog_block("203.0.113.9", 18)), [])  # old ports left the 120 s window

    def test_port_scan_ignores_internal_sources_and_spread_out_probes(self):
        for port in range(1, 40):
            self.assertEqual(self.feed(filterlog_block("192.168.1.50", port)), [])
        for port in range(1, 40):
            self.clock.now += 10  # only 12 ports fit in any 120 s window
            self.assertEqual(self.feed(filterlog_block("203.0.113.7", port)), [])

    def test_brute_force_trips_on_sixth_failed_login(self):
        line = ("<38>Nov 24 20:00:00 OPNsense sshd[123]: Failed password for root from 203.0.113.5 "
                "port 51122 ssh2")
        results = [self.feed(main.parse_syslog(line, "10.0.0.1")) for _ in range(6)]
        self.assertEqual([len(r) for r in results], [0, 0, 0, 0, 0, 1])
        self.assertEqual(results[-1][0]["src_ip"], "203.0.113.5")

    def test_link_flap_counts_per_switch_within_window(self):
        def flap(peer):
            return self.feed(main.parse_syslog("<189>Nov 24 20:00:00 SG2210 Port 3 link down", peer), "switch", peer)

        self.assertEqual([len(flap("10.0.0.2")) for _ in range(3)], [0, 0, 0])
        self.assertEqual(flap("10.0.0.3"), [])  # another switch has its own window
        self.assertEqual(len(flap("10.0.0.2")), 1)
        self.clock.now += 301 + main.CORRELATION_COOLDOWN_SECONDS
        self.assertEqual(flap("10.0.0.2"), [])


class AssetDiscoveryTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db = main.Database(str(Path(tmp.name) / "test.db"))
        self.db.open()
        self.addCleanup(self.db.close)

    def sightings(self, line, device_type="firewall"):
        return main.asset_sightings(main.parse_syslog(line, "10.0.0.1"), "Edge", device_type, "10.0.0.1",
                                    main.utc_now_iso())

    def test_dhcp_lease_yields_unicast_mac_ip_and_hostname(self):
        found = self.sightings(
            "<30>Nov 24 20:00:00 OPNsense dhcpd[77]: DHCPACK on 192.168.1.50 to AA:BB:CC:00:11:22 (laptop) via igb1"
        )
        self.assertEqual([(s.mac, s.ip, s.hostname) for s in found], [("aa:bb:cc:00:11:22", "192.168.1.50", "laptop")])
        self.assertEqual(self.sightings("<30>Nov 24 20:00:00 OPNsense dhcpd[77]: DHCPACK to 01:00:5e:00:00:01"), [])

    def test_first_sighting_after_warmup_creates_one_finding(self):
        watchdog = main.AssetWatchdog(self.db, None, alerts_enabled=True)
        sighting = main.AssetSighting("aa:bb:cc:00:11:22", "192.168.1.50", "laptop", "Edge", "firewall",
                                      "10.0.0.1", main.utc_now_iso(), "raw")

        async def run():
            watchdog.warmup_until = time.time() + 300
            during = await watchdog.process(sighting)
            watchdog.warmup_until = 0
            first = await watchdog.process(main.AssetSighting(
                "aa:bb:cc:00:11:33", None, None, "Edge", "firewall", "10.0.0.1", main.utc_now_iso(), "raw"))
            again = await watchdog.process(sighting)
            return during, first, again

        during, first, again = asyncio.run(run())
        self.assertIsNone(during)  # learned silently during the warm-up
        self.assertIsNone(again)  # already known
        self.assertEqual((first["app_name"], first["ai_severity"]), ("asset-watchdog", "Medium"))
        self.assertTrue(first["ai_diagnosis"].startswith("New MAC address discovered on network"))
        count = self.db._reader.execute("SELECT COUNT(*) FROM known_assets").fetchone()[0]
        self.assertEqual(count, 2)


class HeartbeatAndBlocklistTest(unittest.TestCase):
    def test_stale_devices_respect_timeout_and_uptime(self):
        hb = main.HeartbeatMonitor({"10.0.0.1": ("OPNsense", "firewall"), "10.0.0.2": ("Switch", "switch")}, 6)
        now = datetime.now(timezone.utc)
        hb.mark(main.iso_utc(now - timedelta(hours=7)), "10.0.0.1")
        self.assertEqual([d["ip"] for d in hb.stale(now)], ["10.0.0.1"])  # never-seen switch: collector too young
        hb.started -= 7 * 3600
        hb.mark(main.iso_utc(now), "10.0.0.1")
        self.assertEqual(hb.stale(now), [{"ip": "10.0.0.2", "label": "Switch", "last_seen": None}])
        self.assertEqual(main.HeartbeatMonitor({"10.0.0.1": ("X", "host")}, 0).stale(), [])

    def test_blocklist_only_lists_recent_public_high_findings(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = main.Database(str(Path(tmp) / "t.db"))
            db.open()
            try:
                now = datetime.now(timezone.utc)
                for src, sev, age in (("8.8.8.8", "High", 1), ("1.1.1.1", "Critical", 8),
                                      ("192.168.1.5", "High", 1), ("9.9.9.9", "Medium", 1)):
                    db.insert_finding({"app_name": "x", "ai_severity": sev, "src_ip": src,
                                       "received_at": main.iso_utc(now - timedelta(days=age))})
                self.assertEqual(db.threat_ips(), ["8.8.8.8"])
            finally:
                db.close()


if __name__ == "__main__":
    unittest.main()
