import asyncio
import io
import json
import tarfile
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

import httpx

import main


SOURCE = "45.33.32.156"
DESTINATION = "10.20.1.20"


class GeoMapApiTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db = main.Database(str(Path(self.tmp.name) / "alerts.db"))
        self.db.open()
        self.addCleanup(self.db.close)
        self.db.save_rule("inventory", main.InventoryInput(
            ip_or_cidr=DESTINATION, friendly_name="Application server",
        ).model_dump())
        self.geoip = mock.Mock()
        self.geoip.country_reader = object()
        self.geoip.enabled = True
        self.geoip.lookup.return_value = (
            {"iso_code": "US", "name": "United States", "city": "Example",
             "location": {"latitude": 40.7, "longitude": -74.0}},
            {"org": "Example ISP"},
        )
        self.db.geoip = self.geoip
        self.state = main.AppState()
        self.state.db = self.db
        self.state.enricher = mock.Mock()
        self.state.enricher.geoip = self.geoip
        self.patch_state = mock.patch.object(main, "STATE", self.state)
        self.patch_state.start()
        self.addCleanup(self.patch_state.stop)
        self.client = httpx.AsyncClient(
            transport=httpx.ASGITransport(app=main.app), base_url="http://test",
        )
        self.addAsyncCleanup(self.client.aclose)

    def add_log(self, *, source=SOURCE, destination=DESTINATION, severity="High", category="firewall_ids",
                app_name="suricata", summary="External attack signature", count=3):
        now = main.utc_now_iso()
        with self.db._write_lock:
            cur = self.db._writer.execute(
                "INSERT INTO logs(received_at, log_format, app_name, src_ip, dst_ip, summary_raw, raw_message, "
                "triaged, ai_severity, status, log_category, hit_count, occurrence_count, country_code, country_name, "
                "city, asn_org, src_lat, src_lon) VALUES(?, 'suricata', ?, ?, ?, ?, ?, 1, ?, 'open', ?, ?, ?, "
                "'US', 'United States', 'Example', 'Example ISP', 40.7, -74.0)",
                (now, app_name, source, destination, summary, summary, severity, category, count, count),
            )
        return int(cur.lastrowid)

    async def test_geo_map_aggregates_public_to_internal_flows_and_honors_block_filter(self):
        self.add_log()
        self.db._writer.execute(
            "INSERT INTO active_blocks(ip, reason, severity, blocked_at, expires_at, auto_blocked) "
            "VALUES(?, 'test', 'High', ?, ?, 0)",
            (SOURCE, main.utc_now_iso(), main.iso_utc(datetime.now(timezone.utc) + timedelta(hours=1))),
        )
        response = await self.client.get("/api/geo-map?hours=24")
        self.assertEqual(response.status_code, 200, response.text)
        data = response.json()
        self.assertTrue(data["geoip_available"])
        self.assertFalse(data["maxmind_configured"])
        self.assertEqual(data["origins"][0]["event_count"], 1)
        self.assertEqual(data["origins"][0]["occurrence_sum"], 3)
        self.assertTrue(data["origins"][0]["is_blocked"])
        self.assertEqual(data["flows"][0]["dest_ip"], DESTINATION)
        self.assertEqual(data["flows"][0]["target_name"], "Application server")
        hidden = await self.client.get("/api/geo-map?hours=24&hide_blocked=true")
        self.assertEqual(hidden.json()["origins"], [])

    async def test_geo_map_includes_wan_isp_and_outbound_egress_flows(self):
        wan_ip = "93.184.216.34"
        outbound_ip = "1.1.1.1"
        self.db.save_rule("inventory", main.InventoryInput(
            ip_or_cidr=wan_ip, friendly_name="Main ISP WAN", protected_from_block=True,
        ).model_dump())
        # Inbound to WAN/ISP IP (public -> public WAN) and outbound egress (internal -> public)
        self.add_log(source=SOURCE, destination=wan_ip, summary="Inbound WAN scan")
        self.add_log(source=DESTINATION, destination=outbound_ip, summary="Outbound C2 beacon")

        response = await self.client.get("/api/geo-map?hours=24")
        self.assertEqual(response.status_code, 200, response.text)
        data = response.json()
        origin_ips = {o["src_ip"] for o in data["origins"]}
        self.assertEqual(origin_ips, {SOURCE, outbound_ip})
        flow_targets = {(f["src_ip"], f["dest_ip"], f["target_name"]) for f in data["flows"]}
        self.assertIn((SOURCE, wan_ip, "Main ISP WAN"), flow_targets)
        self.assertIn((outbound_ip, DESTINATION, "Application server"), flow_targets)

    async def test_all_time_map_and_timeline_include_older_retained_events(self):
        log_id = self.add_log()
        old = main.iso_utc(datetime.now(timezone.utc) - timedelta(days=40))
        self.db._writer.execute("UPDATE logs SET received_at=?, last_seen=NULL WHERE id=?", (old, log_id))
        mapped = await self.client.get("/api/geo-map?hours=0")
        self.assertEqual(mapped.status_code, 200, mapped.text)
        self.assertEqual(mapped.json()["origins"][0]["occurrence_sum"], 3)
        timeline = await self.client.get("/api/timeline?hours=0")
        self.assertEqual(timeline.status_code, 200, timeline.text)
        self.assertEqual(timeline.json()["totals"]["total_events"], 3)
        self.assertLessEqual(timeline.json()["hours"], 720)

    async def test_bulk_resolve_and_signature_group_actions(self):
        first = self.add_log(summary="Repeated IDS signature")
        second = self.add_log(summary="Repeated IDS signature", count=2)
        self.db._writer.execute(
            "INSERT INTO active_blocks(ip, reason, severity, blocked_at, expires_at, auto_blocked) "
            "VALUES(?, 'test', 'High', ?, ?, 0)",
            (SOURCE, main.utc_now_iso(), main.iso_utc(datetime.now(timezone.utc) + timedelta(hours=1))),
        )
        grouped = await self.client.get("/api/logs/grouped")
        self.assertEqual(grouped.status_code, 200, grouped.text)
        self.assertEqual(len(grouped.json()["groups"]), 1)
        future = main.iso_utc(datetime.now(timezone.utc) + timedelta(days=1))
        ranged = await self.client.get("/api/logs/grouped", params={
            "time_start": future,
            "time_end": main.iso_utc(datetime.now(timezone.utc) + timedelta(days=2)),
        })
        self.assertEqual(ranged.status_code, 200, ranged.text)
        self.assertEqual(ranged.json()["groups"], [])
        group = grouped.json()["groups"][0]
        self.assertEqual(group["event_count"], 5)
        updated = await self.client.post(
            f"/api/logs/groups/{group['group_id']}/status", json={"status": "acknowledged"},
        )
        self.assertEqual(updated.json()["updated"], 2)
        resolved = await self.client.post("/api/logs/bulk-resolve-blocked")
        self.assertEqual(resolved.json()["resolved"], 2)
        self.assertEqual(self.db.get_log(first)["finding_status"], "resolved")
        self.assertEqual(self.db.get_log(second)["finding_status"], "resolved")


class MaxMindMultiEditionTests(unittest.TestCase):
    @staticmethod
    def archive(edition):
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
            payload = (edition + " test database").encode()
            info = tarfile.TarInfo(f"{edition}_2026/ {edition}.mmdb".replace("/ ", "/"))
            info.size = len(payload)
            archive.addfile(info, io.BytesIO(payload))
        return buffer.getvalue()

    def test_updater_downloads_city_and_asn_with_auth_and_redirects(self):
        with tempfile.TemporaryDirectory() as temp:
            city_path = str(Path(temp) / "geoip" / "GeoLite2-City.mmdb")
            asn_path = str(Path(temp) / "geoip" / "GeoLite2-ASN.mmdb")
            client = mock.AsyncMock()

            async def get(url, auth):
                edition = "GeoLite2-City" if "GeoLite2-City" in url else "GeoLite2-ASN"
                response = mock.Mock(status_code=200, content=self.archive(edition))
                response.raise_for_status.return_value = None
                return response

            client.get.side_effect = get
            context = mock.MagicMock()
            context.__aenter__ = mock.AsyncMock(return_value=client)
            context.__aexit__ = mock.AsyncMock(return_value=None)
            with mock.patch.object(main, "GEOIP_CITY_DB", city_path), \
                 mock.patch.object(main, "DB_PATH", str(Path(temp) / "alerts.db")), \
                 mock.patch.object(main, "geoip2_database", None), \
                 mock.patch.object(main.httpx, "AsyncClient", return_value=context) as make_client:
                result = asyncio.run(main.update_maxmind_databases(True, "account", "license"))
            self.assertEqual(result["status"], "updated")
            self.assertEqual(set(result["updated"]), {"GeoLite2-City", "GeoLite2-ASN"})
            self.assertTrue(Path(city_path).is_file())
            self.assertTrue(Path(asn_path).is_file())
            self.assertEqual(client.get.await_count, 2)
            self.assertTrue(make_client.call_args.kwargs["follow_redirects"])
            self.assertEqual(client.get.await_args_list[0].kwargs["auth"], ("account", "license"))


if __name__ == "__main__":
    unittest.main()
