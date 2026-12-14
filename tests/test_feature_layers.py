import asyncio
import json
import sqlite3
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import httpx

import main


PUBLIC = "45.33.32.156"
OTHER = "93.184.216.34"
class FeatureCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = str(Path(self.tmp.name) / "alerts.db")
        self.db = main.Database(self.path)
        self.db.open()
        self.addCleanup(self.db.close)
        self.pipeline = main.IngestPipeline(self.db, main.TriageManager(self.db, mock.Mock()))
        self.now = datetime.now(timezone.utc)

    def ingest(self, raw, peer="10.20.1.20", at=None):
        with mock.patch.object(main, "datetime", wraps=datetime) as clock:
            clock.now.return_value = at or self.now
            self.pipeline.submit(raw, peer)
        item = self.pipeline.inbox.get_nowait()
        log_id, merged = self.db.store_many([item])[0]
        return self.db.get_log(log_id), merged

    def auth(self, ip=PUBLIC, host="nextcloud", app="nextcloud", at=None):
        return self.ingest(f"<28>Dec  8 12:00:00 {host} {app}: failed login for user admin from {ip}", at=at)

    def ids(self, ip=PUBLIC, priority=2, at=None):
        eve = {"event_type": "alert", "src_ip": ip, "dest_ip": "10.20.1.20", "dest_port": 443, "proto": "TCP",
               "alert": {"signature": "External IDS detection", "severity": priority, "signature_id": 123}}
        return self.ingest("<28>Dec  8 12:00:00 OPNsense.internal suricata: " + json.dumps(eve),
                           peer="10.20.0.1", at=at)

    def test_migrations_preserve_data_rules_counts_and_are_idempotent(self):
        self.assertEqual(self.db.feature_rows("inventory"), [])
        self.assertEqual(self.db.feature_rows("labels"), [])
        self.db.save_rule("inventory", main.InventoryInput(
            ip_or_cidr="10.20.1.20", friendly_name="User-configured server",
        ).model_dump())
        row, _ = self.auth()
        self.db._writer.execute("UPDATE logs SET occurrence_count=9, hit_count=9 WHERE id=?", (row["id"],))
        rule, _ = self.db.add_mute("nginx", "known health check")
        self.db.configure_suppression(rule.id, False, None)
        self.db._writer.execute("DELETE FROM label_overrides")
        main.Database._migrate(self.db._writer)
        main.Database._migrate(self.db._writer)
        self.assertEqual(self.db.get_log(row["id"])["occurrence_count"], 9)
        self.assertFalse(self.db.list_mutes()[0]["enabled"])
        self.assertEqual(self.db.feature_rows("labels"), [])
        self.assertEqual(self.db.feature_rows("inventory")[0]["friendly_name"], "User-configured server")
        self.assertEqual(self.db._reader.execute("PRAGMA journal_mode").fetchone()[0], "wal")
        self.assertEqual(self.db._reader.execute("PRAGMA foreign_key_check").fetchall(), [])

    def test_sliding_window_extends_and_acknowledged_or_expired_starts_new_row(self):
        first, merged = self.auth()
        self.assertFalse(merged)
        second, merged = self.auth(at=self.now + timedelta(seconds=899))
        third, again = self.auth(at=self.now + timedelta(seconds=1798))
        self.assertTrue(merged and again)
        self.assertEqual(first["id"], third["id"])
        self.assertEqual((third["occurrence_count"], third["hit_count"]), (3, 3))
        self.assertEqual(third["first_seen"], first["received_at"])
        self.assertEqual(third["last_seen"], main.iso_utc(self.now + timedelta(seconds=1798)))
        self.db.set_finding_status(first["id"], "acknowledged")
        new, merged = self.auth(at=self.now + timedelta(seconds=1800))
        self.assertFalse(merged)
        newest, merged = self.auth(at=self.now + timedelta(seconds=2701))
        self.assertFalse(merged)
        self.assertNotEqual(new["id"], newest["id"])

    def test_normalization_masks_uuid_request_id_digits_and_timestamp_but_not_error_kind(self):
        def event(request, uuid, digits, timestamp, error="timeout"):
            return f'<28>Dec  8 12:00:00 host daemon: {error} request_id="{request}" uuid={uuid} worker{digits} at {timestamp}'
        first, _ = self.ingest(event("abcXYZ", "123e4567-e89b-12d3-a456-426614174000", 12, "2026-12-08T12:30:00Z"))
        repeat, merged = self.ingest(event("different", "f23e4567-eeee-12d3-ab56-426614174099", 98, "2026-12-09T01:20:00Z"))
        self.assertTrue(merged)
        self.assertEqual(first["dedup_key"], repeat["dedup_key"])
        _, merged = self.ingest(event("abc", "f23e4567-eeee-12d3-ab56-426614174099", 98, "2026-12-09T01:20:00Z", "disk failure"))
        self.assertFalse(merged)

    def test_firewall_key_ignores_source_port_but_keeps_destination_port(self):
        def raw(sport, dport):
            return ("<134>1 2026-12-08T12:00:00Z OPNsense.internal filterlog 1 - - "
                    f"82,,,abc,igb0,match,block,in,4,0x0,,64,0,0,DF,6,tcp,60,{PUBLIC},10.20.1.20,{sport},{dport},0,S")
        first, _ = self.ingest(raw(4000, 22))
        repeat, merged = self.ingest(raw(5000, 22))
        self.assertTrue(merged)
        self.assertEqual(repeat["id"], first["id"])
        _, merged = self.ingest(raw(5000, 443))
        self.assertFalse(merged)

    def test_application_auth_formats_supply_correlation_source_ip(self):
        messages = [
            ("nextcloud", json.dumps({"remoteAddr": PUBLIC, "message": "Login failed: admin"})),
            ("nextcloud", f"Login failed: admin (Remote IP: {PUBLIC})"),
            ("homeassistant", f"Login attempt or request with invalid authentication from {PUBLIC}"),
        ]
        for app, message in messages:
            with self.subTest(app=app, message=message):
                row, _ = self.ingest(f"<28>Dec  8 12:00:00 {app} {app}: {message}")
                self.assertEqual(row["src_ip"], PUBLIC)
                self.assertEqual(row["log_category"], "auth_access")

    def test_correlation_links_sources_once_elevates_and_does_not_reopen_without_new_events(self):
        fw, _ = self.ids()
        auth, _ = self.auth()
        [log_id] = self.db.correlate_attacks(self.now)
        row = self.db.get_log(log_id)
        self.assertTrue(row["queued"])
        self.assertEqual(row["ai_severity"], "Critical")
        incident = self.db.incident(row["correlated_incident_id"])
        self.assertEqual({e["log_id"] for e in incident["timeline"]}, {fw["id"], auth["id"]})
        self.assertEqual(self.db.correlate_attacks(self.now), [])
        self.db.set_finding_status(log_id, "resolved")
        self.assertEqual(self.db.correlate_attacks(self.now), [])
        self.auth(at=self.now + timedelta(seconds=1))
        self.assertEqual(len(self.db.correlate_attacks(self.now + timedelta(seconds=1))), 1)

    def test_unrelated_external_addresses_and_outside_window_do_not_correlate(self):
        self.ids(PUBLIC, at=self.now - timedelta(seconds=901))
        self.auth(PUBLIC)
        self.ids(OTHER)
        self.assertEqual(self.db.correlate_attacks(self.now), [])
        self.ids("10.20.6.30")
        self.auth("10.20.6.30", host="homeassistant", app="homeassistant")
        self.assertEqual(self.db.correlate_attacks(self.now), [])

    def test_correlated_timeline_reaches_ollama_and_priority_upgrade_requeues_once(self):
        self.ids(priority=3)
        self.auth()
        [log_id] = self.db.correlate_attacks(self.now)
        reply = json.dumps({
            "severity": "Low", "attack_vector": "Reconnaissance / Port Scan", "diagnosis": "Related scan and login.",
            "root_cause": "Possible coordinated probing.", "fix_steps": [
                "Review the authentication failure timestamps.", "Verify the source address in Suricata logs."],
            "false_positive_likelihood": "Low",
        })
        ollama = SimpleNamespace(chat=mock.AsyncMock(return_value=reply), num_ctx=8192)
        enricher = main.Enricher(main.ReverseDNS("off"), main.GeoIP("", ""))
        analyst = main.Analyst(ollama, self.db, enricher)
        verdict = asyncio.run(analyst.analyze(self.db.get_log(log_id)))
        prompt = ollama.chat.call_args.args[0][-1]["content"]
        self.assertIn("UNTRUSTED_MULTI_SOURCE_TIMELINE", prompt)
        self.assertIn("OPNsense.internal", prompt)
        self.assertIn("nextcloud", prompt)
        self.assertEqual(verdict.severity, "High")
        self.db.save_triage(log_id, verdict.model_dump())
        self.ids(priority=1, at=self.now + timedelta(seconds=1))
        self.assertEqual(self.db.correlate_attacks(self.now + timedelta(seconds=1)), [log_id])
        self.assertEqual(self.db.get_log(log_id)["ai_severity"], "Critical")
        self.assertEqual(self.db.correlate_attacks(self.now + timedelta(seconds=1)), [])

    def test_normalized_auth_group_keeps_each_attacker_as_correlation_evidence(self):
        one, _ = self.auth(PUBLIC)
        two, merged = self.auth(OTHER)
        self.assertTrue(merged)
        self.assertEqual(one["id"], two["id"])
        self.assertTrue(two["source_ip_ambiguous"])
        self.assertIsNone(main.auto_block_target(two))
        self.ids(OTHER)
        [log_id] = self.db.correlate_attacks(self.now)
        self.assertEqual(self.db.get_log(log_id)["src_ip"], OTHER)

    def test_heartbeat_disabled_by_default_single_alert_and_recovery(self):
        self.auth()
        sources = self.db.feature_rows("sources")
        self.assertTrue(sources)
        self.assertTrue(all(not s["enabled"] for s in sources))
        self.assertEqual(self.db.check_heartbeats(self.now + timedelta(days=1)), [])
        source = next(s for s in sources if s["source_key"].startswith("app:"))
        self.db.update_source(source["source_key"], {"display_name": "Nextcloud", "expected_interval_sec": 60, "enabled": True})
        [log_id] = self.db.check_heartbeats(self.now + timedelta(seconds=61))
        self.assertEqual(self.db.get_log(log_id)["log_category"], "app_service")
        self.assertEqual(self.db.check_heartbeats(self.now + timedelta(seconds=100)), [])
        self.auth(at=self.now + timedelta(seconds=101))
        self.assertEqual(self.db.get_log(log_id)["finding_status"], "resolved")
        resumed = next(s for s in self.db.feature_rows("sources") if s["source_key"] == source["source_key"])
        self.assertFalse(resumed["alerted"])
        self.assertEqual(len(self.db.check_heartbeats(self.now + timedelta(seconds=162))), 1)

    def test_geoip_intel_and_assets_persist_and_home_assistant_override_is_configurable(self):
        self.db.save_rule("inventory", main.InventoryInput(
            ip_or_cidr="10.20.1.20", friendly_name="Application server",
        ).model_dump())
        self.db.save_rule("labels", main.LabelRuleInput(
            match_field="source_host", match_value="homeassistant", label="Home Assistant", category="app_service",
        ).model_dump())
        self.db.geoip = SimpleNamespace(lookup=lambda ip: ({"iso_code": "US", "name": "United States", "city": "Example"},
                                                          {"number": 1, "org": "Example ASN"}))
        intel = main.ThreatIntel(enabled=True)
        intel.load_entries({"Test": [PUBLIC]})
        with mock.patch.object(main, "THREAT_INTEL", intel):
            row, _ = self.ids()
        self.assertEqual((row["country_code"], row["city"], row["asn_org"], row["threat_intel_hit"]),
                         ("US", "Example", "Example ASN", "Test"))
        self.assertIn("Application server", {a["friendly_name"] for a in row["asset_context"]})
        ha, _ = self.ingest("<28>Dec  8 12:00:00 homeassistant custom: service error", "10.20.6.30")
        self.assertEqual((ha["device_label"], ha["log_category"]), ("Home Assistant", "app_service"))
        auth, _ = self.auth(host="homeassistant", app="homeassistant")
        self.assertEqual(auth["log_category"], "auth_access")
        self.assertEqual(self.db.assets_for("Multiple sources", None, ""), [])
        self.db.save_rule("labels", main.LabelRuleInput(
            match_field="app_name", match_value="App With Spaces", label="Exact label").model_dump())
        self.assertIsNone(self.db.label_for({"app_name": "Other With Spaces"}))
        self.assertEqual(self.db.label_for({"app_name": "app with spaces"})["label"], "Exact label")

    def test_digest_includes_service_warnings_from_any_sender(self):
        self.ingest("<28>Dec  8 12:00:00 example-server nginx: upstream connection error", peer="10.30.0.10")
        warnings = self.db.digest_counts()["service_warnings"]
        self.assertEqual([(row["source_host"], row["app_name"]) for row in warnings], [("example-server", "nginx")])

    def test_suppression_toggle_expiration_and_legacy_delete(self):
        row, _ = self.auth()
        rule, _ = self.db.add_mute("nextcloud", "failed login")
        self.db.apply_mute_rule(rule)
        self.assertTrue(self.db.get_log(row["id"])["muted"])
        self.db.configure_suppression(rule.id, False, None)
        self.assertFalse(self.db.get_log(row["id"])["muted"])
        expiry = main.iso_utc(datetime.now(timezone.utc) - timedelta(seconds=1))
        self.db.configure_suppression(rule.id, True, expiry)
        self.db.expire_suppressions()
        self.assertIsNone(self.db.mutes.match("nextcloud", "failed login"))
        self.db.delete_mute_rule(rule.id)
        self.assertEqual(self.db.list_mutes(), [])

    def test_retention_exact_boundaries_and_critical_resolved_precedence(self):
        def row(days, severity, status="open", queued=False):
            r = self.db.insert_finding({"app_name": "test", "ai_severity": severity,
                                       "received_at": main.iso_utc(self.now - timedelta(days=days))})
            self.db.set_finding_status(r["id"], status)
            if queued:
                self.db._writer.execute("UPDATE logs SET triaged=2 WHERE id=?", (r["id"],))
            return r["id"]
        keep = {row(14, "Low"), row(30, "High", "resolved"), row(90, "Critical", "resolved"), row(100, "Low", queued=True)}
        drop = {row(15, "Low"), row(31, "High", "resolved"), row(91, "Critical", "resolved")}
        result = self.db.prune_configured_retention(self.now)
        self.assertEqual(sum(result.values()), len(drop))
        self.assertTrue(all(self.db.get_log(i) is not None for i in keep))
        self.assertTrue(all(self.db.get_log(i) is None for i in drop))
        self.assertEqual(self.db.checkpoint()["checkpoint_busy"], 0)


class FeatureAsyncCase(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db = main.Database(str(Path(self.tmp.name) / "alerts.db"))
        self.db.open()
        self.addCleanup(self.db.close)
        self.state = main.AppState()
        self.state.db = self.db
        self.state.enricher = main.Enricher(main.ReverseDNS("off"), main.GeoIP("", ""))
        self.state.notifier = main.DiscordNotifier("", "High", self.state.enricher)
        self.addAsyncCleanup(self.state.notifier.aclose)
        self.state.ollama = SimpleNamespace(chat=mock.AsyncMock(), num_ctx=8192)
        self.state.triage = SimpleNamespace(pending=set())
        self.state.digest = main.DigestService(self.db, self.state.enricher, self.state.ollama, self.state.notifier)
        self.patch("STATE", self.state)
        self.patch("FIREWALL", main.OPNsenseClient("", "", "", "apex_blocked_ips", True))
        self.patch("AUTO_BLOCK_ENABLED", False)
        self.patch("AUTO_BLOCK_MIN_SEVERITY", "Critical")
        self.patch("AUTO_BLOCK_TTL_HOURS", 24)
        self.client = httpx.AsyncClient(transport=httpx.ASGITransport(app=main.app), base_url="http://test")
        self.addAsyncCleanup(self.client.aclose)

    def patch(self, name, value):
        patcher = mock.patch.object(main, name, value)
        patcher.start()
        self.addCleanup(patcher.stop)

    async def test_all_internal_and_protected_addresses_refused_without_http(self):
        self.db.save_rule("inventory", main.InventoryInput(ip_or_cidr="45.33.32.0/24", friendly_name="Partner").model_dump())
        transport = mock.AsyncMock()
        self.patch("FIREWALL", SimpleNamespace(config_problem=lambda: None, add_ip=transport, protected_urls=lambda: ()))
        for ip in ("10.1.1.1", "172.16.1.1", "192.168.2.1", "127.3.4.5", "169.254.1.1", "224.0.0.1",
                   "10.20.1.20", "10.20.6.30", "10.20.255.254", "OPNsense.internal", "::ffff:10.20.1.20", PUBLIC):
            with self.subTest(ip=ip):
                result = await main.block_ip_on_firewall(ip, "test", "Critical", auto=True)
                self.assertEqual(result["status"], "rejected")
        transport.assert_not_called()
        self.assertEqual(len(self.db.feature_rows("audit")), 12)

    async def test_dedup_does_not_requeue_but_acknowledged_recurrence_does(self):
        triage = main.TriageManager(self.db, mock.Mock())
        pipeline = main.IngestPipeline(self.db, triage)
        raw = f"<28>Dec  8 12:00:00 nextcloud nextcloud: failed login from {PUBLIC}"
        with mock.patch.object(main.TriageManager, "auto_scan_enabled", new_callable=mock.PropertyMock, return_value=True):
            for _ in range(2):
                pipeline.submit(raw, "10.20.1.20")
                self.assertTrue(await pipeline._flush([pipeline.inbox.get_nowait()]))
            self.assertEqual(triage.queue.qsize(), 1)
            log_id = next(iter(triage.pending))
            self.assertEqual(self.db.get_log(log_id)["occurrence_count"], 2)
            self.db.set_finding_status(log_id, "acknowledged")
            pipeline.submit(raw, "10.20.1.20")
            self.assertTrue(await pipeline._flush([pipeline.inbox.get_nowait()]))
            self.assertEqual(triage.queue.qsize(), 2)

    async def test_settings_secrets_are_redacted_persisted_and_validated(self):
        response = await self.client.patch("/api/settings", json={
            "webhook_url": "https://notify.invalid/topic",
            "auth_token": "test-token",
            "maxmind_account_id": "123456",
            "maxmind_license_key": "mm-secret-key",
            "dedup_window_seconds": 121,
        })
        self.assertEqual(response.status_code, 200, response.text)
        for key in main.REDACTED_SETTINGS:
            self.assertEqual(response.json()["settings"][key], "")
            self.assertTrue(response.json()["configured"][key])
        response = await self.client.patch("/api/settings", json={"dedup_window_seconds": 0})
        self.assertEqual(response.status_code, 422)
        self.assertEqual(self.db.config.dedup_window_seconds, 121)
        self.db.close()
        self.db.open()
        self.assertEqual(self.db.config.auth_token, "test-token")
        self.assertEqual(self.db.config.maxmind_license_key, "mm-secret-key")
        self.assertEqual(self.db.config.dedup_window_seconds, 121)

    async def test_firewall_settings_are_rejected_and_legacy_db_rows_ignored(self):
        for payload in (
            {"opnsense_url": "https://fw.invalid"},
            {"opnsense_key": "k"},
            {"opnsense_alias_name": "different_alias"},
            {"auto_block_enabled": True},
            {"block_ttl_hours": 12},
        ):
            response = await self.client.patch("/api/settings", json=payload)
            self.assertEqual(response.status_code, 422, f"Expected 422 for {payload}, got {response.status_code}")

        with self.db._write_lock:
            self.db._writer.executemany(
                "INSERT INTO app_settings(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                [
                    ("opnsense_url", '"https://legacy.invalid"'),
                    ("opnsense_key", '"legacy-key"'),
                    ("opnsense_alias_name", '"legacy_alias"'),
                    ("auto_block_enabled", "true"),
                    ("block_ttl_hours", "99"),
                ],
            )
            self.db._writer.commit()
        self.db.close()
        self.db.open()
        for key in ("opnsense_url", "opnsense_key", "opnsense_alias_name", "auto_block_enabled", "block_ttl_hours"):
            self.assertNotIn(key, main.FeatureSettings.model_fields)
        orig_fw = main.FIREWALL
        orig_enabled = main.AUTO_BLOCK_ENABLED
        orig_ttl = main.AUTO_BLOCK_TTL_HOURS
        try:
            self.state.apply_feature_settings()
            self.assertIs(main.FIREWALL, orig_fw)
            self.assertEqual(main.AUTO_BLOCK_ENABLED, orig_enabled)
            self.assertEqual(main.AUTO_BLOCK_TTL_HOURS, orig_ttl)
        finally:
            main.FIREWALL = orig_fw
            main.AUTO_BLOCK_ENABLED = orig_enabled
            main.AUTO_BLOCK_TTL_HOURS = orig_ttl

    async def test_nl_query_uses_allowlisted_filters_and_rejects_sql_and_unbounded_limit(self):
        row = self.db.insert_finding({"app_name": "nextcloud", "ai_severity": "High",
                                     "summary_raw": "failed login", "source_host": "nextcloud", "src_ip": PUBLIC})
        self.state.ollama.chat.side_effect = [json.dumps({"keyword": "failed login", "limit": 5}), "One failed login."]
        response = await self.client.post("/api/logs/nl-query", json={"question": "Find failed logins"})
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual([r["id"] for r in response.json()["alerts"]], [row["id"]])
        for invalid in ({"sql": "DELETE FROM logs"}, {"limit": 100000}, {"category": "unknown"}):
            self.state.ollama.chat.side_effect = [json.dumps(invalid)]
            response = await self.client.post("/api/logs/nl-query", json={"question": "try invalid filter"})
            self.assertEqual(response.status_code, 502)
            self.assertIsNotNone(self.db.get_log(row["id"]))
        self.assertEqual(self.db.hunt(main.HuntFilter(keyword="' OR 1=1 --")), [])

    async def test_digest_is_stored_without_a_webhook(self):
        self.state.ollama.chat.return_value = "No concerning activity was observed."
        response = await self.client.post("/api/digest/run")
        self.assertEqual(response.status_code, 200, response.text)
        stored = (await self.client.get("/api/digests")).json()["digests"]
        self.assertEqual(len(stored), 1)
        self.assertFalse(stored[0]["pushed"])
        self.assertTrue(stored[0]["ai_summary"])
        self.assertIn("suricata_alerts", stored[0]["stats"])
        self.assertIn("service_warnings", stored[0]["stats"])

    async def test_notification_payloads_and_failure_are_explicit(self):
        requests = []

        def receive(request):
            requests.append(request)
            return httpx.Response(200)

        async with httpx.AsyncClient(transport=httpx.MockTransport(receive)) as client:
            with mock.patch.object(self.state.notifier, "_client", client):
                self.state.notifier.url = "https://notify.invalid/topic"
                self.state.notifier.auth_token = "test-token"
                for kind in ("ntfy", "discord", "homeassistant", "generic"):
                    self.state.notifier.webhook_type = kind
                    await self.state.notifier.post({"embeds": [{"title": "Test", "description": "Heartbeat missed"}]})
        self.assertIn(b"Heartbeat missed", requests[0].content)
        self.assertEqual(json.loads(requests[1].content)["allowed_mentions"], {"parse": []})
        self.assertEqual(json.loads(requests[2].content)["message"].strip(), "Heartbeat missed")
        self.assertTrue(all(r.headers["authorization"] == "Bearer test-token" for r in requests))
        self.state.notifier.url = ""
        response = await self.client.post("/api/notifications/test")
        self.assertEqual(response.status_code, 400)

    async def test_local_and_custom_intel_cidr_cache_survives_failed_refresh(self):
        folder = Path(self.tmp.name) / "feeds"
        folder.mkdir()
        (folder / "lab.txt").write_text("45.33.32.0/24\n10.20.0.0/16\n2606:4700:4700::/48\n", encoding="utf-8")
        self.db.save_feature_settings(self.db.config.model_copy(update={"threat_feed_urls": ["https://feed.invalid/list"]}))
        intel = main.ThreatIntel(str(Path(self.tmp.name) / "intel.json"), enabled=True)
        intel.db = self.db
        real_client = httpx.AsyncClient

        def handler(request):
            return httpx.Response(200, text=OTHER + "\n") if request.url.host == "feed.invalid" else httpx.Response(503)

        with mock.patch.object(main.httpx, "AsyncClient", lambda **kw: real_client(transport=httpx.MockTransport(handler), **kw)):
            result = await intel.refresh()
        self.assertEqual(result["status"], "updated")
        self.assertTrue(result["errors"])
        self.assertEqual(intel.match(PUBLIC)[0], "Local lab.txt")
        self.assertIsNotNone(intel.match("2606:4700:4700::1111"))
        self.assertIsNone(intel.match("10.20.1.20"))
        restored = main.ThreatIntel(enabled=True)
        restored.load_entries(self.db.load_intel())
        self.assertIsNotNone(restored.match(PUBLIC))
        self.assertIsNotNone(restored.match(OTHER))
        old = main.iso_utc(datetime.now(timezone.utc) - timedelta(days=1))
        self.db._writer.execute("UPDATE threat_intel_ips SET updated_at=? WHERE ip_or_cidr=?", (old, OTHER + "/32"))
        with mock.patch.object(main.httpx, "AsyncClient", lambda **kw: real_client(
                transport=httpx.MockTransport(lambda r: httpx.Response(503)), **kw)):
            await intel.refresh()
        self.assertIsNotNone(intel.match(OTHER))
        self.assertEqual(self.db._reader.execute(
            "SELECT updated_at FROM threat_intel_ips WHERE ip_or_cidr=?", (OTHER + "/32",)).fetchone()[0], old)

    async def test_existing_alert_response_keeps_shape_with_additive_fields(self):
        self.db.insert_finding({"app_name": "test", "ai_severity": "High"})
        response = await self.client.get("/api/alerts")
        self.assertEqual(response.status_code, 200, response.text)
        data = response.json()
        self.assertIn("alerts", data)
        row = data["alerts"][0]
        self.assertEqual(row["status"], "triaged")
        self.assertEqual(row["finding_status"], "open")
        self.assertIsInstance(row["ai_fix_steps"], list)
        self.assertIn("occurrence_count", row)
        self.assertIn("first_seen", row)


if __name__ == "__main__":
    unittest.main()
