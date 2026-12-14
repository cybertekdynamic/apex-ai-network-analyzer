import asyncio
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import httpx

import main

ROOT = Path(__file__).resolve().parent.parent
PUBLIC = "45.33.32.156"  # a real public address: documentation ranges count as private to the block guardrail
TRIAGE_REPLY = json.dumps({
    "severity": "High", "attack_vector": "Availability / DoS", "diagnosis": "Disk is failing", "root_cause": "Unknown",
    "fix_steps": ["Run smartctl -a /dev/sdc", "Verify the array is healthy"], "false_positive_likelihood": "Low",
})
UNRAID = "10.20.1.20"
FILTERLOG = (
    "<134>1 2026-11-24T20:00:00-06:00 OPNsense.local filterlog 123 - - "
    f"82,,,abc,igb0,match,block,in,4,0x0,,64,0,0,DF,6,tcp,60,{PUBLIC},192.168.1.10,40000,22,0,S,1,,64240,,mss"
)


def patch_main(case, name, value):
    patcher = mock.patch.object(main, name, value)
    patcher.start()
    case.addCleanup(patcher.stop)


def open_database(case):
    """A real temporary SQLite database plus empty DEVICE_MAP / SYSLOG_SOURCE_MAP, so the host's env cannot leak in."""
    tmp = tempfile.TemporaryDirectory()
    case.addCleanup(tmp.cleanup)
    db = main.Database(str(Path(tmp.name) / "test.db"))
    db.open()
    case.addCleanup(db.close)
    patch_main(case, "SYSLOG_SOURCE_MAP", {})
    patch_main(case, "DEVICE_MAP", {})
    return db, Path(tmp.name)


def add_event(db, category, severity="High", *, app="kernel", host="Tower", src=None, status="open", device="host"):
    return db._writer.execute(
        "INSERT INTO logs (received_at, source_host, log_format, app_name, src_ip, summary_raw, raw_message, "
        "triaged, ai_severity, device_type, status, log_category) VALUES (?, ?, 'rfc3164', ?, ?, ?, ?, 1, ?, ?, ?, ?)",
        (main.utc_now_iso(), host, app, src, f"{app}: {category} event", f"<3>{host} {app}: {category} event",
         severity, device, status, category),
    ).lastrowid


class DatabaseCase(unittest.TestCase):
    def setUp(self):
        self.db, self.tmp = open_database(self)

    def add(self, category, severity="High", **kwargs):
        return add_event(self.db, category, severity, **kwargs)


class ClassificationTest(unittest.TestCase):
    def setUp(self):
        patch_main(self, "SYSLOG_SOURCE_MAP", {})

    def test_app_name_rules_cover_every_listed_daemon_and_their_variants(self):
        rules = {
            "firewall_ids": ("filterlog", "suricata", "pf", "ufw", "iptables", "firewall"),
            "auth_access": ("sshd", "lighttpd", "sudo", "pam", "auth", "security", "login", "sshd-session"),
            "host_system": ("kernel", "smartd", "mdcmd", "emhttpd", "systemd", "zfs", "btrfs", "oom-killer",
                            "systemd-journald"),
            "app_service": ("docker", "dockerd", "containerd", "nginx", "caddy", "traefik", "postgres",
                            "homeassistant", "rc.docker", "docker/3f4e5d6c7b8a", "containerd-shim"),
        }
        for category, apps in rules.items():
            for app in apps:
                for name in (app, app.upper()):
                    with self.subTest(app=name):
                        self.assertEqual(main.classify_log_category(name, "routine message"), category)

    def test_message_and_facility_signatures_classify_unknown_app_names(self):
        ufw = "[UFW BLOCK] IN=eth0 OUT= MAC=00:11 SRC=45.33.32.156 DST=192.168.1.10 PROTO=TCP SPT=40000 DPT=22"
        cases = [
            (("kernel", ufw), "firewall_ids"),  # a packet-filter line beats the kernel APP-NAME
            (("3f4e5d6c7b8a", "GET / 200"), "app_service"),  # docker's default syslog tag is the container ID
            (("mydaemon", "hello", "", "", "", "authpriv.notice"), "auth_access"),
            (("", "Out of memory: Killed process 1234 (java)"), "host_system"),
            (("someapp", "upstream timed out (110: Connection timed out) while reading upstream"), "app_service"),
            (("someapp", "started worker 3"), "general"),
            (("", ""), "general"),
        ]
        for args, expected in cases:
            with self.subTest(args=args):
                self.assertEqual(main.classify_log_category(*args), expected)
        # Other OPNsense daemons (unbound, openvpn, ...) stay in the network domain through the device role.
        self.assertEqual(main.classify_log_category("unbound", "info: start of service", device_type="firewall"),
                         "firewall_ids")

    def test_source_map_is_the_fallback_by_sender_ip_then_hostname(self):
        main.SYSLOG_SOURCE_MAP.update({UNRAID: "host_system", "tower": "app_service", "10.20.0.1": "firewall_ids"})
        classify = main.classify_log_category
        self.assertEqual(classify("custom-backup", "nightly run finished", source_host="Tower", peer=UNRAID),
                         "host_system")  # the UDP sender wins over the header hostname
        self.assertEqual(classify("custom-backup", "nightly run finished", source_host="TOWER", peer="10.20.1.99"),
                         "app_service")  # hostnames match case-insensitively
        self.assertEqual(classify("custom", "hello", peer="10.20.0.1"), "firewall_ids")
        self.assertEqual(classify("custom", "hello", peer="10.20.1.99"), "general")
        # APP-NAME and message signatures are more specific than the per-source default.
        self.assertEqual(classify("sshd", "Accepted publickey for root", peer=UNRAID), "auth_access")
        self.assertEqual(classify("nginx", "GET / 200", peer=UNRAID), "app_service")
        self.assertEqual(classify("custom", "Out of memory: Killed process 9", peer="10.20.0.1"), "host_system")

    def test_source_map_accepts_pairs_json_and_aliases_and_skips_invalid_entries(self):
        parse = main.parse_syslog_source_map
        self.assertEqual(parse(f"{UNRAID}=host_system,10.20.0.1=firewall_ids"),
                         {UNRAID: "host_system", "10.20.0.1": "firewall_ids"})
        self.assertEqual(parse("Tower = unraid; nas.lan=docker\nsw1=other"),
                         {"tower": "host_system", "nas.lan": "app_service", "sw1": "general"})
        self.assertEqual(parse(f'{{"{UNRAID}": "host", "Switch-1": "general"}}'),
                         {UNRAID: "host_system", "switch-1": "general"})
        self.assertEqual(parse(f'[{{"ip": "{UNRAID}", "category": "app"}}, {{"host": "fw", "category": "firewall"}}]'),
                         {UNRAID: "app_service", "fw": "firewall_ids"})
        self.assertEqual(parse("2001:DB8::1=host"), {"2001:db8::1": "host_system"})
        self.assertEqual(parse(""), {})
        with self.assertLogs(main.log, "WARNING") as logs:
            self.assertEqual(parse(f"{UNRAID}=bogus,=host,10.20.1.9=auth"), {"10.20.1.9": "auth_access"})
        self.assertEqual(len(logs.output), 2)
        self.assertIn("SYSLOG_SOURCE_MAP", logs.output[0])

    def test_the_environment_variable_is_read_at_startup(self):
        probe = "import json, main; print(json.dumps(main.SYSLOG_SOURCE_MAP))"
        with tempfile.TemporaryDirectory() as tmp:
            done = subprocess.run(
                [sys.executable, "-c", probe], cwd=ROOT, capture_output=True, text=True, timeout=120,
                env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "DB_PATH": str(Path(tmp) / "x.db"),
                     "SYSLOG_SOURCE_MAP": f"{UNRAID}=host_system,10.20.0.1=firewall_ids"},
            )
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(json.loads(done.stdout.strip().splitlines()[-1]),
                         {UNRAID: "host_system", "10.20.0.1": "firewall_ids"})


class IngestionTest(DatabaseCase):
    def setUp(self):
        super().setUp()
        self.pipeline = main.IngestPipeline(self.db, main.TriageManager(self.db, mock.Mock()))
        patcher = mock.patch.object(
            main.TriageManager, "auto_scan_enabled", new_callable=mock.PropertyMock, return_value=False
        )
        patcher.start()
        self.addCleanup(patcher.stop)

    def ingest(self, *lines):
        for raw, peer in lines:
            self.pipeline.submit(raw, peer)
        items = [self.pipeline.inbox.get_nowait() for _ in lines]
        return [self.db.get_log(log_id) for log_id, _ in self.db.store_many(items)]

    def test_each_line_is_stored_with_its_source_host_and_category(self):
        main.SYSLOG_SOURCE_MAP[UNRAID] = "host_system"
        rows = self.ingest(
            ("<4>Dec  7 14:02:11 Tower kernel: ata3.00: failed command: READ FPDMA QUEUED", UNRAID),
            ("<28>Dec  7 14:03:00 Tower smartd[1234]: Device: /dev/sdc [SAT], 8 Currently unreadable (pending) "
             "sectors", UNRAID),
            ("<86>Dec  7 14:04:00 Tower sshd[5555]: Accepted publickey for root from 10.20.1.50 port 50022 ssh2",
             UNRAID),
            ("<30>Dec  7 14:05:00 Tower 3f4e5d6c7b8a[987]: ERROR connection refused to db:5432", UNRAID),
            ("<30>Dec  7 14:05:30 Tower custom-backup: nightly run finished", UNRAID),  # SYSLOG_SOURCE_MAP fallback
            ("<30>Dec  7 14:05:40 laptop custom-backup: nightly run finished", "10.20.1.77"),  # unmapped
            (FILTERLOG, "10.20.0.1"),
        )
        self.assertEqual(
            [(r["source_host"], r["log_category"]) for r in rows],
            [("Tower", "host_system"), ("Tower", "host_system"), ("Tower", "auth_access"), ("Tower", "app_service"),
             ("Tower", "host_system"), ("laptop", "general"), ("OPNsense.local", "firewall_ids")],
        )


class MigrationTest(unittest.TestCase):
    def test_a_database_from_before_categories_is_upgraded_and_backfilled(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = str(Path(tmp) / "alerts.db")
            with closing(sqlite3.connect(path)) as conn:  # the first-release logs table: no source_host / log_category
                conn.execute(
                    "CREATE TABLE logs (id INTEGER PRIMARY KEY AUTOINCREMENT, received_at TEXT NOT NULL, "
                    "facility_severity TEXT, log_format TEXT NOT NULL, app_name TEXT, src_ip TEXT, dst_ip TEXT, "
                    "summary_raw TEXT, raw_message TEXT NOT NULL, triaged INTEGER NOT NULL DEFAULT 0, ai_severity TEXT, "
                    "ai_diagnosis TEXT, ai_root_cause TEXT, ai_fix_steps TEXT, ai_false_positive_score TEXT)"
                )
                conn.executemany(
                    "INSERT INTO logs (received_at, log_format, app_name, src_ip, summary_raw, raw_message, triaged, "
                    "ai_severity) VALUES (?, 'filterlog', 'filterlog', ?, 'scan', 'raw', 1, ?)",
                    [(main.utc_now_iso(), PUBLIC, "High"), (main.utc_now_iso(), "93.184.216.34", "Critical")],
                )
                conn.commit()
            db = main.Database(path)
            db.open()
            try:
                columns = {r["name"] for r in db._writer.execute("PRAGMA table_info(logs)")}
                self.assertTrue({"source_host", "log_category"} <= columns)
                rows = [dict(r) for r in db._writer.execute("SELECT source_host, log_category FROM logs ORDER BY id")]
                self.assertEqual(rows, [{"source_host": None, "log_category": "firewall_ids"}] * 2)
                self.assertEqual(db.stats()["category_counts"]["network"], 2)
                main.Database._migrate(db._writer)  # safe on every later startup, too
                self.assertEqual(len(db.query_logs(main._build_filter(category="network"))[0]), 2)
            finally:
                db.close()


class PromptRoutingTest(DatabaseCase):
    def setUp(self):
        super().setUp()
        patch_main(self, "LEARNED_CONTEXT_PATH", str(self.tmp / "learned_context.txt"))

    def prompts(self, log_id):
        geo = mock.Mock()
        geo.lookup.return_value = ({"iso_code": "US"}, {"number": 15169, "org": "Example"})
        calls = []

        class FakeOllama:
            num_ctx = 8192

            async def chat(self, messages, **kwargs):
                calls.append(messages)
                return TRIAGE_REPLY

        analyst = main.Analyst(FakeOllama(), self.db, main.Enricher(mock.Mock(), geo))
        asyncio.run(analyst.analyze(self.db.get_log(log_id)))
        system, user = (m["content"] for m in calls[0])
        header = json.loads(user.split("\n", 1)[0].removeprefix("Context: "))
        return system, header

    def test_network_categories_keep_the_threat_triage_prompt(self):
        for category, app, device in (("firewall_ids", "filterlog", "firewall"), ("auth_access", "sshd", "host")):
            with self.subTest(category=category):
                system, header = self.prompts(self.add(category, app=app, device=device, src=PUBLIC))
                self.assertEqual(system, main.build_triage_system_prompt(device))
                self.assertNotIn("log_category", header)

    def test_server_categories_get_operational_reliability_prompts(self):
        roles = {
            "host_system": ("kernel", "You are a Linux / Unraid systems reliability engineer.", "smartctl"),
            "app_service": ("dockerd", "You are an application / container SRE.", "crash loops"),
            "general": ("custom", "You are an application / container SRE.", "The source is not classified"),
        }
        threat_prompt = main.build_triage_system_prompt("host")
        for category, (app, role, detail) in roles.items():
            with self.subTest(category=category):
                system, header = self.prompts(self.add(category, app=app, src=PUBLIC))
                self.assertIn(role, system)
                self.assertIn(detail, system)
                self.assertIn("never recommend firewall rules or IP blocks", system)
                for level in ("Info", "Low", "Medium", "High", "Critical"):
                    self.assertIn(level, system)
                self.assertIn("fix_steps", system)
                self.assertNotEqual(system, threat_prompt)
                self.assertEqual(header["log_category"], category)

    def test_unknown_categories_fall_back_to_the_threat_prompt(self):
        self.assertEqual(main.build_category_system_prompt(None, "firewall", 0),
                         main.build_triage_system_prompt("firewall", 0))
        self.assertEqual(main.build_category_system_prompt("bogus", "host", 0),
                         main.build_triage_system_prompt("host", 0))


def finding(**overrides):
    """A triaged Critical event naming an external attacker, as TriageManager hands it to the finding hook."""
    return {
        "id": 7, "ai_severity": "Critical", "attack_vector": "Reconnaissance / Port Scan", "ai_false_positive_score": "Low",
        "src_ip": PUBLIC, "dst_ip": "192.168.1.10", "sender_ip": "192.168.1.1", "source_host": "OPNsense.local",
        "app_name": "filterlog", "summary_raw": f"BLOCK in igb0 TCP {PUBLIC}:40000 -> 192.168.1.10:22",
        "log_category": "firewall_ids", **overrides,
    }


class AutoBlockGuardrailTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.db, _ = open_database(self)
        self.state = SimpleNamespace(db=self.db, block_tasks=set(), firewall_lock=None)
        self.blocker = mock.AsyncMock(return_value={"status": "blocked", "ip": PUBLIC})
        for name, value in {
            "STATE": self.state, "FIREWALL_PROVIDER": "opnsense", "block_ip_on_firewall": self.blocker,
            "FIREWALL": main.OpnsenseProvider("https://fw.example.net", "key123", "s3cr3t", "apex_auto_block", False),
            "AUTO_BLOCK_ENABLED": True, "AUTO_BLOCK_MIN_SEVERITY": "High", "AUTO_BLOCK_TTL_HOURS": 24,
            "AUTO_BLOCK_WHITELIST": [],
        }.items():
            patch_main(self, name, value)

    def test_only_network_and_auth_events_may_auto_block(self):
        for category in ("firewall_ids", "auth_access", None):  # None = a row stored before categories existed
            with self.subTest(category=category):
                self.assertTrue(main.auto_block_category_allowed(finding(log_category=category)))
                self.assertEqual(main.auto_block_candidate(finding(log_category=category))[0], PUBLIC)
        for category in ("host_system", "app_service", "general", "something-new"):
            row = finding(log_category=category, app_name="nginx", attack_vector="Availability / DoS",
                          summary_raw=f"upstream timed out, client: {PUBLIC}")
            with self.subTest(category=category):
                self.assertFalse(main.auto_block_category_allowed(row))
                self.assertIsNone(main.auto_block_target(row))
                self.assertIsNone(main.auto_block_candidate(row))
                self.assertIsNone(main.auto_block_candidate({**row, "attack_vector": "Reconnaissance / Port Scan"}))

    async def test_server_findings_never_schedule_a_block_but_still_notify(self):
        notifier = mock.Mock()
        hook = SimpleNamespace(notifier=notifier)
        for category in ("host_system", "app_service", "general"):
            row = finding(log_category=category, app_name="kernel", source_host="Tower", sender_ip=UNRAID)
            self.assertFalse(main.schedule_auto_block(row))
            main.AppState._finding_hook(hook, row)
            main.AppState._finding_hook(hook, row, correlated=True)
        self.assertEqual(self.state.block_tasks, set())
        self.assertEqual(notifier.notify_finding.call_count, 6)
        self.blocker.assert_not_called()
        main.AppState._finding_hook(hook, finding(log_category="auth_access", app_name="sshd"))
        await asyncio.gather(*self.state.block_tasks)
        self.blocker.assert_awaited_once_with(PUBLIC, mock.ANY, "Critical", auto=True)

    async def test_a_correlated_burst_keeps_the_category_of_the_lines_that_tripped_it(self):
        def burst(line, peer):
            pipeline = main.IngestPipeline(
                self.db, main.TriageManager(self.db, mock.Mock()), correlator=main.BurstCorrelator(clock=lambda: 1000.0)
            )
            stored = []

            def on_correlated(row):
                stored.append(row)
                main.AppState._finding_hook(SimpleNamespace(notifier=mock.Mock()), row, correlated=True)

            pipeline.on_correlated = on_correlated
            with mock.patch.object(main.TriageManager, "auto_scan_enabled", new_callable=mock.PropertyMock,
                                   return_value=False):
                for _ in range(6):
                    pipeline.submit(line, peer)
            return pipeline, stored

        nginx = f"<28>Dec  7 14:00:01 Tower nginx: failed login for user admin from {PUBLIC}"
        pipeline, stored = burst(nginx, UNRAID)
        await asyncio.gather(*list(pipeline._finding_tasks))
        [row] = stored
        self.assertEqual((row["app_name"], row["src_ip"], row["log_category"]), ("apex-correlator", PUBLIC, "app_service"))
        self.assertEqual(self.state.block_tasks, set())
        self.blocker.assert_not_called()

        sshd = f"<86>Dec  7 14:00:01 Tower sshd[5555]: Failed password for root from {PUBLIC} port 40000 ssh2"
        pipeline, stored = burst(sshd, UNRAID)
        await asyncio.gather(*list(pipeline._finding_tasks))
        [row] = stored
        self.assertEqual(row["log_category"], "auth_access")
        await asyncio.gather(*self.state.block_tasks)
        self.blocker.assert_awaited_once_with(PUBLIC, mock.ANY, "High", auto=True)

    async def test_the_blocklist_feed_only_lists_network_and_auth_attackers(self):
        rows = {"firewall_ids": PUBLIC, "auth_access": "93.184.216.34", "host_system": "1.1.1.1",
                "app_service": "9.9.9.9", "general": "208.67.222.222"}
        for category, ip in rows.items():
            self.db._writer.execute(
                "INSERT INTO logs (received_at, log_format, raw_message, src_ip, triaged, ai_severity, log_category) "
                "VALUES (?, 'rfc3164', 'x', ?, 1, 'Critical', ?)",
                (main.utc_now_iso(), ip, category),
            )
        self.assertEqual(sorted(self.db.threat_ips()), sorted([PUBLIC, "93.184.216.34"]))


class AlertsApiTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.db, _ = open_database(self)
        self.state = SimpleNamespace(
            db=self.db, enricher=SimpleNamespace(enrich=mock.AsyncMock()), stats_cache=None,
            stats_cache_lock=asyncio.Lock(),
        )
        patch_main(self, "STATE", self.state)
        # The ASGI transport never runs the lifespan, so no UDP listener or background worker starts.
        self.client = httpx.AsyncClient(transport=httpx.ASGITransport(app=main.app), base_url="http://apex.test")
        self.addAsyncCleanup(self.client.aclose)
        self.ids = {
            "fw": add_event(self.db, "firewall_ids", "High", app="filterlog", host="OPNsense.local", device="firewall",
                            src=PUBLIC),
            "auth": add_event(self.db, "auth_access", "Critical", app="sshd", src=PUBLIC),
            "disk": add_event(self.db, "host_system", "Critical", app="smartd"),
            "app": add_event(self.db, "app_service", "High", app="dockerd"),
            "misc": add_event(self.db, "general", "Medium", app="custom"),
            "old": add_event(self.db, "host_system", "High", app="kernel", status="resolved"),
        }

    async def get(self, path="/api/alerts", **params):
        self.state.stats_cache = None
        response = await self.client.get(path, params=params)
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()

    def ids_of(self, rows):
        return {name for name, log_id in self.ids.items() if log_id in {r["id"] for r in rows}}

    async def test_domain_and_exact_category_filters(self):
        cases = {
            None: set(self.ids), "": set(self.ids), "all": set(self.ids),
            "network": {"fw", "auth"}, "servers": {"disk", "app", "misc", "old"}, "Servers": {"disk", "app", "misc", "old"},
            "firewall_ids": {"fw"}, "auth_access": {"auth"}, "host_system": {"disk", "old"}, "app_service": {"app"},
            "general": {"misc"},
        }
        for category, expected in cases.items():
            with self.subTest(category=category):
                data = await self.get(**({} if category is None else {"category": category}))
                self.assertEqual(self.ids_of(data["alerts"]), expected)
                self.assertEqual(data["count"], len(expected))
                self.assertEqual(data["category"], (category or "all").lower())

    async def test_every_alert_carries_its_source_host_and_category(self):
        alerts = {a["id"]: a for a in (await self.get())["alerts"]}
        self.assertEqual((alerts[self.ids["fw"]]["source_host"], alerts[self.ids["fw"]]["log_category"]),
                         ("OPNsense.local", "firewall_ids"))
        self.assertEqual((alerts[self.ids["disk"]]["source_host"], alerts[self.ids["disk"]]["log_category"]),
                         ("Tower", "host_system"))
        self.assertTrue(all({"source_host", "log_category"} <= set(a) for a in alerts.values()))

    async def test_source_host_filter_matches_the_badge_host_exactly(self):
        self.assertEqual(self.ids_of((await self.get(source_host="OPNsense.local"))["alerts"]), {"fw"})
        self.assertEqual(self.ids_of((await self.get(source_host="Tower"))["alerts"]),
                         {"auth", "disk", "app", "misc", "old"})
        self.assertEqual(self.ids_of((await self.get(source_host="Tow"))["alerts"]), set())
        self.assertEqual(self.ids_of((await self.get("/api/logs", source_host="OPNsense.local"))["logs"]), {"fw"})

    async def test_tab_counts_only_include_active_high_and_critical_findings(self):
        expected = {
            "all": 4, "network": 2, "servers": 2,
            "by_category": {"firewall_ids": 1, "auth_access": 1, "host_system": 1, "app_service": 1, "general": 0},
        }
        self.assertEqual((await self.get())["category_counts"], expected)
        self.assertEqual((await self.get(category="network"))["category_counts"], expected)  # badges ignore the tab
        self.assertEqual(await main._status_category_counts(), expected)
        self.state.stats_cache = None
        with mock.patch.object(self.db, "stats", side_effect=sqlite3.OperationalError("locked")), \
                self.assertLogs(main.log, "WARNING"):
            self.assertIsNone(await main._status_category_counts())

    async def test_resolve_and_reopen_refresh_the_cached_review_counts(self):
        queued = add_event(self.db, "app_service", None)
        raw = add_event(self.db, "general", None, status="resolved")
        self.db._writer.execute("UPDATE logs SET triaged = 2 WHERE id = ?", (queued,))
        self.db._writer.execute("UPDATE logs SET triaged = 0 WHERE id = ?", (raw,))

        def servers(buckets, *, findings=True, resolved=False, severity=None):
            return sum(b["count"] for b in buckets if b["log_category"] in main.CATEGORY_DOMAINS["servers"]
                       and (not findings or b["finding"]) and b["resolved"] == resolved
                       and (severity is None or b["ai_severity"] == severity))

        for status in ("acknowledged", "resolved", "open"):
            with self.subTest(status=status):
                response = await self.client.patch(f"/api/logs/{self.ids['app']}/status", json={"status": status})
                self.assertEqual(response.status_code, 200, response.text)
                stats = await main._db_stats()  # keep the cache warm across PATCH requests
                badges, buckets = stats["category_counts"], stats["feed_counts"]
                resolved = status == "resolved"
                self.assertEqual((badges["servers"], badges["all"]), (1, 3) if resolved else (2, 4))
                self.assertEqual(servers(buckets, severity="High"), 0 if resolved else 1)
                self.assertEqual(servers(buckets), 3 if resolved else 4)  # includes the queued row
                self.assertEqual(servers(buckets, resolved=True), 2 if resolved else 1)
                self.assertEqual(servers(buckets, findings=False, resolved=True), 3 if resolved else 2)
                page = await self.client.get("/api/alerts", params={"category": "servers", "status": "findings",
                                                                    "finding_status": "resolved", "severity": "High"})
                ids = {row["id"] for row in page.json()["alerts"]}
                self.assertEqual(ids, {self.ids["old"], self.ids["app"]} if resolved else {self.ids["old"]})

    async def test_resolve_invalidates_a_poll_that_already_read_the_old_counts(self):
        snapshot, written = asyncio.Event(), asyncio.Event()
        run = asyncio.to_thread

        async def interleave(fn, *args):
            result = await run(fn, *args)
            if fn == self.db.stats:
                snapshot.set()
                await asyncio.wait_for(written.wait(), 5)
            elif fn == self.db.set_finding_status:
                written.set()
            return result

        with mock.patch.object(asyncio, "to_thread", interleave):
            poll = asyncio.create_task(main._db_stats())
            await asyncio.wait_for(snapshot.wait(), 5)
            response = await self.client.patch(f"/api/logs/{self.ids['app']}/status", json={"status": "resolved"})
            self.assertEqual(response.status_code, 200, response.text)
            self.assertEqual((await poll)["category_counts"]["servers"], 2)
        self.assertEqual((await main._db_stats())["category_counts"]["servers"], 1)

    async def test_category_combines_with_the_other_filters_and_rejects_unknown_values(self):
        data = await self.get("/api/logs", category="servers", severity="High,Critical")
        self.assertEqual(self.ids_of(data["logs"]), {"disk", "app", "old"})
        data = await self.get(category="servers", finding_status="open")
        self.assertEqual(self.ids_of(data["alerts"]), {"disk", "app", "misc"})
        data = await self.get(category="network", q="sshd")
        self.assertEqual(self.ids_of(data["alerts"]), {"auth"})
        for path in ("/api/alerts", "/api/logs"):
            response = await self.client.get(path, params={"category": "databases"})
            self.assertEqual(response.status_code, 422, path)
            self.assertIn("Unknown category", response.text)

if __name__ == "__main__":
    unittest.main()
