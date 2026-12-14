import asyncio
import base64
import functools
import json
import os
import re
import shlex
import sqlite3
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import get_args
from unittest import mock

import httpx
from fastapi import HTTPException
from pydantic import ValidationError

import main

ROOT = Path(__file__).resolve().parent.parent
REAL_CLIENT = httpx.AsyncClient
PUBLIC = "45.33.32.156"  # real public addresses: the documentation ranges are "private" to the guardrail
OTHER = "93.184.216.34"
CONFIG = {
    "AUTO_BLOCK_ENABLED": True,
    "AUTO_BLOCK_MIN_SEVERITY": "Critical", "AUTO_BLOCK_TTL_HOURS": 24, "AUTO_BLOCK_WHITELIST": [], "DEVICE_MAP": {},
}


def finding(**overrides):
    """A triaged inbound port scan from PUBLIC against a LAN host, as TriageManager hands it to the finding hook."""
    return {
        "id": 7, "ai_severity": "Critical", "attack_vector": "Reconnaissance / Port Scan", "ai_false_positive_score": "Low",
        "src_ip": PUBLIC, "dst_ip": "192.168.1.10", "sender_ip": "192.168.1.1", "source_host": "OPNsense.local",
        "app_name": "filterlog", "summary_raw": "BLOCK in igb0 TCP 45.33.32.156:40000 -> 192.168.1.10:22",
        **overrides,
    }


class FakeOpnsense:
    """httpx mock transport recording every call; replies maps add / delete / reconfigure to a Response or an error."""

    def __init__(self, **replies):
        self.requests = []
        self.replies = replies

    def __call__(self, request):
        self.requests.append(request)
        kind = "reconfigure" if request.url.path.endswith("/filter/apply") else request.url.path.split("/")[-2]
        reply = self.replies.get(kind)
        if isinstance(reply, Exception):
            raise reply
        if reply is None:
            reply = httpx.Response(200, json={"status": "ok" if kind == "reconfigure" else "done"})
        return reply

    @property
    def calls(self):
        return [(r.url.path, json.loads(r.content) if r.content else None) for r in self.requests]


class FirewallCase(unittest.IsolatedAsyncioTestCase):
    """A real SQLite database, a configured OPNsense and an httpx transport that never leaves the process."""

    async def asyncSetUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db = main.Database(str(Path(tmp.name) / "test.db"))
        self.db.open()
        self.addCleanup(self.db.close)
        self.state = SimpleNamespace(db=self.db, block_tasks=set(), firewall_lock=None)
        self.patch("STATE", self.state)
        self.provider = main.OpnsenseProvider("https://fw.example.net", "key123", "s3cr3t", "apex_auto_block", False)
        self.patch("FIREWALL", self.provider)
        self.patch("FIREWALL_PROVIDER", "opnsense")
        for name, value in CONFIG.items():
            self.patch(name, value)
        self.use_opnsense(FakeOpnsense())

    def patch(self, name, value, obj=main):
        patcher = mock.patch.object(obj, name, value)
        patcher.start()
        self.addCleanup(patcher.stop)

    def use_opnsense(self, fake):
        """Route the real client (auth, TLS and redirect settings included) to `fake`."""
        self.api = fake
        self.patch("AsyncClient", functools.partial(REAL_CLIENT, transport=httpx.MockTransport(fake)), httpx)

    def put_block(self, ip, hours=24.0, auto=False, age_hours=0.0):
        now = datetime.now(timezone.utc)
        return self.db.upsert_block(
            ip, "seeded", "High", main.iso_utc(now - timedelta(hours=age_hours)), main.iso_utc(now + timedelta(hours=hours)),
            auto,
        )


class GuardrailTest(FirewallCase):
    def refusal(self, value):
        ip, why = main.check_block_target(value)
        self.assertIsNone(ip, value)
        self.assertTrue(why, value)
        return why

    def test_public_addresses_pass_and_come_back_canonical(self):
        for value, expected in (
            ("8.8.8.8", "8.8.8.8"), ("  1.1.1.1\n", "1.1.1.1"), ("::FFFF:8.8.4.4", "8.8.4.4"),
            ("2606:4700:4700:0:0:0:0:1111", "2606:4700:4700::1111"),
        ):
            with self.subTest(value=value):
                self.assertEqual(main.check_block_target(value), (expected, None))

    def test_private_loopback_link_local_multicast_and_reserved_addresses_are_refused(self):
        refused = {
            "private": ["10.0.0.1", "172.16.5.5", "192.168.1.50", "fc00::1", "fd12:3456::1", "::ffff:10.0.0.1"],
            "documentation": ["192.0.2.10", "198.51.100.7", "203.0.113.9", "2001:db8::1"],
            "loopback": ["127.0.0.1", "127.8.8.8", "::1"],
            "link-local": ["169.254.10.10", "fe80::1"],
            "multicast": ["224.0.0.251", "239.255.255.250", "ff02::1"],
            "reserved": ["240.0.0.1", "255.255.255.255"],
            "unspecified": ["0.0.0.0", "::"],
            "carrier-grade NAT": ["100.64.0.1", "100.127.255.254"],
        }
        for kind, values in refused.items():
            for value in values:
                with self.subTest(kind=kind, value=value):
                    why = self.refusal(value)
                    if kind in ("loopback", "link-local", "multicast", "unspecified"):
                        self.assertIn(kind, why)

    def test_anything_that_is_not_a_bare_ip_address_is_refused(self):
        for value in (
            "", " ", "not-an-ip", "8.8.8.8:443", "8.8.8.0/24", "8.8.8", "999.1.1.1", "8.8.8.8 1.1.1.1", "8.8.8.8\n1.1.1.1",
            "2606:4700::1%eth0", "[2606:4700::1]", "0x08080808", None, 5, ["8.8.8.8"], b"8.8.8.8",
        ):
            with self.subTest(value=value):
                self.assertEqual(self.refusal(value), "not a valid IPv4 or IPv6 address")

    def test_whitelisted_addresses_and_ranges_are_refused(self):
        self.patch("AUTO_BLOCK_WHITELIST", main.parse_ip_networks("45.33.32.156, 93.184.216.0/24;2606:2800::/32", "test"))
        for value in ("45.33.32.156", "93.184.216.34", "93.184.216.255", "2606:2800:220:1::1"):
            with self.subTest(value=value):
                self.assertIn("AUTO_BLOCK_WHITELIST", self.refusal(value))
        for value in ("45.33.32.157", "93.184.217.1", "8.8.8.8"):
            with self.subTest(value=value):
                self.assertEqual(main.check_block_target(value), (value, None))

    def test_device_map_addresses_and_ranges_are_refused(self):
        self.patch("DEVICE_MAP", {"8.8.4.4": object(), "1.1.1.0/24": object(), "nas.lan": object()})
        for value in ("8.8.4.4", "1.1.1.77"):
            with self.subTest(value=value):
                self.assertIn("DEVICE_MAP", self.refusal(value))
        self.assertEqual(main.check_block_target("8.8.8.8"), ("8.8.8.8", None))

    def test_the_opnsense_host_is_never_blockable(self):
        for url, ip in (("https://1.1.1.1:8443", "1.1.1.1"), ("https://[2606:4700:4700::1111]:8443", "2606:4700:4700::1111")):
            with self.subTest(url=url):
                self.patch("url", url, self.provider)
                self.assertIn("OPNsense firewall itself", self.refusal(ip))
        self.assertEqual(main.check_block_target("8.8.8.8"), ("8.8.8.8", None))

    def test_parse_ip_networks_skips_bad_entries_and_keeps_good_ones(self):
        with self.assertLogs(main.log, "WARNING") as logs:
            networks = main.parse_ip_networks("1.2.3.4 bogus, 10.1.2.3/8;;300.1.1.1", "AUTO_BLOCK_WHITELIST")
        self.assertEqual([str(n) for n in networks], ["1.2.3.4/32", "10.0.0.0/8"])
        self.assertEqual(len(logs.records), 2)
        self.assertIn("bogus", logs.output[0])
        self.assertEqual(main.parse_ip_networks("", "x"), [])
        self.assertEqual(main.parse_ip_networks(None, "x"), [])

    def test_vector_sets_only_name_real_attack_vectors(self):
        vectors = set(get_args(main.AttackVector))
        self.assertTrue(main.EGRESS_BLOCK_VECTORS <= vectors)
        self.assertTrue(main.NO_BLOCK_VECTORS <= vectors)
        self.assertFalse(main.EGRESS_BLOCK_VECTORS & main.NO_BLOCK_VECTORS)


class BlockTest(FirewallCase):
    async def test_block_adds_to_the_alias_then_reconfigures_and_records_the_ttl(self):
        result = await main.block_ip_on_opnsense("8.8.8.8", "Port scan", "critical")
        self.assertEqual(self.api.calls, [
            ("/api/firewall/alias_util/add/apex_auto_block", {"address": "8.8.8.8"}),
            ("/api/firewall/filter/apply", None),
        ])
        expected_auth = "Basic " + base64.b64encode(b"key123:s3cr3t").decode()
        for request in self.api.requests:
            self.assertEqual((request.method, str(request.url.host)), ("POST", "fw.example.net"))
            self.assertEqual(request.headers["authorization"], expected_auth)
        self.assertEqual(self.api.requests[0].headers["content-type"], "application/json")
        [row] = self.db.list_blocks()
        self.assertEqual(result, {"status": "blocked", **row})
        self.assertEqual(
            (row["ip"], row["reason"], row["severity"], row["auto_blocked"]), ("8.8.8.8", "Port scan", "Critical", False)
        )
        blocked_at = datetime.fromisoformat(row["blocked_at"].replace("Z", "+00:00"))
        expires_at = datetime.fromisoformat(row["expires_at"].replace("Z", "+00:00"))
        self.assertEqual(expires_at - blocked_at, timedelta(hours=24))
        self.assertLess(abs(datetime.now(timezone.utc) - blocked_at), timedelta(seconds=5))

    async def test_ttl_and_alias_follow_the_configuration(self):
        self.patch("AUTO_BLOCK_TTL_HOURS", 6)
        self.patch("target", "my_blocks", self.provider)
        row = await main.block_ip_on_opnsense("8.8.8.8", "", "")
        self.assertEqual(self.api.calls[0][0], "/api/firewall/alias_util/add/my_blocks")
        self.assertAlmostEqual(main.present_block(row)["remaining_seconds"], 6 * 3600, delta=5)
        self.assertEqual((row["reason"], row["severity"]), ("Manual block", None))
        auto = await main.block_ip_on_opnsense("1.1.1.1", "", "High", auto=True)
        self.assertEqual((auto["reason"], auto["auto_blocked"]), ("Auto-blocked", True))

    async def test_an_unconfigured_firewall_returns_disabled_and_touches_nothing(self):
        for name in ("url", "api_key", "api_secret"):
            with self.subTest(missing=name), mock.patch.object(self.provider, name, ""):
                self.assertEqual(await main.block_ip_on_opnsense("8.8.8.8", "x", "High"), {"status": "disabled"})
                self.assertEqual(await main.unblock_ip_on_opnsense("8.8.8.8"), {"status": "disabled"})
        self.assertEqual((self.api.requests, self.db.list_blocks()), ([], []))

    async def test_the_guardrail_runs_before_anything_else(self):
        self.patch("api_secret", "", self.provider)  # not even "disabled" may hide a refusal
        refused = await main.block_ip_on_opnsense("192.168.1.5", "x", "High")
        self.assertEqual((refused["status"], refused["ip"]), ("rejected", "192.168.1.5"))
        self.assertIn("private", refused["error"])
        self.patch("api_secret", "s3cr3t", self.provider)
        self.patch("AUTO_BLOCK_WHITELIST", main.parse_ip_networks("8.8.8.0/24", "test"))
        self.assertEqual((await main.block_ip_on_opnsense("8.8.8.8", "x", "High", auto=True))["status"], "rejected")
        junk = await main.block_ip_on_opnsense("x" * 500, "x", "High")
        self.assertEqual((junk["status"], len(junk["ip"])), ("rejected", 64))
        self.assertEqual((self.api.requests, self.db.list_blocks()), ([], []))

    async def test_a_failed_add_is_reported_and_records_nothing(self):
        failed = httpx.Response(200, json={"status": "failed", "status_msg": "nonexistent alias apex_auto_block"})
        self.use_opnsense(FakeOpnsense(add=failed))
        result = await main.block_ip_on_opnsense("8.8.8.8", "x", "High")
        self.assertEqual(result["status"], "error")
        self.assertIn("nonexistent alias apex_auto_block", result["error"])
        self.assertEqual(len(self.api.requests), 1)  # no reconfigure after a failed add
        self.assertEqual(self.db.list_blocks(), [])

    async def test_opnsense_failures_become_readable_errors_without_secrets(self):
        cases = {
            "unreachable": (httpx.ConnectError("boom key123:s3cr3t https://fw.example.net"), "cannot reach OPNsense (ConnectError)"),
            "timeout": (httpx.ReadTimeout("slow"), "did not answer in time"),
            "tls": (httpx.ConnectError("[SSL: CERTIFICATE_VERIFY_FAILED] bad"), "OPNSENSE_VERIFY_SSL=false"),
            "bad credentials": (httpx.Response(401), "rejected the API key"),
            "forbidden": (httpx.Response(403), "HTTP 403"),
            "server error": (httpx.Response(500), "HTTP 500"),
            "redirect": (httpx.Response(302, headers={"location": "https://evil.example/"}), "redirected"),
            "html": (httpx.Response(200, text="<html>login</html>"), "non-JSON"),
            "no status": (httpx.Response(200, json={"result": "?"}), "no status"),
            "list": (httpx.Response(200, json=["done"]), "no status"),
        }
        for name, (reply, expected) in cases.items():
            with self.subTest(case=name):
                self.use_opnsense(FakeOpnsense(add=reply))
                result = await main.block_ip_on_opnsense("8.8.8.8", "x", "High")
                self.assertEqual(result["status"], "error")
                self.assertIn(expected, result["error"])
                for secret in ("s3cr3t", "key123", "fw.example.net"):
                    self.assertNotIn(secret, result["error"])
                self.assertEqual(len(self.api.requests), 1)  # a redirect is never followed
        self.assertEqual(self.db.list_blocks(), [])

    async def test_a_failed_reconfigure_keeps_the_block_and_warns(self):
        self.use_opnsense(FakeOpnsense(reconfigure=httpx.Response(500)))
        result = await main.block_ip_on_opnsense("8.8.8.8", "x", "High")
        self.assertEqual(result["status"], "blocked")
        self.assertIn("not applied it yet", result["warning"])
        self.assertEqual([b["ip"] for b in self.db.list_blocks()], ["8.8.8.8"])

    async def test_an_unrecorded_block_is_reported_as_an_error(self):
        with mock.patch.object(self.db, "upsert_block", side_effect=RuntimeError("disk full")), self.assertLogs(main.log, "ERROR"):
            result = await main.block_ip_on_opnsense("8.8.8.8", "x", "High")
        self.assertEqual(result["status"], "error")
        self.assertIn("will not expire by itself", result["error"])

    async def test_blocking_again_renews_the_ttl_and_takes_the_newest_reason(self):
        self.put_block("8.8.8.8", hours=1, auto=True)
        result = await main.block_ip_on_opnsense("8.8.8.8", "Second look", "Critical")
        [row] = self.db.list_blocks()
        self.assertEqual((row["reason"], row["auto_blocked"]), ("Second look", False))
        self.assertGreater(main.present_block(row)["remaining_seconds"], 23 * 3600)
        self.assertEqual(result["expires_at"], row["expires_at"])

    async def test_automatic_blocks_skip_addresses_that_are_already_blocked(self):
        self.put_block("8.8.8.8", hours=5)
        result = await main.block_ip_on_opnsense("8.8.8.8", "x", "Critical", auto=True)
        self.assertEqual((result["status"], result["ip"]), ("already_blocked", "8.8.8.8"))
        self.assertEqual(self.api.requests, [])

    async def test_an_expired_block_that_is_still_listed_is_renewed(self):
        self.put_block("8.8.8.8", hours=-1, age_hours=25, auto=True)
        result = await main.block_ip_on_opnsense("8.8.8.8", "x", "Critical", auto=True)
        self.assertEqual(result["status"], "blocked")
        self.assertEqual(len(self.api.requests), 2)

    async def test_automatic_blocks_stop_at_the_hourly_cap_but_manual_ones_do_not(self):
        self.patch("AUTO_BLOCK_MAX_PER_HOUR", 2)
        self.put_block("8.8.4.4", auto=False)  # manual blocks never count towards the cap
        results = [await main.block_ip_on_opnsense(ip, "x", "High", auto=True) for ip in ("8.8.8.8", "1.1.1.1", OTHER)]
        self.assertEqual([r["status"] for r in results], ["blocked", "blocked", "rate_limited"])
        self.assertIn("2 addresses", results[2]["error"])
        self.assertEqual(len(self.api.requests), 4)  # the refused one never reached OPNsense
        self.assertEqual((await main.block_ip_on_opnsense(OTHER, "x", "High"))["status"], "blocked")
        self.put_block("9.9.9.9", auto=True, age_hours=2)  # an hour-old block no longer counts
        self.assertEqual(self.db.count_auto_blocks_since(main.iso_utc(datetime.now(timezone.utc) - timedelta(hours=1))), 2)

    async def test_concurrent_automatic_blocks_cannot_exceed_the_cap(self):
        self.patch("AUTO_BLOCK_MAX_PER_HOUR", 3)
        ips = ["8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9", "149.112.112.112"]
        results = await asyncio.gather(*(main.block_ip_on_opnsense(ip, "x", "High", auto=True) for ip in ips))
        self.assertEqual(sorted(r["status"] for r in results), ["blocked"] * 3 + ["rate_limited"] * 3)
        self.assertEqual(len([r for r in self.api.requests if "/add/" in r.url.path]), 3)
        self.assertEqual(len(self.db.list_blocks()), 3)

    async def test_concurrent_automatic_blocks_of_one_address_make_a_single_firewall_change(self):
        results = await asyncio.gather(*(main.block_ip_on_opnsense(OTHER, "x", "High", auto=True) for _ in range(3)))
        self.assertEqual(sorted(r["status"] for r in results), ["already_blocked", "already_blocked", "blocked"])
        self.assertEqual(len(self.api.requests), 2)  # one add and one reconfigure


class UnblockTest(FirewallCase):
    async def test_unblock_deletes_from_the_alias_reconfigures_and_forgets(self):
        self.put_block("8.8.8.8")
        result = await main.unblock_ip_on_opnsense(" 8.8.8.8 ")
        self.assertEqual(result, {"status": "unblocked", "ip": "8.8.8.8"})
        self.assertEqual(self.api.calls, [
            ("/api/firewall/alias_util/delete/apex_auto_block", {"address": "8.8.8.8"}),
            ("/api/firewall/filter/apply", None),
        ])
        self.assertTrue(all(r.headers.get("authorization", "").startswith("Basic ") for r in self.api.requests))
        self.assertEqual(self.db.list_blocks(), [])

    async def test_unblock_succeeds_when_opnsense_reports_not_found(self):
        self.put_block("8.8.8.8")
        self.use_opnsense(FakeOpnsense(delete=httpx.Response(200, json={"status": "not_found"})))
        result = await main.unblock_ip_on_opnsense("8.8.8.8")
        self.assertEqual(result, {"status": "unblocked", "ip": "8.8.8.8"})
        self.assertEqual(self.db.list_blocks(), [])

    async def test_a_failed_unblock_keeps_the_record_so_it_is_retried(self):
        for name, replies in (
            ("delete", {"delete": httpx.Response(500)}),
            ("apply", {"reconfigure": httpx.Response(500)}),
            ("offline", {"delete": httpx.ConnectError("down")}),
        ):
            with self.subTest(failure=name):
                self.put_block("8.8.8.8")
                self.use_opnsense(FakeOpnsense(**replies))
                result = await main.unblock_ip_on_opnsense("8.8.8.8")
                self.assertEqual(result["status"], "error")
                self.assertEqual([b["ip"] for b in self.db.list_blocks()], ["8.8.8.8"])

    async def test_any_valid_address_can_be_unblocked_even_after_the_whitelist_changed(self):
        self.put_block("8.8.8.8")
        self.patch("AUTO_BLOCK_WHITELIST", main.parse_ip_networks("8.8.8.8", "test"))
        self.assertEqual((await main.unblock_ip_on_opnsense("8.8.8.8"))["status"], "unblocked")
        rejected = await main.unblock_ip_on_opnsense("nonsense")
        self.assertEqual((rejected["status"], rejected["ip"]), ("rejected", "nonsense"))

    async def test_only_if_expired_leaves_missing_and_renewed_blocks_alone(self):
        self.put_block("8.8.8.8", hours=3)
        self.assertEqual(await main.unblock_ip_on_opnsense("8.8.8.8", only_if_expired=True), {"status": "skipped", "ip": "8.8.8.8"})
        self.assertEqual(await main.unblock_ip_on_opnsense("1.1.1.1", only_if_expired=True), {"status": "skipped", "ip": "1.1.1.1"})
        self.assertEqual(self.api.requests, [])
        self.put_block("8.8.8.8", hours=-1, age_hours=25)
        self.assertEqual((await main.unblock_ip_on_opnsense("8.8.8.8", only_if_expired=True))["status"], "unblocked")


class ExpiryTest(FirewallCase):
    async def test_a_sweep_unblocks_exactly_the_expired_addresses(self):
        self.put_block("8.8.8.8", hours=-0.5, age_hours=24)
        self.put_block("1.1.1.1", hours=-3, age_hours=27, auto=True)
        self.put_block(OTHER, hours=2)
        self.assertEqual(await main.expire_blocks(), {"expired": 2, "failed": 0})
        deleted = [body["address"] for path, body in self.api.calls if "/delete/" in path]
        self.assertEqual(deleted, ["1.1.1.1", "8.8.8.8"])  # oldest expiry first
        self.assertEqual([b["ip"] for b in self.db.list_blocks()], [OTHER])

    async def test_a_sweep_never_removes_a_block_renewed_after_the_list_was_read(self):
        self.put_block("8.8.8.8", hours=-1, age_hours=25)
        stale = self.db.expired_blocks(main.utc_now_iso())
        self.put_block("8.8.8.8", hours=24)  # renewed while the sweep was running
        with mock.patch.object(self.db, "expired_blocks", return_value=stale):
            self.assertEqual(await main.expire_blocks(), {"expired": 0, "failed": 0})
        self.assertEqual((self.api.requests, len(self.db.list_blocks())), ([], 1))

    async def test_a_sweep_gives_up_after_repeated_failures_and_the_next_one_retries(self):
        for n in range(5):
            self.put_block(f"8.8.8.{n + 1}", hours=-1, age_hours=25)
        self.use_opnsense(FakeOpnsense(delete=httpx.Response(500)))
        with self.assertLogs(main.log, "WARNING") as logs:
            self.assertEqual(await main.expire_blocks(), {"expired": 0, "failed": 3})
        self.assertEqual(len(logs.records), 3)
        self.assertEqual(len(self.api.requests), 3)
        self.assertEqual(len(self.db.list_blocks()), 5)
        self.use_opnsense(FakeOpnsense())
        self.assertEqual(await main.expire_blocks(), {"expired": 5, "failed": 0})
        self.assertEqual(self.db.list_blocks(), [])

    async def test_a_success_resets_the_failure_streak(self):
        for n in range(4):
            self.put_block(f"8.8.8.{n + 1}", hours=-1, age_hours=25)
        flaky = FakeOpnsense()
        outcomes = iter([httpx.Response(500), httpx.Response(500), None, httpx.Response(500)])

        def handler(request):
            reply = next(outcomes, None) if "/delete/" in request.url.path else None
            return flaky(request) if reply is None else reply

        self.use_opnsense(handler)
        with self.assertLogs(main.log, "WARNING"):
            self.assertEqual(await main.expire_blocks(), {"expired": 1, "failed": 3})

    async def test_a_sweep_without_opnsense_does_nothing(self):
        self.put_block("8.8.8.8", hours=-1, age_hours=25)
        self.patch("url", "", self.provider)
        self.assertEqual(await main.expire_blocks(), {"expired": 0, "failed": 0})
        self.assertEqual(len(self.db.list_blocks()), 1)

    async def test_the_loop_survives_a_failing_sweep_and_stops_on_cancel(self):
        self.patch("BLOCK_EXPIRY_STARTUP_DELAY_SECONDS", 0)
        self.patch("BLOCK_EXPIRY_INTERVAL_SECONDS", 0.01)
        calls = []

        async def sweep():
            calls.append(1)
            if len(calls) == 1:
                raise RuntimeError("database is locked")
            return {"expired": 0, "failed": 0}

        self.patch("expire_blocks", sweep)
        with self.assertLogs(main.log, "ERROR"):
            task = asyncio.create_task(main.block_expiry_loop())
            while len(calls) < 3:
                await asyncio.sleep(0.01)
        task.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await task


class AutoBlockSelectionTest(FirewallCase):
    def test_an_inbound_finding_blocks_the_external_source(self):
        ip, reason, severity = main.auto_block_candidate(finding())
        self.assertEqual((ip, severity), (PUBLIC, "Critical"))
        self.assertTrue(reason.startswith("Auto-block: Critical Reconnaissance / Port Scan (log #7) - BLOCK in igb0"))
        self.assertLessEqual(len(reason), main.BLOCK_REASON_MAX)

    def test_an_egress_finding_blocks_the_external_destination(self):
        row = finding(attack_vector="C2 / Malicious Egress", src_ip="192.168.1.50", dst_ip=OTHER)
        self.assertEqual(main.auto_block_candidate(row)[0], OTHER)
        flipped = finding(attack_vector="C2 / Malicious Egress", src_ip=PUBLIC, dst_ip="192.168.1.50")
        self.assertIsNone(main.auto_block_candidate(flipped))  # never falls back to the other side

    def test_the_side_is_never_swapped_for_other_vectors(self):
        row = finding(attack_vector="Brute Force / Credential Access", src_ip="192.168.1.50", dst_ip=OTHER)
        self.assertIsNone(main.auto_block_candidate(row))  # an internal host attacking out is not blocked by its victim
        self.assertEqual(main.block_target(row), OTHER)  # a person clicking Block IP may still choose that address

    def test_verdicts_that_are_not_attackers_are_never_blocked(self):
        for vector in main.NO_BLOCK_VECTORS:
            with self.subTest(vector=vector):
                self.assertIsNone(main.auto_block_candidate(finding(attack_vector=vector)))

    def test_the_device_that_sent_the_syslog_is_never_blocked(self):
        self.assertIsNone(main.auto_block_candidate(finding(sender_ip=PUBLIC)))
        self.assertIsNone(main.auto_block_candidate(finding(source_host=PUBLIC)))
        self.assertIsNone(main.auto_block_candidate(finding(sender_ip="::ffff:45.33.32.156")))
        self.assertIsNotNone(main.auto_block_candidate(finding(sender_ip=None, source_host=None)))

    def test_findings_the_model_thinks_are_probably_benign_are_skipped(self):
        self.assertIsNone(main.auto_block_candidate(finding(ai_false_positive_score="High")))
        self.assertIsNotNone(main.auto_block_candidate(finding(ai_false_positive_score="Medium")))
        self.assertIsNotNone(main.auto_block_candidate(finding(ai_false_positive_score=None)))

    def test_severity_threshold_follows_auto_block_min_severity(self):
        for min_severity, accepted in (("Critical", {"Critical"}), ("High", {"Critical", "High"})):
            self.patch("AUTO_BLOCK_MIN_SEVERITY", min_severity)
            for severity in ("Critical", "High", "Medium", "Low", "Info", "bogus", None, 3):
                with self.subTest(minimum=min_severity, severity=severity):
                    candidate = main.auto_block_candidate(finding(ai_severity=severity))
                    self.assertEqual(candidate is not None, severity in accepted)

    def test_nothing_is_blocked_automatically_unless_enabled_and_configured(self):
        self.patch("AUTO_BLOCK_ENABLED", False)
        self.assertIsNone(main.auto_block_candidate(finding()))
        self.patch("AUTO_BLOCK_ENABLED", True)
        self.patch("api_key", "", self.provider)
        self.assertIsNone(main.auto_block_candidate(finding()))

    def test_protected_addresses_are_never_candidates(self):
        self.patch("AUTO_BLOCK_WHITELIST", main.parse_ip_networks("45.33.32.0/24", "test"))
        self.assertIsNone(main.auto_block_candidate(finding()))
        self.patch("AUTO_BLOCK_WHITELIST", [])
        self.patch("DEVICE_MAP", {PUBLIC: object()})
        self.assertIsNone(main.auto_block_candidate(finding()))

    def test_correlated_findings_have_no_vector_and_block_their_source(self):
        row = finding(app_name="apex-correlator", ai_severity="High", attack_vector=None, id=9,
                      summary_raw="Port scan burst: 45.33.32.156 hit 20 distinct blocked ports in 2 minutes")
        self.assertIsNone(main.auto_block_candidate(row))  # High is below the default minimum
        self.patch("AUTO_BLOCK_MIN_SEVERITY", "High")
        ip, reason, severity = main.auto_block_candidate(row)
        self.assertEqual((ip, severity), (PUBLIC, "High"))
        self.assertTrue(reason.startswith("Auto-block: High correlated finding (log #9) - Port scan burst"))

    def test_block_target_prefers_the_attacker_and_falls_back_for_manual_blocks(self):
        self.assertEqual(main.block_target(finding(src_ip=PUBLIC, dst_ip=OTHER)), PUBLIC)
        self.assertEqual(main.block_target(finding(attack_vector="C2 / Malicious Egress", src_ip=PUBLIC, dst_ip=OTHER)), OTHER)
        self.assertEqual(main.block_target(finding(src_ip="192.168.1.5", dst_ip=OTHER)), OTHER)
        self.assertIsNone(main.block_target(finding(src_ip="192.168.1.5", dst_ip="10.0.0.4")))
        self.assertIsNone(main.block_target(finding(src_ip=None, dst_ip=None)))

    async def test_a_qualifying_finding_is_blocked_in_the_background(self):
        self.assertTrue(main.schedule_auto_block(finding()))
        [task] = self.state.block_tasks
        await task
        await asyncio.sleep(0)
        self.assertEqual(self.state.block_tasks, set())
        [block] = self.db.list_blocks()
        self.assertEqual((block["ip"], block["auto_blocked"], block["severity"]), (PUBLIC, True, "Critical"))
        self.assertIn("(log #7)", block["reason"])
        self.assertFalse(main.schedule_auto_block(finding(ai_severity="Medium")))
        self.assertEqual(self.state.block_tasks, set())

    async def test_an_unexpected_failure_in_the_background_task_is_contained(self):
        with mock.patch.object(main, "block_ip_on_firewall", mock.AsyncMock(side_effect=RuntimeError("bug"))):
            with self.assertLogs(main.log, "ERROR"):
                await main._run_auto_block(PUBLIC, "r", "Critical", 7)
        capped = {"status": "rate_limited", "ip": PUBLIC, "error": "20 addresses were already blocked"}
        with mock.patch.object(main, "block_ip_on_firewall", mock.AsyncMock(return_value=capped)):
            with self.assertLogs(main.log, "WARNING") as logs:
                await main._run_auto_block(PUBLIC, "r", "Critical", 7)
        self.assertIn("log #7", logs.output[0])

    async def test_the_finding_hook_keeps_discord_and_auto_block_independent(self):
        notifier = mock.Mock()
        host = SimpleNamespace(notifier=notifier)
        main.AppState._finding_hook(host, finding(ai_severity="Medium"))
        notifier.notify_finding.assert_called_once_with(mock.ANY, force=False)
        main.AppState._finding_hook(host, finding(ai_severity="Medium"), correlated=True)
        self.assertEqual(notifier.notify_finding.call_args.kwargs, {"force": True})
        notifier.notify_finding.side_effect = RuntimeError("discord down")
        with self.assertLogs(main.log, "ERROR"):
            main.AppState._finding_hook(host, finding())
        [task] = self.state.block_tasks  # a Discord failure does not stop the block
        await task
        self.assertEqual([b["ip"] for b in self.db.list_blocks()], [PUBLIC])
        notifier.notify_finding.side_effect = None
        notifier.reset_mock()
        with mock.patch.object(main, "schedule_auto_block", side_effect=RuntimeError("bug")), self.assertLogs(main.log, "ERROR"):
            main.AppState._finding_hook(host, finding())
        notifier.notify_finding.assert_called_once()  # and a block failure does not stop Discord


class AnnotationTest(FirewallCase):
    async def test_rows_are_flagged_from_the_active_blocks(self):
        await main.block_ip_on_opnsense(PUBLIC, "Port scan", "Critical", auto=True)
        rows = [finding(), finding(id=8, src_ip=OTHER), finding(id=9, src_ip="192.168.1.5", dst_ip="10.0.0.4")]
        self.assertIs(await main.annotate_blocks(rows), rows)
        self.assertEqual([(r["block_target"], r["blocked"]) for r in rows], [(PUBLIC, True), (OTHER, False), (None, False)])
        block = rows[0]["block"]
        self.assertEqual((block["ip"], block["auto_blocked"], block["reason"]), (PUBLIC, True, "Port scan"))
        self.assertAlmostEqual(block["remaining_seconds"], 24 * 3600, delta=5)
        self.assertEqual((rows[1]["block"], rows[2]["block"]), (None, None))

    async def test_the_flag_follows_unblocking_and_expiry(self):
        await main.block_ip_on_opnsense(PUBLIC, "x", "Critical")
        await main.unblock_ip_on_opnsense(PUBLIC)
        [row] = await main.annotate_blocks([finding()])
        self.assertEqual((row["blocked"], row["block"], row["block_target"]), (False, None, PUBLIC))
        self.put_block(PUBLIC, hours=-1, age_hours=25)  # past its TTL but not swept yet: still in the alias
        [row] = await main.annotate_blocks([finding()])
        self.assertEqual((row["blocked"], row["block"]["remaining_seconds"]), (True, 0))

    async def test_without_opnsense_nothing_is_offered_and_the_database_is_not_queried(self):
        self.patch("api_secret", "", self.provider)
        with mock.patch.object(self.db, "blocks_for_ips") as lookup:
            [row] = await main.annotate_blocks([finding()])
        lookup.assert_not_called()
        self.assertEqual((row["block_target"], row["blocked"], row["block"]), (None, False, None))

    async def test_a_failing_lookup_does_not_break_the_log_list(self):
        with mock.patch.object(self.db, "blocks_for_ips", side_effect=RuntimeError("locked")), self.assertLogs(main.log, "ERROR"):
            [row] = await main.annotate_blocks([finding()])
        self.assertEqual((row["block_target"], row["blocked"]), (PUBLIC, False))

    def test_remaining_time_never_goes_negative_or_raises(self):
        now = datetime(2026, 1, 1, tzinfo=timezone.utc)
        self.assertEqual(main._seconds_until("2026-01-01T00:00:10.500Z", now), 10)
        self.assertEqual(main._seconds_until("2025-12-31T00:00:00.000Z", now), 0)
        for junk in ("", "garbage", None):
            self.assertEqual(main._seconds_until(junk, now), 0)


class OpnsenseHealthTest(FirewallCase):
    ONLINE = {
        "state": "online", "label": "OPNsense: Online",
        "detail": "Connected to https://fw.example.net (alias: apex_auto_block)",
    }

    def probes(self):
        return [r for r in self.api.requests if "/alias_util/list/" in r.url.path]

    async def test_unconfigured_reports_the_problem_without_calling_opnsense(self):
        self.patch("api_secret", "", self.provider)
        health = await main.check_opnsense_health(force=True)
        self.assertEqual(health, {
            "state": "unconfigured", "label": "OPNsense: Unconfigured", "detail": main.opnsense_config_problem(),
        })
        self.assertIn("OPNSENSE_API_SECRET", health["detail"])
        self.assertEqual(self.api.requests, [])

    async def test_online_is_an_authenticated_read_only_alias_list_with_a_5_second_timeout(self):
        self.assertEqual(await main.check_opnsense_health(), self.ONLINE)
        [request] = self.api.requests
        self.assertEqual((request.method, request.url.path), ("GET", "/api/firewall/alias_util/list/apex_auto_block"))
        self.assertEqual(request.headers["authorization"], "Basic " + base64.b64encode(b"key123:s3cr3t").decode())
        self.assertEqual(request.extensions["timeout"], {"connect": 5.0, "read": 5.0, "write": 5.0, "pool": 5.0})

    async def test_rejected_credentials_are_an_auth_error(self):
        for status in (401, 403):
            with self.subTest(status=status):
                self.use_opnsense(FakeOpnsense(list=httpx.Response(status)))
                self.assertEqual(await main.check_opnsense_health(force=True), {
                    "state": "auth_error", "label": "OPNsense: Auth Error",
                    "detail": f"HTTP {status} — verify API key/secret and Firewall: Diagnostics: Aliases permissions",
                })

    async def test_timeouts_tls_and_connection_failures_and_server_errors_are_offline(self):
        for reply, detail in (
            (httpx.ReadTimeout("slow"), "OPNsense did not answer in time"),
            (httpx.ConnectError("[SSL: CERTIFICATE_VERIFY_FAILED] self-signed certificate"),
             "the OPNsense TLS certificate could not be verified (self-signed? set OPNSENSE_VERIFY_SSL=false)"),
            (httpx.ConnectError("connection refused"), "cannot reach OPNsense (ConnectError)"),
            (httpx.Response(500), "OPNsense answered HTTP 500"),
            (httpx.Response(503), "OPNsense answered HTTP 503"),
        ):
            with self.subTest(detail=detail):
                self.use_opnsense(FakeOpnsense(list=reply))
                self.assertEqual(await main.check_opnsense_health(force=True),
                                 {"state": "offline", "label": "OPNsense: Offline", "detail": detail})

    async def test_unexpected_answers_are_offline_without_leaking_secrets(self):
        for status in (302, 404):
            with self.subTest(status=status):
                self.use_opnsense(FakeOpnsense(list=httpx.Response(status, headers={"location": "https://elsewhere/"})))
                health = await main.check_opnsense_health(force=True)
                self.assertEqual((health["state"], health["label"]), ("offline", "OPNsense: Offline"))
                self.assertIn(f"HTTP {status}", health["detail"])
                for secret in ("s3cr3t", "key123"):
                    self.assertNotIn(secret, health["detail"])

    async def test_a_result_is_cached_for_60_seconds_unless_forced(self):
        self.assertEqual(await main.check_opnsense_health(), self.ONLINE)
        self.use_opnsense(FakeOpnsense(list=httpx.Response(401)))
        self.assertEqual(await main.check_opnsense_health(), self.ONLINE)  # still cached
        self.assertEqual(self.probes(), [])
        self.assertEqual((await main.check_opnsense_health(force=True))["state"], "auth_error")
        self.use_opnsense(FakeOpnsense())
        stamp, cached = self.state.opnsense_health
        self.state.opnsense_health = (stamp - 59, cached)
        self.assertEqual((await main.check_opnsense_health())["state"], "auth_error")
        self.state.opnsense_health = (stamp - 61, cached)
        self.assertEqual(await main.check_opnsense_health(), self.ONLINE)
        self.assertEqual(len(self.probes()), 1)

    async def test_concurrent_checks_share_one_probe(self):
        results = await asyncio.gather(*(main.check_opnsense_health() for _ in range(5)))
        self.assertEqual(results, [self.ONLINE] * 5)
        self.assertEqual(len(self.probes()), 1)

    async def test_block_and_unblock_outcomes_update_the_cached_health(self):
        self.use_opnsense(FakeOpnsense(list=httpx.Response(502)))
        self.assertEqual((await main.check_opnsense_health())["state"], "offline")
        self.assertEqual((await main.block_ip_on_opnsense("8.8.8.8", "", "High"))["status"], "blocked")
        self.assertEqual(await main.check_opnsense_health(), self.ONLINE)  # the successful call proved the connection
        self.assertEqual(len(self.probes()), 1)
        self.use_opnsense(FakeOpnsense(delete=httpx.Response(500), list=httpx.Response(403)))
        self.assertEqual((await main.unblock_ip_on_opnsense("8.8.8.8"))["status"], "error")
        self.assertIsNone(self.state.opnsense_health)  # the failure dropped the cache, so the next check probes
        self.assertEqual((await main.check_opnsense_health())["state"], "auth_error")
        self.assertEqual(len(self.probes()), 1)
        self.use_opnsense(FakeOpnsense(add=httpx.Response(401)))
        self.state.opnsense_health = (main.time.monotonic(), self.ONLINE)
        self.assertEqual((await main.block_ip_on_opnsense("1.1.1.1", "", "High"))["status"], "error")
        self.assertIsNone(self.state.opnsense_health)
        self.use_opnsense(FakeOpnsense())
        self.assertEqual((await main.unblock_ip_on_opnsense("8.8.8.8"))["status"], "unblocked")
        self.assertEqual((self.state.opnsense_health[1], self.probes()), (self.ONLINE, []))

    async def test_ping_endpoint_probes_now_and_refreshes_the_cache(self):
        self.assertEqual(await main.check_opnsense_health(), self.ONLINE)
        self.use_opnsense(FakeOpnsense(list=httpx.Response(401)))
        self.assertEqual((await main.api_opnsense_ping())["state"], "auth_error")
        self.assertEqual((await main.check_opnsense_health())["state"], "auth_error")
        self.assertEqual(len(self.probes()), 1)

    async def test_status_endpoint_includes_the_connection_health(self):
        self.state.enricher = SimpleNamespace(
            geoip=SimpleNamespace(enabled=False, country_reader=None, asn_reader=None),
            rdns=SimpleNamespace(enabled=False, source=None), macs=None,
        )
        self.state.notifier = SimpleNamespace(enabled=False, min_severity="High")
        self.state.heartbeat = SimpleNamespace(stale=lambda: [])
        self.state.digest = SimpleNamespace(scheduled=False, last_sent=None, last_error=None)
        self.state.geoip_last_update = self.state.last_maintenance = None
        status = await main.api_status()
        self.assertEqual((status["firewall_provider"], status["firewall_provider_label"]), ("opnsense", "OPNsense"))
        self.assertEqual(status["firewall_health"], status["opnsense_health"])
        self.assertEqual(status["opnsense_health"], self.ONLINE)
        self.assertNotIn("s3cr3t", json.dumps(status))


class ProviderTest(FirewallCase):
    def configure(self, name, handler, *, url="https://fw.example.net", key="token", secret="", target="blocked"):
        provider = main.FIREWALL_PROVIDERS[name](url, key, secret, target, False)
        self.patch("FIREWALL", provider)
        self.patch("FIREWALL_PROVIDER", name)
        self.requests = []

        def record(request):
            self.requests.append(request)
            return handler(request)

        self.use_opnsense(record)
        return provider

    async def test_pfsense_preserves_other_alias_members_and_applies_changes(self):
        alias = {"id": 0, "name": "blocked", "address": [OTHER], "detail": ["existing entry"]}
        endpoint = "/api/v2/firewall/alias"

        def handle(request):
            if request.method == "GET":
                self.assertEqual((request.url.path, request.url.params["name"]), (endpoint, "blocked"))
                return httpx.Response(200, json={"data": alias})
            if request.method == "PATCH":
                self.assertEqual(request.url.path, endpoint)
                payload = json.loads(request.content)
                self.assertEqual(payload["id"], 0)
                alias.update(payload)
            else:
                self.assertEqual((request.method, request.url.path), ("POST", "/api/v2/firewall/apply"))
            return httpx.Response(200, json={"code": 200})

        provider = self.configure("pfsense", handle)
        self.assertEqual((await provider.health_check())["label"], "pfSense: Online")
        await provider.add_ip(PUBLIC, "scan", "High", 6)
        self.assertEqual(alias["address"], [OTHER, PUBLIC])
        await provider.add_ip(PUBLIC, "renew", "High", 6)
        alias["detail"].append("apex")
        await provider.remove_ip(OTHER)
        self.assertEqual((alias["address"], alias["detail"]), ([PUBLIC], ["apex"]))
        self.assertEqual([r.method for r in self.requests],
                         ["GET", "GET", "PATCH", "POST", "GET", "POST", "GET", "PATCH", "POST"])
        self.assertTrue(all(r.headers["Authorization"] == "Bearer token" for r in self.requests))
        provider.api_secret = "secret"
        await provider.health_check()
        self.assertEqual(self.requests[-1].headers["Authorization"], "Basic " + base64.b64encode(b"token:secret").decode())

    async def test_pfsense_does_not_overwrite_a_wrong_alias_or_invalid_membership(self):
        for data in ([{"name": "wrong", "id": 0, "address": []}], {"name": "blocked", "id": 0, "address": None}):
            with self.subTest(data=data):
                self.configure("pfsense", lambda r: httpx.Response(200, json={"data": data}))
                result = await main.block_ip_on_firewall(PUBLIC, "scan", "High")
                self.assertEqual((result["status"], self.db.list_blocks()), ("error", []))
                self.assertEqual([r.method for r in self.requests], ["GET"])

    async def test_pfsense_retries_apply_after_membership_was_already_removed(self):
        members = [PUBLIC]
        apply_status = 503

        def handle(request):
            if request.method == "GET":
                if request.url.path.endswith("/alias"):
                    return httpx.Response(400, json={"message": "id required"})
                self.assertEqual((request.url.path, request.url.params["name"]), ("/api/v2/firewall/aliases", "blocked"))
                return httpx.Response(200, json={"data": [{"id": 3, "name": "blocked", "address": members}]})
            if request.method == "PATCH":
                members[:] = json.loads(request.content)["address"]
                return httpx.Response(200)
            return httpx.Response(apply_status)

        self.configure("pfsense", handle)
        self.put_block(PUBLIC, hours=-1)
        self.assertEqual(await main.expire_blocks(), {"expired": 0, "failed": 1})
        self.assertEqual(members, [])
        self.assertIsNotNone(self.db.get_block(PUBLIC))
        apply_status = 200
        self.assertEqual(await main.expire_blocks(), {"expired": 1, "failed": 0})
        self.assertEqual([r.method for r in self.requests].count("PATCH"), 1)

    async def test_unifi_updates_only_the_selected_group_by_name_or_id(self):
        path = "/proxy/network/api/s/branch/rest/firewallgroup"
        group = {"_id": "g1", "name": "blocked", "group_type": "address-group", "group_members": [OTHER]}

        def handle(request):
            if request.method == "GET":
                self.assertEqual(request.url.path, path)
                return httpx.Response(200, json={"data": [{"_id": "g2", "name": "other"}, group]})
            self.assertEqual((request.method, request.url.path), ("PUT", path + "/g1"))
            payload = json.loads(request.content)
            self.assertEqual(payload["group_type"], "address-group")
            group.update(payload)
            return httpx.Response(200, json={"meta": {"rc": "ok"}})

        provider = self.configure("unifi", handle, secret="ignored")
        provider.site = "branch"
        self.assertEqual((await provider.health_check())["label"], "UniFi: Online")
        await provider.add_ip(PUBLIC, "", "", 1)
        self.assertEqual(group["group_members"], [OTHER, PUBLIC])
        provider.target = "g1"
        await provider.remove_ip(PUBLIC)
        self.assertEqual(group["group_members"], [OTHER])
        self.assertEqual([r.method for r in self.requests], ["GET", "GET", "PUT", "GET", "PUT"])
        self.assertTrue(all(r.headers["X-API-Key"] == "token" and "Authorization" not in r.headers for r in self.requests))
        provider.target = "missing"
        with self.assertRaises(main.FirewallError):
            await provider.add_ip(PUBLIC, "", "", 1)
        self.assertEqual(self.requests[-1].method, "GET")

    async def test_webhook_payload_and_expiry_use_configured_urls(self):
        url = "https://1.1.1.1/hooks/block?token=private"
        provider = self.configure("webhook", lambda r: httpx.Response(204), url=url)
        provider.unblock_url = ""
        self.assertEqual((await main.block_ip_on_firewall("1.1.1.1", "", ""))["status"], "rejected")
        self.assertFalse(self.requests)
        result = await main.api_block_ip(main.BlockRequest(ip=PUBLIC, reason="Port scan", severity="High"))
        self.assertEqual(result["status"], "blocked")
        [request] = self.requests
        self.assertEqual((request.method, str(request.url), request.headers["Authorization"]), ("POST", url, "Bearer token"))
        payload = json.loads(request.content)
        timestamp = payload.pop("timestamp")
        self.assertIsNotNone(datetime.fromisoformat(timestamp.replace("Z", "+00:00")).tzinfo)
        self.assertEqual(payload, {"action": "block", "ip": PUBLIC, "reason": "Port scan", "severity": "High",
                                  "ttl_hours": 24, "target": "blocked"})
        await main.api_unblock_ip(PUBLIC)
        self.assertEqual(str(self.requests[-1].url), url)
        self.assertEqual(json.loads(self.requests[-1].content)["action"], "unblock")
        provider.api_secret = "secret"
        provider.unblock_url = "https://hooks.example.net/lift"
        self.put_block(PUBLIC, hours=-1)
        self.assertEqual(await main.expire_blocks(), {"expired": 1, "failed": 0})
        req = self.requests[-1]
        self.assertEqual((req.method, str(req.url)), ("POST", provider.unblock_url))
        self.assertEqual(req.headers["Authorization"], "Basic " + base64.b64encode(b"token:secret").decode())
        payload = json.loads(req.content)
        self.assertEqual((payload["action"], payload["ip"], payload["ttl_hours"]), ("unblock", PUBLIC, 0))
        listing = await main.api_blocks()
        self.assertEqual(listing["history"][0]["status"], "expired")
        self.assertEqual((listing["firewall_provider"], listing["firewall_provider_label"]), ("webhook", "Webhook"))
        self.assertEqual(listing["alias"], provider.target)
        for name in ("configured", "problem", "health"):
            self.assertEqual(listing["firewall_" + name], listing["opnsense_" + name])
        self.assertNotIn("token=private", json.dumps(listing))

    async def test_webhook_health_is_read_only_and_distinguishes_reachability_from_auth(self):
        for status, expected in ((200, "online"), (204, "online"), (405, "online"), (401, "auth_error"),
                                 (403, "auth_error"), (302, "offline"), (503, "offline")):
            with self.subTest(status=status):
                provider = self.configure("webhook", lambda r: httpx.Response(status), key="")
                self.assertEqual((await provider.health_check())["state"], expected)
                [request] = self.requests
                self.assertEqual(request.method, "GET")
                self.assertNotIn("Authorization", request.headers)


class BlockHistoryTest(FirewallCase):
    def history(self, ip):
        return [dict(r) for r in self.db._writer.execute(
            "SELECT ip, reason, severity, auto_blocked, status, blocked_at, ended_at FROM block_history WHERE ip = ? "
            "ORDER BY id", (ip,),
        )]

    async def test_blocks_open_an_entry_that_manual_unblocks_and_expiry_close(self):
        blocked = await main.block_ip_on_opnsense(PUBLIC, "Port scan", "Critical", auto=True)
        [entry] = self.history(PUBLIC)
        self.assertEqual(entry, {
            "ip": PUBLIC, "reason": "Port scan", "severity": "Critical", "auto_blocked": 1, "status": "active",
            "blocked_at": blocked["blocked_at"], "ended_at": None,
        })
        self.use_opnsense(FakeOpnsense(delete=httpx.Response(500)))
        await self.fail_unblock(PUBLIC)
        self.assertEqual([e["status"] for e in self.history(PUBLIC)], ["active"])  # a failed unblock keeps it open
        self.use_opnsense(FakeOpnsense())
        await main.api_unblock_ip(PUBLIC)
        [entry] = self.history(PUBLIC)
        self.assertEqual(entry["status"], "unblocked")
        self.assertLessEqual(blocked["blocked_at"], entry["ended_at"])
        self.assertLessEqual(entry["ended_at"], main.utc_now_iso())

        await main.block_ip_on_opnsense(OTHER, "", "High")
        self.put_block(OTHER, hours=-1, age_hours=25)  # the TTL ran out
        self.assertEqual(await main.expire_blocks(), {"expired": 1, "failed": 0})
        [entry] = self.history(OTHER)
        self.assertEqual((entry["status"], entry["reason"], entry["auto_blocked"]), ("expired", "seeded", 0))
        self.assertIsNotNone(entry["ended_at"])
        self.assertEqual(self.db.list_blocks(), [])

    async def fail_unblock(self, ip):
        with self.assertRaises(HTTPException):
            await main.api_unblock_ip(ip)

    async def test_a_renewal_updates_the_open_entry_and_a_new_block_opens_another(self):
        await main.block_ip_on_opnsense(PUBLIC, "first", "High")
        await main.block_ip_on_opnsense(PUBLIC, "second", "Critical")
        self.assertEqual([(e["reason"], e["status"]) for e in self.history(PUBLIC)], [("second", "active")])
        await main.unblock_ip_on_opnsense(PUBLIC)
        await main.block_ip_on_opnsense(PUBLIC, "again", "High")
        self.assertEqual([(e["reason"], e["status"]) for e in self.history(PUBLIC)],
                         [("second", "unblocked"), ("again", "active")])

    async def test_get_blocks_returns_active_blocks_history_and_counters(self):
        await main.block_ip_on_opnsense("8.8.8.8", "Manual", "High")
        await main.block_ip_on_opnsense("1.1.1.1", "Auto", "Critical", auto=True)
        await main.unblock_ip_on_opnsense("1.1.1.1")
        self.put_block(OTHER, hours=-6, age_hours=30, auto=True)  # an automatic block from before the 24h window
        await main.expire_blocks()
        listing = await main.api_blocks()
        self.assertEqual([b["ip"] for b in listing["active"]], ["8.8.8.8"])
        self.assertEqual(listing["active"], listing["blocks"])
        self.assertTrue(abs(listing["active"][0]["remaining_seconds"] - 24 * 3600) < 5)
        self.assertEqual([(h["ip"], h["status"], h["auto_blocked"]) for h in listing["history"]],
                         [(OTHER, "expired", True), ("1.1.1.1", "unblocked", True)])  # most recently ended first
        self.assertEqual(set(listing["history"][0]),
                         {"id", "ip", "reason", "severity", "auto_blocked", "status", "blocked_at", "ended_at"})
        self.assertEqual(listing["summary"], {"active": 1, "auto_blocked_24h": 1, "history_total": 3, "history_count": 2})
        dump = json.dumps(listing)
        for secret in ("s3cr3t", "key123", "fw.example.net"):
            self.assertNotIn(secret, dump)


class EndpointTest(FirewallCase):
    async def fail(self, awaitable, status):
        with self.assertRaises(HTTPException) as caught:
            await awaitable
        self.assertEqual(caught.exception.status_code, status)
        return caught.exception.detail

    async def test_post_blocks_and_get_lists_with_the_time_left(self):
        reply = await main.api_block_ip(main.BlockRequest(ip=" 8.8.8.8 ", reason="Seen scanning", severity="High"))
        self.assertEqual((reply["ok"], reply["status"], reply["ip"], reply["auto_blocked"]), (True, "blocked", "8.8.8.8", False))
        await main.block_ip_on_opnsense("1.1.1.1", "Auto", "Critical", auto=True)
        listing = await main.api_blocks()
        self.assertEqual((listing["count"], listing["configured"], listing["problem"]), (2, True, None))
        self.assertEqual({b["ip"] for b in listing["blocks"]}, {"8.8.8.8", "1.1.1.1"})
        self.assertEqual(listing["alias"], "apex_auto_block")
        self.assertTrue(all(abs(b["remaining_seconds"] - 24 * 3600) < 5 for b in listing["blocks"]))
        self.assertIn("server_time", listing)
        dump = json.dumps(listing)
        for secret in ("s3cr3t", "key123", "fw.example.net"):
            self.assertNotIn(secret, dump)

    async def test_get_reports_why_blocking_is_unavailable(self):
        self.patch("url", "", self.provider)
        listing = await main.api_blocks()
        self.assertEqual((listing["configured"], listing["blocks"]), (False, []))
        self.assertIn("OPNSENSE_URL", listing["problem"])
        self.assertNotIn("OPNSENSE_API_KEY", listing["problem"])

    async def test_post_maps_refusals_to_http_errors(self):
        detail = await self.fail(main.api_block_ip(main.BlockRequest(ip="192.168.1.5")), 422)
        self.assertEqual(detail, "Refusing to block 192.168.1.5: it is a private or documentation address.")
        await self.fail(main.api_block_ip(main.BlockRequest(ip="not an ip")), 422)
        self.patch("api_key", "", self.provider)
        detail = await self.fail(main.api_block_ip(main.BlockRequest(ip="8.8.8.8")), 400)
        self.assertIn("OPNSENSE_API_KEY", detail)
        self.patch("api_key", "key123", self.provider)
        self.use_opnsense(FakeOpnsense(add=httpx.Response(401)))
        detail = await self.fail(main.api_block_ip(main.BlockRequest(ip="8.8.8.8")), 502)
        self.assertIn("rejected the API key", detail)
        self.assertEqual(self.db.list_blocks(), [])

    def test_the_request_model_validates_and_ignores_extras(self):
        self.assertIsNone(main.BlockRequest(ip="8.8.8.8", extra="x").reason)
        for bad in ({}, {"ip": ""}, {"ip": "1" * 65}, {"ip": "8.8.8.8", "reason": "x" * 2001}, {"ip": "8.8.8.8", "severity": "x" * 17}):
            with self.subTest(payload=bad), self.assertRaises(ValidationError):
                main.BlockRequest(**bad)

    async def test_delete_unblocks_and_maps_failures(self):
        await self.fail(main.api_unblock_ip("not an ip"), 422)
        await self.fail(main.api_unblock_ip("8.8.8.8"), 404)  # only what this app blocked can be removed
        self.put_block("8.8.8.8")
        self.use_opnsense(FakeOpnsense(delete=httpx.Response(500)))
        detail = await self.fail(main.api_unblock_ip("8.8.8.8"), 502)
        self.assertIn("HTTP 500", detail)
        self.assertEqual(len(self.db.list_blocks()), 1)
        self.use_opnsense(FakeOpnsense())
        self.assertEqual(await main.api_unblock_ip("8.8.8.8"), {"ok": True, "status": "unblocked", "ip": "8.8.8.8"})
        self.assertEqual(self.db.list_blocks(), [])
        self.put_block("2606:4700:4700::1111")
        self.assertEqual((await main.api_unblock_ip("2606:4700:4700:0:0:0:0:1111"))["ip"], "2606:4700:4700::1111")
        self.patch("url", "", self.provider)
        self.put_block("8.8.4.4")
        await self.fail(main.api_unblock_ip("8.8.4.4"), 400)


class BlockStoreTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db = main.Database(str(Path(tmp.name) / "test.db"))
        self.db.open()
        self.addCleanup(self.db.close)

    def test_active_blocks_table_matches_the_documented_schema(self):
        columns = [tuple(row)[1:3] + (tuple(row)[5],) for row in self.db._writer.execute("PRAGMA table_info(active_blocks)")]
        self.assertEqual(columns, [
            ("ip", "TEXT", 1), ("reason", "TEXT", 0), ("severity", "TEXT", 0), ("blocked_at", "TEXT", 0),
            ("expires_at", "TEXT", 0), ("auto_blocked", "INTEGER", 0),
        ])

    def test_blocks_round_trip_and_the_newest_request_wins(self):
        self.db.upsert_block("8.8.8.8", "first", "High", "2026-01-01T00:00:00.000Z", "2026-01-02T00:00:00.000Z", True)
        self.db.upsert_block("1.1.1.1", "other", None, "2026-01-01T01:00:00.000Z", "2026-01-02T01:00:00.000Z", False)
        self.db.upsert_block("8.8.8.8", "second", "Critical", "2026-01-01T02:00:00.000Z", "2026-01-02T02:00:00.000Z", False)
        self.assertEqual(self.db.get_block("8.8.8.8"), {
            "ip": "8.8.8.8", "reason": "second", "severity": "Critical", "blocked_at": "2026-01-01T02:00:00.000Z",
            "expires_at": "2026-01-02T02:00:00.000Z", "auto_blocked": False,
        })
        self.assertEqual([b["ip"] for b in self.db.list_blocks()], ["8.8.8.8", "1.1.1.1"])  # newest first
        self.assertIsNone(self.db.get_block("9.9.9.9"))
        self.assertTrue(self.db.delete_block("8.8.8.8"))
        self.assertFalse(self.db.delete_block("8.8.8.8"))

    def test_expired_and_hourly_queries(self):
        self.db.upsert_block("8.8.8.8", "", "High", "2026-01-01T00:00:00.000Z", "2026-01-01T12:00:00.000Z", True)
        self.db.upsert_block("1.1.1.1", "", "High", "2026-01-01T00:30:00.000Z", "2026-01-01T10:00:00.000Z", True)
        self.db.upsert_block("9.9.9.9", "", "High", "2026-01-01T05:00:00.000Z", "2026-01-01T13:00:00.000Z", False)
        self.assertEqual([b["ip"] for b in self.db.expired_blocks("2026-01-01T12:00:00.000Z")], ["1.1.1.1", "8.8.8.8"])
        self.assertEqual(self.db.expired_blocks("2025-12-31T00:00:00.000Z"), [])
        self.assertEqual(self.db.count_auto_blocks_since("2026-01-01T00:10:00.000Z"), 1)
        self.assertEqual(self.db.count_auto_blocks_since("2026-01-01T00:00:00.000Z"), 2)

    def test_large_lookups_are_chunked(self):
        ips = [f"10.{n // 250}.{n % 250}.1" for n in range(900)]
        for ip in ips[::3]:
            self.db.upsert_block(ip, "", "High", "2026-01-01T00:00:00.000Z", "2026-01-02T00:00:00.000Z", False)
        found = self.db.blocks_for_ips(ips + ips[:50])
        self.assertEqual(set(found), set(ips[::3]))
        self.assertEqual(self.db.blocks_for_ips([]), {})

    def test_block_history_table_matches_the_documented_schema(self):
        columns = [tuple(row)[1:4] + (tuple(row)[5],) for row in self.db._writer.execute("PRAGMA table_info(block_history)")]
        self.assertEqual(columns, [
            ("id", "INTEGER", 0, 1), ("ip", "TEXT", 1, 0), ("reason", "TEXT", 0, 0), ("severity", "TEXT", 0, 0),
            ("auto_blocked", "INTEGER", 0, 0), ("status", "TEXT", 0, 0), ("blocked_at", "TEXT", 1, 0),
            ("ended_at", "TEXT", 0, 0),
        ])
        sql = self.db._writer.execute("SELECT sql FROM sqlite_master WHERE name = 'block_history'").fetchone()[0]
        self.assertIn("AUTOINCREMENT", sql)

    def test_history_closes_with_the_outcome_even_for_blocks_without_an_entry(self):
        self.db.upsert_block("8.8.8.8", "scan", "High", "2026-01-01T00:00:00.000Z", "2026-01-02T00:00:00.000Z", True)
        self.db._writer.execute(  # recorded by a build without block_history
            "INSERT INTO active_blocks (ip, reason, severity, blocked_at, expires_at, auto_blocked) "
            "VALUES ('1.1.1.1', 'legacy', 'Critical', '2026-01-01T01:00:00.000Z', '2026-01-02T01:00:00.000Z', 0)"
        )
        self.assertTrue(self.db.delete_block("8.8.8.8", "expired"))
        self.assertTrue(self.db.delete_block("1.1.1.1"))
        self.assertFalse(self.db.delete_block("1.1.1.1", "expired"))
        with self.assertRaises(ValueError):
            self.db.delete_block("9.9.9.9", "deleted")
        history, counts = self.db.block_history("2026-01-01T00:00:00.000Z")
        self.assertEqual([(h["ip"], h["reason"], h["status"], h["auto_blocked"], h["blocked_at"]) for h in history], [
            ("1.1.1.1", "legacy", "unblocked", False, "2026-01-01T01:00:00.000Z"),
            ("8.8.8.8", "scan", "expired", True, "2026-01-01T00:00:00.000Z"),
        ])
        self.assertTrue(all(h["ended_at"] for h in history))
        self.assertEqual(counts, {"total": 2, "ended": 2, "auto_since": 1})
        self.assertEqual(self.db.block_history("2026-01-01T00:00:01.000Z")[1]["auto_since"], 0)

    def test_only_the_newest_100_ended_entries_are_kept_and_open_entries_never_pruned(self):
        stamp = ("2026-01-01T00:00:00.000Z", "2026-01-02T00:00:00.000Z")
        for n in range(3):
            self.db.upsert_block(f"9.9.9.{n}", "", "High", *stamp, False)
        ended = [f"8.8.{n // 200}.{n % 200}" for n in range(main.BLOCK_HISTORY_MAX + 5)]
        for ip in ended:
            self.db.upsert_block(ip, "", "High", *stamp, False)
            self.db.delete_block(ip, "expired")
        history, counts = self.db.block_history(stamp[0], limit=500)
        self.assertEqual([h["ip"] for h in history], ended[:4:-1])  # newest first, the 5 oldest pruned
        self.assertEqual(counts, {"total": 103, "ended": 100, "auto_since": 0})
        open_rows = self.db._writer.execute("SELECT COUNT(*) FROM block_history WHERE status = 'active'").fetchone()[0]
        self.assertEqual(open_rows, 3)

    def test_existing_blocks_get_an_open_history_entry_when_the_database_is_upgraded(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = str(Path(tmp) / "old.db")
            with closing(sqlite3.connect(path)) as conn, conn:
                conn.execute(
                    "CREATE TABLE active_blocks (ip TEXT PRIMARY KEY, reason TEXT, severity TEXT, blocked_at TEXT NOT NULL, "
                    "expires_at TEXT NOT NULL, auto_blocked INTEGER NOT NULL DEFAULT 0)"
                )
                conn.execute("INSERT INTO active_blocks VALUES ('8.8.8.8', 'old', 'High', '2026-01-01T00:00:00.000Z', "
                             "'2026-01-02T00:00:00.000Z', 1)")
            for _ in range(2):  # reopening must not add a second entry
                db = main.Database(path)
                db.open()
                rows = [tuple(r) for r in db._writer.execute(
                    "SELECT ip, reason, severity, auto_blocked, status, blocked_at, ended_at FROM block_history")]
                db.close()
                self.assertEqual(rows, [("8.8.8.8", "old", "High", 1, "active", "2026-01-01T00:00:00.000Z", None)])


class EnvironmentConfigTest(unittest.TestCase):
    """The settings are read once at import, so each case starts a fresh interpreter with a clean environment."""

    PROBE = (
        "import json, main; print(json.dumps({'url': main.OPNSENSE_URL, 'key': main.OPNSENSE_API_KEY, "
        "'secret': main.OPNSENSE_API_SECRET, 'alias': main.OPNSENSE_BLOCK_ALIAS, 'verify': main.OPNSENSE_VERIFY_SSL, "
        "'enabled': main.AUTO_BLOCK_ENABLED, 'severity': main.AUTO_BLOCK_MIN_SEVERITY, 'ttl': main.AUTO_BLOCK_TTL_HOURS, "
        "'whitelist': [str(n) for n in main.AUTO_BLOCK_WHITELIST], 'configured': main.opnsense_configured(), "
        "'problem': main.opnsense_config_problem()}))"
    )

    def read(self, probe=None, **env):
        clean = {k: v for k, v in os.environ.items() if not k.startswith(("OPNSENSE_", "AUTO_BLOCK_", "FIREWALL_"))
                 and k not in ("UNIFI_SITE", "WEBHOOK_UNBLOCK_URL")}
        with tempfile.TemporaryDirectory() as tmp:
            done = subprocess.run(
                [sys.executable, "-c", probe or self.PROBE], cwd=ROOT, capture_output=True, text=True, timeout=120,
                env={**clean, "PYTHONDONTWRITEBYTECODE": "1", "DB_PATH": str(Path(tmp) / "x.db"), **env},
            )
        self.assertEqual(done.returncode, 0, done.stderr)
        return json.loads(done.stdout.strip().splitlines()[-1]), done.stderr

    def test_provider_receives_resolved_generic_values_and_per_setting_legacy_fallbacks(self):
        probe = ("import json, main; p = main.FIREWALL; print(json.dumps([main.FIREWALL_PROVIDER, p.display_name, "
                 "p.url, p.api_key, p.api_secret, p.target, p.verify_ssl]))")
        legacy = dict(OPNSENSE_URL="old.lan/ui", OPNSENSE_API_KEY="old-key", OPNSENSE_API_SECRET="old-secret",
                      OPNSENSE_BLOCK_ALIAS="old_target", OPNSENSE_VERIFY_SSL="true")
        config, _ = self.read(probe, **legacy, FIREWALL_URL="", FIREWALL_API_KEY=" ", FIREWALL_API_SECRET="",
                              FIREWALL_BLOCK_TARGET="", FIREWALL_VERIFY_SSL="")
        self.assertEqual(config, ["opnsense", "OPNsense", "https://old.lan", "old-key", "old-secret", "old_target", True])
        config, _ = self.read(probe, **legacy, FIREWALL_PROVIDER="pfSense", FIREWALL_URL="new.lan:8443/",
                              FIREWALL_API_KEY="new-key", FIREWALL_BLOCK_TARGET="new_target", FIREWALL_VERIFY_SSL="false")
        self.assertEqual(config, ["pfsense", "pfSense", "https://new.lan:8443", "new-key", "old-secret", "new_target", False])
        config, _ = self.read(probe, FIREWALL_PROVIDER="webhook", FIREWALL_URL="https://hook.lan/block?token=key",
                              FIREWALL_API_SECRET="new-secret")
        self.assertEqual(config, ["webhook", "Webhook", "https://hook.lan/block?token=key", "", "new-secret", "apex_blocked_ips", False])

    def test_the_dockerfile_defaults_leave_blocking_off(self):
        config, _ = self.read(
            OPNSENSE_URL="", OPNSENSE_API_KEY="", OPNSENSE_API_SECRET="", OPNSENSE_BLOCK_ALIAS="apex_auto_block",
            OPNSENSE_VERIFY_SSL="false", AUTO_BLOCK_ENABLED="false", AUTO_BLOCK_MIN_SEVERITY="Critical",
            AUTO_BLOCK_TTL_HOURS="24", AUTO_BLOCK_WHITELIST="",
        )
        self.assertEqual(config, {
            "url": "", "key": "", "secret": "", "alias": "apex_auto_block", "verify": False, "enabled": False,
            "severity": "Critical", "ttl": 24, "whitelist": [], "configured": False,
            "problem": "OPNsense blocking is not configured: set OPNSENSE_URL, OPNSENSE_API_KEY, OPNSENSE_API_SECRET "
                       "in the container environment and restart.",
        })

    def test_every_setting_is_read_and_normalised(self):
        config, stderr = self.read(
            OPNSENSE_URL="fw.lan:8443/ui/", OPNSENSE_API_KEY=" k ", OPNSENSE_API_SECRET="topsecret", OPNSENSE_BLOCK_ALIAS="my_blocks",
            OPNSENSE_VERIFY_SSL="true", AUTO_BLOCK_ENABLED="TRUE", AUTO_BLOCK_MIN_SEVERITY="high", AUTO_BLOCK_TTL_HOURS="6",
            AUTO_BLOCK_WHITELIST="8.8.8.8, 10.0.0.0/8 bogus",
        )
        self.assertEqual(config, {
            "url": "https://fw.lan:8443", "key": "k", "secret": "topsecret", "alias": "my_blocks", "verify": True,
            "enabled": True, "severity": "High", "ttl": 6, "whitelist": ["8.8.8.8/32", "10.0.0.0/8"], "configured": True,
            "problem": None,
        })
        self.assertIn("bogus", stderr)  # a typo in the whitelist is reported, not silently dropped
        self.assertNotIn("topsecret", stderr)

    def test_bad_values_fall_back_safely(self):
        config, _ = self.read(
            OPNSENSE_URL="https://user:pw@fw.lan/", OPNSENSE_API_KEY="k", OPNSENSE_API_SECRET="s", OPNSENSE_BLOCK_ALIAS="bad alias!",
            AUTO_BLOCK_MIN_SEVERITY="medium", AUTO_BLOCK_TTL_HOURS="0", AUTO_BLOCK_ENABLED="maybe",
        )
        self.assertEqual((config["url"], config["severity"], config["ttl"], config["enabled"]), ("https://fw.lan", "Critical", 1, False))
        self.assertFalse(config["configured"])
        self.assertIn("OPNSENSE_BLOCK_ALIAS", config["problem"])
        config, _ = self.read(AUTO_BLOCK_TTL_HOURS="soon")
        self.assertEqual(config["ttl"], 24)
        config, _ = self.read(OPNSENSE_URL="http://", OPNSENSE_API_KEY="k", OPNSENSE_API_SECRET="s")
        self.assertEqual((config["url"], config["configured"]), ("", False))

    def test_release_port_and_data_defaults_preserve_legacy_overrides(self):
        probe = "import json, main; print(json.dumps([main.WEB_PORT, main.DB_PATH]))"
        config, _ = self.read(probe, APP_PORT="19000", WEB_PORT="", DATA_DIR="custom-data", DB_PATH="")
        self.assertEqual(config, [19000, str(Path("custom-data") / "alerts.db")])
        config, _ = self.read(probe, APP_PORT="19000", WEB_PORT="19001", DATA_DIR="custom-data", DB_PATH="legacy.db")
        self.assertEqual(config, [19001, "legacy.db"])


class PackagingTest(unittest.TestCase):
    """Release packaging must separate safe image defaults from runtime credentials."""

    LEGACY_NAMES = (
        "OPNSENSE_URL", "OPNSENSE_API_KEY", "OPNSENSE_API_SECRET", "OPNSENSE_BLOCK_ALIAS", "OPNSENSE_VERIFY_SSL",
    )
    NAMES = (
        "AUTO_BLOCK_ENABLED", "AUTO_BLOCK_MIN_SEVERITY", "AUTO_BLOCK_TTL_HOURS", "AUTO_BLOCK_WHITELIST",
        "FIREWALL_PROVIDER", "FIREWALL_URL", "FIREWALL_API_KEY", "FIREWALL_API_SECRET", "FIREWALL_BLOCK_TARGET",
        "FIREWALL_VERIFY_SSL", "UNIFI_SITE", "SYSLOG_SOURCE_MAP",
        "HOME_PUBLIC_IP", "HOME_LAT", "HOME_LON",
        "APP_PORT", "DATA_DIR", "OLLAMA_URL", "OLLAMA_MODEL", "OLLAMA_NUM_CTX",
    )
    REMOVED_TEMPLATE_NAMES = (
        "MAXMIND_ACCOUNT_ID", "MAXMIND_LICENSE_KEY", "DISCORD_WEBHOOK_URL", "NOTIFY_MIN_SEVERITY",
        "DAILY_DIGEST_HOUR", "RETENTION_DAYS", "HEARTBEAT_TIMEOUT_HOURS", "AUTO_SCAN_DEFAULT",
        "WEBHOOK_UNBLOCK_URL",
    )

    def test_main_reads_every_documented_variable(self):
        source = (ROOT / "main.py").read_text(encoding="utf-8")
        for name in self.NAMES + self.LEGACY_NAMES:
            with self.subTest(name=name):
                self.assertRegex(source, rf'(?:getenv|_env_str|_env_int|_env_bool)\(\s*"{name}"')

    def test_dockerfile_declares_safe_defaults(self):
        text = (ROOT / "Dockerfile").read_text(encoding="utf-8")
        expected = {
            "APP_PORT": "18420", "SYSLOG_PORT": "15514", "DATA_DIR": "/app/data",
            "OLLAMA_URL": "http://localhost:11434",
            "OLLAMA_MODEL": "hf.co/fdtn-ai/Foundation-Sec-8B-Reasoning-Q4_K_M-GGUF:Q4_K_M",
            "OLLAMA_NUM_CTX": "8192", "TZ": "America/Chicago",
        }
        declarations = {}
        for line in re.sub(r"\\\r?\n", " ", text).splitlines():
            if re.match(r"^\s*(?:ENV|ARG)\s", line):
                declarations.update(item.split("=", 1) for item in shlex.split(line)[1:])
        self.assertEqual(declarations, expected)
        self.assertRegex(text, r"(?m)^USER 99:100$")

    def test_unraid_template_lists_shared_firewall_fields_and_masks_only_secrets(self):
        configs = {c.get("Target"): c for c in
                   ET.parse(ROOT / "unraid" / "apex-ai-network-analyzer.xml").getroot().iter("Config")}
        self.assertTrue(configs.keys().isdisjoint(self.LEGACY_NAMES))
        self.assertTrue(configs.keys().isdisjoint(self.REMOVED_TEMPLATE_NAMES))
        masked = {"FIREWALL_API_KEY", "FIREWALL_API_SECRET"}
        for name in self.NAMES:
            with self.subTest(name=name):
                config = configs[name]
                self.assertEqual((config.get("Type"), config.get("Name")), ("Variable", name))
                self.assertEqual(config.get("Mask"), "true" if name in masked else "false")
                self.assertGreater(len(config.get("Description", "")), 40)
                if name in masked:
                    self.assertFalse((config.text or "").strip())
                    self.assertFalse(config.get("Default"))
        for name in ("FIREWALL_URL", "FIREWALL_BLOCK_TARGET", "FIREWALL_VERIFY_SSL"):
            self.assertFalse(configs[name].text or configs[name].get("Default"))  # allow legacy values on upgrade
        self.assertEqual(configs["AUTO_BLOCK_TTL_HOURS"].text, "24")


if __name__ == "__main__":
    unittest.main()
