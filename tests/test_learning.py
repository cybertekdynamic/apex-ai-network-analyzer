import asyncio
import contextlib
import json
import sqlite3
import tempfile
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from fastapi import HTTPException
from pydantic import ValidationError

import main

TRIAGE_REPLY = json.dumps({
    "severity": "High", "attack_vector": "C2 / Malicious Egress", "diagnosis": "Check egress", "root_cause": "Unknown",
    "fix_steps": ["Inspect the event", "Verify the destination"], "false_positive_likelihood": "Low",
})
SCAN_RAW = (
    "<134>1 2026-11-24T20:00:00-06:00 OPNsense.local filterlog 123 - - "
    "82,,,abc,igb0,match,block,in,4,0x0,,64,0,0,DF,6,tcp,60,{src},192.168.1.10,40000,{port},0,S,1,,64240,,mss"
)


class FakeClock:
    def __init__(self, now=1_000_000.0):
        self.now = now

    def __call__(self):
        return self.now


class FakeOllama:
    def __init__(self, reply=TRIAGE_REPLY, num_ctx=8192):
        self.reply, self.num_ctx, self.calls = reply, num_ctx, []

    async def chat(self, messages, **kwargs):
        self.calls.append((messages, kwargs))
        if isinstance(self.reply, Exception):
            raise self.reply
        return self.reply


def flow(src="192.168.1.50", port=443, dst="8.8.8.8", action="pass", proto="tcp"):
    tail = f"6,tcp,60,{src},{dst},40000,{port},0,S,1,,64240,,mss" if proto == "tcp" else (
        f"17,udp,60,{src},{dst},40000,{port},40")
    return main.parse_syslog(
        f"<134>1 2026-11-24T20:00:00-06:00 OPNsense.local filterlog 123 - - 82,,,abc,igb0,match,{action},out,4,"
        f"0x0,,64,0,0,DF,{tail}", "10.0.0.1",
    )


class DatabaseCase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.db = main.Database(str(self.tmp / "test.db"))
        self.db.open()
        self.addCleanup(self.db.close)

    def add_log(self, summary, *, app="filterlog", device="firewall", severity="High", triaged=1, muted_by=None):
        return self.db._writer.execute(
            "INSERT INTO logs (received_at, source_host, log_format, app_name, summary_raw, raw_message, triaged, "
            "ai_severity, ai_diagnosis, device_type, muted_by) VALUES (?, 'fw', 'filterlog', ?, ?, ?, ?, ?, 'AI text', ?, ?)",
            (main.utc_now_iso(), app, summary, summary, triaged, severity, device, muted_by),
        ).lastrowid

    def examples(self):
        return [dict(r) for r in self.db._writer.execute("SELECT * FROM triage_examples ORDER BY id")]


class NormalizeTemplateTest(unittest.TestCase):
    def test_masks_addresses_ports_timestamps_and_numbers(self):
        for message, expected in [
            ("BLOCK in igc0 TCP 1.2.3.4:5000 -> 10.0.0.2:23", "BLOCK in igc0 TCP <IP>:<NUM> -> <IP>:<NUM>"),
            ("DHCPACK on 192.168.1.5 to aa:bb:cc:dd:ee:ff via igc0", "DHCPACK on <IP> to <MAC> via igc0"),
            ("DHCPACK on 192.168.1.9 to AA-BB-CC-00-11-22 via igc0", "DHCPACK on <IP> to <MAC> via igc0"),
            ("sshd[4242]: Failed password from 2001:db8::1 port 51122", "sshd[<NUM>]: Failed password from <IP> port <NUM>"),
            ("Nov 24 20:00:00 unbound: took 12.5 ms", "<NUM> unbound: took <NUM> ms"),
            ("2026-11-24T20:00:00-06:00 link flap on port 3", "<NUM> link flap on port <NUM>"),
            ("sha256 digest igc0 vlan10 failed 0x1F", "sha256 digest igc0 vlan10 failed <NUM>"),
        ]:
            with self.subTest(message=message):
                self.assertEqual(main.normalize_log_template(message), expected)

    def test_structurally_similar_logs_match_and_different_ones_do_not(self):
        first = main.normalize_log_template("PASS out igb0 UDP 192.168.1.5:5353 -> 224.0.0.251:5353 at 20:00:01")
        second = main.normalize_log_template("PASS out igb0 UDP 192.168.7.9:61000 -> 224.0.0.251:5353 at 21:14:59")
        self.assertEqual(first, second)
        self.assertNotEqual(first, main.normalize_log_template("BLOCK out igb0 UDP 192.168.1.5:5353 -> 224.0.0.251:5353"))

    def test_non_text_and_oversized_input_are_safe(self):
        self.assertEqual(main.normalize_log_template(None), "")
        self.assertEqual(len(main.normalize_log_template("x" * 100_000)), main.TEMPLATE_INPUT_MAX)


class SchemaTest(DatabaseCase):
    def columns(self, table):
        return [
            (r["name"], r["type"], r["pk"])
            for r in self.db._writer.execute(f"PRAGMA table_info({table})")
        ]

    def test_learning_tables_match_the_specification(self):
        self.assertEqual(self.columns("triage_examples"), [
            ("id", "INTEGER", 1), ("device_type", "TEXT", 0), ("app_name", "TEXT", 0),
            ("normalized_template", "TEXT", 0), ("raw_sample", "TEXT", 0), ("verdict", "TEXT", 0),
            ("corrected_severity", "TEXT", 0), ("user_note", "TEXT", 0), ("created_at", "TEXT", 0),
        ])
        self.assertEqual(self.columns("host_baselines"), [
            ("src_ip", "TEXT", 1), ("dst_port", "INTEGER", 2), ("proto", "TEXT", 3), ("hit_count", "INTEGER", 0),
            ("first_seen", "TEXT", 0), ("last_seen", "TEXT", 0),
        ])


class FeedbackTest(DatabaseCase):
    def test_false_positive_downgrades_to_info_and_remembers_the_template(self):
        log_id = self.add_log("BLOCK in igc0 TCP 1.2.3.4:5000 -> 10.0.0.2:23")
        outcome = self.db.record_feedback(log_id, "false_positive", "  printer   chatter ")
        row = self.db.get_log(log_id)
        self.assertEqual((row["ai_severity"], row["status"], row["user_verdict"]), ("Info", "triaged", "false_positive"))
        self.assertEqual((row["ai_false_positive_score"], row["ai_diagnosis"]), ("High", "AI text"))
        self.assertEqual(outcome["false_positive_votes"], 1)
        self.assertIsNone(outcome["mute_pattern"])
        [example] = self.examples()
        self.assertEqual(
            (example["device_type"], example["app_name"], example["verdict"], example["corrected_severity"]),
            ("firewall", "filterlog", "false_positive", "Info"),
        )
        self.assertEqual(example["normalized_template"], "BLOCK in igc0 TCP <IP>:<NUM> -> <IP>:<NUM>")
        self.assertEqual(example["raw_sample"], "BLOCK in igc0 TCP 1.2.3.4:5000 -> 10.0.0.2:23")
        self.assertEqual(example["user_note"], "printer chatter")
        self.assertTrue(example["created_at"])

    def test_true_threat_never_lowers_a_credible_severity(self):
        for stored, expected in [("Critical", "Critical"), ("Medium", "Medium"), ("Low", "High"), (None, "High")]:
            with self.subTest(stored=stored):
                log_id = self.add_log(f"ALERT sig {stored}", severity=stored, triaged=0)
                self.db.record_feedback(log_id, "true_threat")
                row = self.db.get_log(log_id)
                self.assertEqual((row["ai_severity"], row["status"], row["user_verdict"]), (expected, "triaged", "true_threat"))
                self.assertEqual(row["ai_false_positive_score"], "Low")

    def test_three_false_positive_votes_without_a_threat_vote_propose_a_mute(self):
        outcomes = [
            self.db.record_feedback(self.add_log(f"PASS out igb0 UDP 192.168.1.{n}:5353 -> 224.0.0.251:5353"), "false_positive")
            for n in (5, 6, 7)
        ]
        self.assertEqual([o["false_positive_votes"] for o in outcomes], [1, 2, 3])
        self.assertEqual([o["mute_pattern"] for o in outcomes[:2]], [None, None])
        pattern = outcomes[2]["mute_pattern"]
        self.assertIn("224.0.0.251", pattern)
        self.assertTrue(main.MuteRule(1, "filterlog", pattern).matches("filterlog", "PASS out igb0 UDP 192.168.1.99:5353 -> 224.0.0.251:5353"))
        self.assertFalse(main.MuteRule(1, "filterlog", pattern).matches("filterlog", "PASS out igb0 TCP 192.168.1.9:5353 -> 8.8.8.8:443"))

    def test_a_true_threat_vote_prevents_the_automatic_mute(self):
        summary = "BLOCK in igc0 TCP 1.2.3.{n}:5000 -> 10.0.0.2:23"
        self.db.record_feedback(self.add_log(summary.format(n=1)), "true_threat")
        outcomes = [self.db.record_feedback(self.add_log(summary.format(n=n)), "false_positive") for n in (2, 3, 4)]
        self.assertEqual(outcomes[-1]["false_positive_votes"], 3)
        self.assertEqual(outcomes[-1]["true_threat_votes"], 1)
        self.assertIsNone(outcomes[-1]["mute_pattern"])

    def test_votes_are_counted_per_application(self):
        summary = "Port 3 link down {n}"
        for app in ("switchA", "switchB"):
            outcomes = [self.db.record_feedback(self.add_log(summary.format(n=n), app=app), "false_positive") for n in (1, 2)]
            self.assertEqual(outcomes[-1]["false_positive_votes"], 2)

    def test_each_log_carries_one_vote_that_can_be_changed(self):
        log_id = self.add_log("BLOCK in igc0 TCP 1.2.3.4:5000 -> 10.0.0.2:23")
        self.db.record_feedback(log_id, "false_positive", "first")
        again = self.db.record_feedback(log_id, "false_positive")
        self.assertEqual(again["false_positive_votes"], 1)
        self.assertEqual([e["user_note"] for e in self.examples()], ["first"])  # a repeat keeps the earlier note
        changed = self.db.record_feedback(log_id, "true_threat", "actually bad")
        self.assertEqual((changed["false_positive_votes"], changed["true_threat_votes"]), (0, 1))
        self.assertEqual([(e["verdict"], e["user_note"]) for e in self.examples()], [("true_threat", "actually bad")])
        self.assertEqual(self.db.get_log(log_id)["ai_severity"], "High")

    def test_unknown_and_muted_logs_are_rejected(self):
        self.assertIsNone(self.db.record_feedback(999, "false_positive"))
        rule, _ = self.db.add_mute("filterlog", "noisy thing")
        log_id = self.add_log("a noisy thing happened", triaged=main.TRIAGE_MUTED, severity="Info", muted_by=rule.id)
        with self.assertRaises(main.FeedbackConflict):
            self.db.record_feedback(log_id, "true_threat")
        with self.assertRaises(ValueError):
            self.db.record_feedback(log_id, "maybe")
        self.assertEqual(self.examples(), [])

    def test_mute_similar_is_remembered_as_a_false_positive_once(self):
        log_id = self.add_log("mDNS query from 192.168.1.5 for printer.local")
        rule, _ = self.db.add_mute("filterlog", "mDNS query from * for printer.local")
        self.db.apply_mute_rule(rule)
        self.assertTrue(self.db.record_mute_example(rule, log_id))
        self.assertFalse(self.db.record_mute_example(rule, log_id))
        [example] = self.examples()
        self.assertEqual(
            (example["verdict"], example["corrected_severity"], example["user_note"], example["app_name"]),
            ("false_positive", "Info", main.MUTE_EXAMPLE_NOTE, "filterlog"),
        )
        self.assertEqual(example["raw_sample"], "mDNS query from 192.168.1.5 for printer.local")
        self.assertEqual(example["normalized_template"], "mDNS query from <IP> for printer.local")

    def test_mute_similar_without_a_log_falls_back_to_the_rule_itself(self):
        rule, _ = self.db.add_mute("*", "ntp sync * ok")
        self.assertTrue(self.db.record_mute_example(rule))
        [example] = self.examples()
        self.assertEqual((example["app_name"], example["verdict"], example["raw_sample"]), ("", "false_positive", "ntp sync * ok"))


class FeedbackEndpointTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db = main.Database(str(Path(tmp.name) / "test.db"))
        self.db.open()
        self.addCleanup(self.db.close)
        self.state = SimpleNamespace(
            db=self.db, triage=SimpleNamespace(pending=set()), stats_cache="cached", timeline_cache="cached",
            enricher=SimpleNamespace(enrich=mock.AsyncMock()),
        )
        patcher = mock.patch.object(main, "STATE", self.state)
        patcher.start()
        self.addCleanup(patcher.stop)

    def add_log(self, summary, triaged=2):
        return self.db._writer.execute(
            "INSERT INTO logs (received_at, source_host, log_format, app_name, summary_raw, raw_message, triaged, "
            "ai_severity, device_type) VALUES (?, 'fw', 'filterlog', 'filterlog', ?, ?, ?, 'Medium', 'firewall')",
            (main.utc_now_iso(), summary, summary, triaged),
        ).lastrowid

    async def test_verdict_values_are_validated(self):
        self.assertEqual(main.FeedbackRequest(verdict=" False-Positive ").verdict, "false_positive")
        for bad in ("maybe", "", None, 3):
            with self.subTest(verdict=bad), self.assertRaises(ValidationError):
                main.FeedbackRequest(verdict=bad)
        self.assertIsNone(main.FeedbackRequest(verdict="true_threat").note)

    async def test_third_false_positive_mutes_the_pattern_for_stored_and_future_logs(self):
        summary = "PASS out igb0 UDP 192.168.1.{n}:5353 -> 224.0.0.251:5353"
        ids = [self.add_log(summary.format(n=n)) for n in (5, 6, 7, 8)]
        self.state.triage.pending.update(ids)
        responses = [
            await main.api_log_feedback(i, main.FeedbackRequest(verdict="false_positive", note="mDNS")) for i in ids[:3]
        ]
        self.assertEqual([r["feedback"]["auto_muted"] is not None for r in responses], [False, False, True])
        first = responses[0]
        self.assertEqual((first["ok"], first["feedback"]["verdict"], first["feedback"]["false_positive_votes"]), (True, "false_positive", 1))
        self.assertEqual(first["log"]["ai_severity"], "Info")
        self.assertEqual(first["log"]["user_verdict"], "false_positive")
        muted = responses[2]["feedback"]["auto_muted"]
        self.assertEqual(muted["muted"], 4)  # the three rated logs and the unrated one
        [rule] = [r for r in self.db.list_mutes() if r["id"] == muted["rule"]["id"]]
        self.assertEqual((rule["app_name"], rule["muted_logs"]), ("filterlog", 4))
        rows = [self.db.get_log(i) for i in ids]
        self.assertEqual([r["muted"] for r in rows], [True] * 4)
        self.assertEqual([r["user_verdict"] for r in rows], ["false_positive"] * 3 + [None])
        self.assertEqual(self.state.triage.pending, set())  # nothing left waiting for Ollama
        self.assertIsNone(self.state.stats_cache)
        self.assertIsNotNone(self.db.mutes.match("filterlog", "PASS out igb0 UDP 192.168.1.200:5353 -> 224.0.0.251:5353"))
        self.assertIsNone(self.db.mutes.match("filterlog", "PASS out igb0 TCP 192.168.1.9:443 -> 8.8.8.8:443"))
        self.assertEqual(len(self.db.list_mutes()), 1)

    async def test_unknown_and_muted_logs_map_to_http_errors(self):
        with self.assertRaises(HTTPException) as missing:
            await main.api_log_feedback(404, main.FeedbackRequest(verdict="true_threat"))
        self.assertEqual(missing.exception.status_code, 404)
        muted = self.add_log("noise", triaged=main.TRIAGE_MUTED)
        with self.assertRaises(HTTPException) as conflict:
            await main.api_log_feedback(muted, main.FeedbackRequest(verdict="false_positive"))
        self.assertEqual(conflict.exception.status_code, 409)

    async def test_mute_similar_endpoint_remembers_the_log_it_came_from(self):
        log_id = self.add_log("mDNS query from 192.168.1.5 for printer.local")
        request = main.MuteRequest(app_name="filterlog", pattern="mDNS query from * for printer.local", log_id=log_id)
        first = await main.api_mute(request)
        self.assertEqual((first["created"], first["muted"], first["learned"]), (True, 1, True))
        again = await main.api_mute(request)
        self.assertEqual((again["created"], again["learned"]), (False, False))
        [example] = [dict(r) for r in self.db._writer.execute("SELECT * FROM triage_examples")]
        self.assertEqual((example["verdict"], example["user_note"]), ("false_positive", main.MUTE_EXAMPLE_NOTE))
        self.assertEqual(example["raw_sample"], "mDNS query from 192.168.1.5 for printer.local")
        with self.assertRaises(ValidationError):
            main.MuteRequest(app_name="filterlog", pattern="some pattern", log_id=0)


class FewShotAndPromptTest(DatabaseCase):
    def setUp(self):
        super().setUp()
        self.learned = self.tmp / "learned_context.txt"
        patcher = mock.patch.object(main, "LEARNED_CONTEXT_PATH", str(self.learned))
        patcher.start()
        self.addCleanup(patcher.stop)

    def rate(self, summary, verdict, note=None, **kwargs):
        log_id = self.add_log(summary, **kwargs)
        self.db.record_feedback(log_id, verdict, note)
        return log_id

    def analyst(self, num_ctx=8192, reply=TRIAGE_REPLY):
        geo = mock.Mock()
        geo.lookup.return_value = ({"iso_code": "US"}, {"number": 15169, "org": "Example"})
        ollama = FakeOllama(reply, num_ctx)
        return main.Analyst(ollama, self.db, main.Enricher(mock.Mock(), geo)), ollama

    def triage_calls(self, log_id, num_ctx=8192):
        analyst, ollama = self.analyst(num_ctx)
        asyncio.run(analyst.analyze(self.db.get_log(log_id)))
        system, user = (m["content"] for m in ollama.calls[0][0])
        return system, user

    def test_examples_prefer_the_same_template_then_the_same_source(self):
        for n in (1, 2):
            self.rate(f"BLOCK in igc0 TCP 9.9.9.{n}:5000 -> 10.0.0.2:23", "false_positive")
        self.rate("Failed login for admin from 7.7.7.7", "true_threat", "real", app="sshd", device="host")
        self.rate("BLOCK in igc0 UDP 9.9.9.3:5000 -> 10.0.0.2:53", "true_threat", "dns abuse")
        target = self.add_log("BLOCK in igc0 TCP 4.4.4.4:6000 -> 10.0.0.2:23", triaged=2)
        examples = self.db.verified_examples(self.db.get_log(target))
        self.assertEqual([e["match"] for e in examples], ["same_pattern", "same_pattern", "same_source"])
        self.assertEqual(
            [e["raw_sample"] for e in examples],
            ["BLOCK in igc0 TCP 9.9.9.2:5000 -> 10.0.0.2:23", "BLOCK in igc0 TCP 9.9.9.1:5000 -> 10.0.0.2:23",
             "BLOCK in igc0 UDP 9.9.9.3:5000 -> 10.0.0.2:53"],
        )
        self.assertNotIn("sshd", {e["app_name"] for e in examples})
        self.assertEqual(len(self.db.verified_examples(self.db.get_log(target), limit=1)), 1)

    def test_more_than_three_examples_are_capped_and_newest_first(self):
        for n in range(1, 6):
            self.rate(f"BLOCK in igc0 TCP 9.9.9.{n}:5000 -> 10.0.0.2:23", "false_positive")
        target = self.add_log("BLOCK in igc0 TCP 4.4.4.4:6000 -> 10.0.0.2:23", triaged=2)
        examples = self.db.verified_examples(self.db.get_log(target))
        self.assertEqual(
            [e["raw_sample"] for e in examples],
            [f"BLOCK in igc0 TCP 9.9.9.{n}:5000 -> 10.0.0.2:23" for n in (5, 4, 3)],
        )
        self.assertEqual(len(examples), main.FEWSHOT_MAX_EXAMPLES)

    def test_ollama_prompt_carries_local_verified_examples_before_the_event(self):
        self.rate("BLOCK in igc0 TCP 9.9.9.1:5000 -> 10.0.0.2:23", "false_positive", "scanner we own")
        self.rate("BLOCK in igc0 TCP 9.9.9.2:5000 -> 10.0.0.2:23", "true_threat")
        target = self.add_log("BLOCK in igc0 TCP 4.4.4.4:6000 -> 10.0.0.2:23", triaged=2)
        _, user = self.triage_calls(target)
        self.assertTrue(user.startswith("LOCAL_VERIFIED_EXAMPLES"))
        examples, event = user.split("\nContext: ", 1)
        lines = [json.loads(line) for line in examples.splitlines()[1:]]
        self.assertEqual(len(lines), 2)
        self.assertEqual({line["verdict"] for line in lines}, {"false_positive", "true_threat"})
        self.assertIn("scanner we own", examples)
        self.assertIn("<untrusted_syslog>", event)

    def test_prompt_is_unchanged_without_verified_examples_or_learned_context(self):
        target = self.add_log("BLOCK in igc0 TCP 4.4.4.4:6000 -> 10.0.0.2:23", triaged=2)
        system, user = self.triage_calls(target)
        self.assertTrue(user.startswith("Context: "))
        self.assertNotIn("LEARNED_NETWORK_CONTEXT", system)
        self.assertEqual(system, main.build_triage_system_prompt("firewall", learned_chars=0))

    def test_learned_context_file_is_appended_capped_and_reread_when_it_changes(self):
        self.assertNotIn("LEARNED_NETWORK_CONTEXT", main.build_triage_system_prompt("firewall"))
        self.learned.write_text("- Printer mDNS on 5353 is harmless\n- SSH from WAN is hostile\n", encoding="utf-8")
        prompt = main.build_triage_system_prompt("firewall")
        self.assertTrue(prompt.endswith("- Printer mDNS on 5353 is harmless\n- SSH from WAN is hostile"))
        self.assertIn("LEARNED_NETWORK_CONTEXT", prompt)
        self.assertNotIn("LEARNED_NETWORK_CONTEXT", main.build_triage_system_prompt("firewall", learned_chars=0))
        self.learned.write_text("- Camera uploads to the vendor cloud are expected\n", encoding="utf-8")
        self.assertTrue(main.build_triage_system_prompt("firewall").endswith("- Camera uploads to the vendor cloud are expected"))
        line = "- " + "x" * 150
        self.learned.write_text("".join(f"{line} {n:02d}\n" for n in range(40)), encoding="utf-8")
        block = main.learned_context_block()
        self.assertLessEqual(len(block), main.LEARNED_CONTEXT_MAX_CHARS)
        self.assertGreater(len(block) + 1 + len(line) + 3, main.LEARNED_CONTEXT_MAX_CHARS)  # the next line would not fit
        self.assertTrue(all(row.startswith(line) and len(row) == len(line) + 3 for row in block.splitlines()[1:]))
        self.assertEqual(main.learned_context_block(10), "")

    def test_local_knowledge_never_pushes_the_prompt_past_num_ctx(self):
        for n in range(1, 5):
            self.rate(f"BLOCK in igc0 TCP 9.9.9.{n}:5000 -> 10.0.0.2:23 {'padding ' * 60}", "false_positive", "n" * 400)
        self.learned.write_text("".join(f"- {'y' * 190}\n" for _ in range(main.DISTILL_MAX_BULLETS)), encoding="utf-8")
        target = self.add_log("BLOCK in igc0 TCP 4.4.4.4:6000 -> 10.0.0.2:23", triaged=2)
        sizes = {}
        for num_ctx in (2048, 3072, 4096, 8192, 32768):
            system, user = self.triage_calls(target, num_ctx)
            sizes[num_ctx] = (len(system) + len(user), "LOCAL_VERIFIED_EXAMPLES" in user, "LEARNED_NETWORK_CONTEXT" in system)
            if sizes[num_ctx][1] or sizes[num_ctx][2]:
                self.assertLessEqual(sizes[num_ctx][0], (num_ctx - main.TRIAGE_REPLY_TOKENS) * main.PROMPT_CHARS_PER_TOKEN, num_ctx)
        self.assertEqual(sizes[2048][1:], (False, False))  # no room: exactly the stock prompt
        self.assertEqual(sizes[8192][1:], (True, True))
        self.assertGreater(sizes[8192][0], sizes[4096][0])

    def test_a_broken_example_lookup_does_not_block_triage(self):
        target = self.add_log("BLOCK in igc0 TCP 4.4.4.4:6000 -> 10.0.0.2:23", triaged=2)
        analyst, ollama = self.analyst()
        with mock.patch.object(self.db, "verified_examples", side_effect=sqlite3.OperationalError("locked")):
            result = asyncio.run(analyst.analyze(self.db.get_log(target)))
        self.assertEqual(result.severity, "High")
        self.assertTrue(ollama.calls[0][0][1]["content"].startswith("Context: "))


class BaselineTest(DatabaseCase):
    def setUp(self):
        super().setUp()
        self.clock = FakeClock()
        self.base = main.HostBaselines(clock=self.clock)

    def observe(self, port, **kwargs):
        return self.base.observe(flow(port=port, **kwargs))

    def test_new_port_is_flagged_once_and_only_after_the_learning_window(self):
        self.assertFalse(self.observe(443))
        self.assertFalse(self.observe(80))  # a new port, but the host is still learning
        self.clock.now += main.BASELINE_LEARNING_SECONDS - 1
        self.assertFalse(self.observe(8443))
        self.clock.now += 1
        self.assertFalse(self.observe(443))  # already in the baseline
        self.assertTrue(self.observe(9999))
        self.assertFalse(self.observe(9999))  # reported once; it is part of the baseline now
        self.assertTrue(self.observe(9998))
        self.assertEqual(self.base.status(), {"hosts": 1, "learning_hosts": 0, "flagged": 2})

    def test_a_busy_host_finishes_learning_after_500_events(self):
        for _ in range(main.BASELINE_LEARNING_EVENTS):
            self.assertFalse(self.observe(443))
        self.assertFalse(self.observe(8443))  # the 501st event: still inside the learning window
        self.assertTrue(self.observe(8444))
        self.assertFalse(self.observe(8443, src="192.168.1.51"))  # every host has its own baseline

    def test_ports_count_per_host_regardless_of_protocol(self):
        self.observe(443)
        self.clock.now += main.BASELINE_LEARNING_SECONDS
        self.assertFalse(self.observe(443, proto="udp"))  # QUIC next to HTTPS is not a new port
        self.assertTrue(self.observe(853, proto="udp"))

    def test_only_connections_from_an_internal_host_to_a_public_one_are_baselined(self):
        self.observe(443)
        self.clock.now += main.BASELINE_LEARNING_SECONDS
        for line in (
            flow(dst="192.168.1.77", port=2222),  # internal destination
            flow(src="8.8.4.4", port=2222),  # external source
            flow(src="203.0.113.5", port=2222),  # documentation range is not routable
            flow(action="match", port=2222),  # not a pass/block decision
        ):
            self.assertFalse(self.base.observe(line))
        self.assertEqual({r[1] for r in self.base.take_dirty()}, {443})
        self.assertTrue(self.observe(2222, action="block"))  # blocked attempts are part of behaviour too

    def test_baselines_survive_a_restart_and_a_failed_save_is_retried(self):
        self.observe(443)
        self.observe(443)
        self.observe(80, proto="udp")
        rows = self.base.take_dirty()
        self.assertEqual({(r[0], r[1], r[2], r[3]) for r in rows}, {("192.168.1.50", 443, "tcp", 2), ("192.168.1.50", 80, "udp", 1)})
        self.assertEqual(self.base.take_dirty(), [])
        self.db.save_host_baselines(rows)
        self.db.save_host_baselines(rows)  # additive: counters add up, first_seen stays
        stored = {(r[1], r[2]): r for r in self.db.load_host_baselines()}
        self.assertEqual(stored[(443, "tcp")][3], 4)
        self.assertEqual(stored[(443, "tcp")][4], main.iso_utc(datetime.fromtimestamp(1_000_000.0, timezone.utc)))

        restarted = main.HostBaselines(clock=self.clock)
        restarted.load(self.db.load_host_baselines())
        self.clock.now += main.BASELINE_LEARNING_SECONDS - 1
        self.assertFalse(restarted.observe(flow(port=8443)))  # the 24 h window kept running across the restart
        self.clock.now += 1
        self.assertFalse(restarted.observe(flow(port=80, proto="udp")))
        self.assertTrue(restarted.observe(flow(port=8444)))

        async def flush_failing_then_working():
            failing = mock.Mock()
            failing.save_host_baselines.side_effect = sqlite3.OperationalError("database is locked")
            self.base.observe(flow(port=443))
            with self.assertRaises(sqlite3.OperationalError):
                await main.flush_host_baselines(failing, self.base)
            await main.flush_host_baselines(self.db, self.base)

        asyncio.run(flush_failing_then_working())
        self.assertEqual({(r[1], r[2]): r[3] for r in self.db.load_host_baselines()}[(443, "tcp")], 5)


class BaselinePipelineTest(DatabaseCase):
    def setUp(self):
        super().setUp()
        self.clock = FakeClock()
        self.baselines = main.HostBaselines(clock=self.clock)
        self.manager = main.TriageManager(self.db, mock.Mock())
        self.pipeline = main.IngestPipeline(self.db, self.manager, baselines=self.baselines)
        patcher = mock.patch.object(
            main.TriageManager, "auto_scan_enabled", new_callable=mock.PropertyMock, return_value=True
        )
        patcher.start()
        self.addCleanup(patcher.stop)

    def raw(self, port, action="pass"):
        return (
            "<134>1 2026-11-24T20:00:00-06:00 OPNsense.local filterlog 123 - - "
            f"82,,,abc,igb0,match,{action},out,4,0x0,,64,0,0,DF,6,tcp,60,192.168.1.50,8.8.8.8,40000,{port},0,S,1,,64240,,mss"
        )

    def test_new_port_is_flagged_escalated_stored_and_shown_to_ollama(self):
        self.pipeline.submit(self.raw(443), "10.0.0.1")
        self.clock.now += main.BASELINE_LEARNING_SECONDS
        self.pipeline.submit(self.raw(443), "10.0.0.1")
        self.pipeline.submit(self.raw(8443), "10.0.0.1")
        items = [self.pipeline.inbox.get_nowait() for _ in range(3)]
        self.assertEqual([i.baseline_anomaly for i in items], [False, False, True])
        self.assertEqual([i.priority for i in items], [None, None, 2])  # a plain pass is never queued by itself
        self.assertEqual(self.pipeline.stats.baseline_anomalies, 1)
        results = self.db.store_many(items)
        row = self.db.get_log(results[2][0])
        self.assertTrue(row["baseline_anomaly"])
        self.assertFalse(self.db.get_log(results[0][0])["baseline_anomaly"])
        header = json.loads(main.build_event_brief(row, 0).split("\n", 1)[0].removeprefix("Context: "))
        self.assertEqual(header["baseline_flags"], [main.BASELINE_FLAG])
        self.assertEqual(main.BASELINE_FLAG, "NEW_PORT_FOR_HOST")
        self.assertNotIn("baseline_flags", main.build_event_brief({**row, "baseline_anomaly": False}, 0))

    def test_catch_up_queues_flagged_events_that_arrived_while_auto_scan_was_paused(self):
        self.pipeline.submit(self.raw(443), "10.0.0.1")
        self.clock.now += main.BASELINE_LEARNING_SECONDS
        with mock.patch.object(
            main.TriageManager, "auto_scan_enabled", new_callable=mock.PropertyMock, return_value=False
        ):
            self.pipeline.submit(self.raw(8443), "10.0.0.1")
        items = [self.pipeline.inbox.get_nowait() for _ in range(2)]
        ids = [log_id for log_id, _ in self.db.store_many(items)]
        self.assertEqual([self.db.get_log(i)["status"] for i in ids], ["untriaged", "untriaged"])
        asyncio.run(self.manager.catch_up_untriaged())
        self.assertEqual(self.manager.pending, {ids[1]})  # only the first-seen port is worth an AI look
        self.assertEqual([self.db.get_log(i)["status"] for i in ids], ["untriaged", "queued"])

    def test_muted_traffic_teaches_the_baseline_but_is_never_reported(self):
        self.pipeline.submit(self.raw(443), "10.0.0.1")
        self.clock.now += main.BASELINE_LEARNING_SECONDS
        self.db.add_mute("filterlog", "8.8.8.8:8443")
        self.pipeline.submit(self.raw(8443), "10.0.0.1")
        self.pipeline.inbox.get_nowait()
        muted = self.pipeline.inbox.get_nowait()
        self.assertEqual((muted.baseline_anomaly, muted.priority, muted.row[9]), (False, None, main.TRIAGE_MUTED))
        self.assertEqual(self.pipeline.stats.baseline_anomalies, 0)
        self.assertIn(8443, {r[1] for r in self.baselines.take_dirty()})

    def test_pipeline_without_baselines_and_broken_baselines_still_ingest(self):
        plain = main.IngestPipeline(self.db, self.manager)
        plain.submit(self.raw(8443), "10.0.0.1")
        self.assertFalse(plain.inbox.get_nowait().baseline_anomaly)
        broken = main.IngestPipeline(self.db, self.manager, baselines=mock.Mock(observe=mock.Mock(side_effect=RuntimeError)))
        broken.submit(self.raw(8443), "10.0.0.1")
        self.assertFalse(broken.inbox.get_nowait().baseline_anomaly)
        self.assertEqual(broken.stats.parse_errors, 0)


class DistillationTest(DatabaseCase):
    def setUp(self):
        super().setUp()
        self.learned = self.tmp / "data" / "learned_context.txt"
        patcher = mock.patch.object(main, "LEARNED_CONTEXT_PATH", str(self.learned))
        patcher.start()
        self.addCleanup(patcher.stop)

    def rate(self, count, verdict="false_positive"):
        for n in range(count):
            self.db.record_feedback(self.add_log(f"PASS out igb0 UDP 192.168.1.{n + 10}:5353 -> 224.0.0.251:5353"), verdict)

    def test_bullets_are_parsed_cleaned_and_capped(self):
        reply = (
            "<think>planning...</think>Here is the summary:\n\n## False positives\n"
            "- mDNS from the printer is harmless\n* IoT cameras phone home on 443\n3. NTP to pool.ntp.org is expected\n"
            "\u2022 SSH password guessing from the WAN is real\n2) Scans of port 23 are real\n"
            "- mDNS from the printer is harmless\n-\n- ok\n- " + "z" * 500 + "\n- bell\x07 and\ttab chars stay out\n"
            "- seven\n- eight\n- nine, one too many\nThanks!"
        )
        bullets = main.parse_distilled_bullets(reply)
        self.assertEqual(len(bullets), main.DISTILL_MAX_BULLETS)
        self.assertEqual(bullets[:5], [
            "mDNS from the printer is harmless", "IoT cameras phone home on 443", "NTP to pool.ntp.org is expected",
            "SSH password guessing from the WAN is real", "Scans of port 23 are real",
        ])
        self.assertEqual(len(bullets[5]), main.LEARNED_BULLET_MAX_CHARS)
        self.assertEqual(bullets[6], "bell and tab chars stay out")
        self.assertNotIn("Here is the summary", " ".join(bullets))
        self.assertEqual(main.parse_distilled_bullets("I cannot help with that."), [])

    def test_eight_longest_bullets_fit_the_learned_context_cap(self):
        main.write_learned_context(["w" * main.LEARNED_BULLET_MAX_CHARS] * main.DISTILL_MAX_BULLETS)
        self.assertEqual(main.learned_context_block().count("\n"), main.DISTILL_MAX_BULLETS)

    def test_distill_prompt_lists_the_newest_verdicts_within_the_context_window(self):
        self.rate(3)
        examples = self.db.recent_examples(main.DISTILL_EXAMPLES)
        messages, used = main.build_distill_messages(examples, 8192)
        self.assertEqual((used, [m["role"] for m in messages]), (3, ["system", "user"]))
        self.assertIn(f"{main.DISTILL_MAX_BULLETS}", messages[0]["content"])
        lines = messages[1]["content"].splitlines()[1:]
        self.assertEqual([json.loads(line)["verdict"] for line in lines], ["false_positive"] * 3)
        self.assertIn("192.168.1.12", lines[0])  # newest first
        many = [{**examples[0], "raw_sample": "q" * 190 + str(n)} for n in range(main.DISTILL_EXAMPLES)]
        messages, used = main.build_distill_messages(many, 4096)
        self.assertTrue(0 < used < main.DISTILL_EXAMPLES)
        self.assertLessEqual(
            sum(len(m["content"]) for m in messages),
            (4096 - main.DISTILL_REPLY_TOKENS) * main.PROMPT_CHARS_PER_TOKEN,
        )
        self.assertEqual(main.build_distill_messages(many, 1024)[1], 0)

    def test_atomic_write_replaces_the_file_and_leaves_no_temporary_file(self):
        path = main.write_learned_context(["first bullet here"])
        self.assertEqual(Path(path), self.learned)
        main.write_learned_context(["second bullet here", "third bullet here"])
        self.assertEqual(self.learned.read_text(encoding="utf-8"), "- second bullet here\n- third bullet here\n")
        self.assertEqual([p.name for p in self.learned.parent.iterdir()], ["learned_context.txt"])

    def test_distilled_summary_is_saved_and_appended_to_the_next_triage_prompt(self):
        self.rate(4)
        self.rate(2, "true_threat")
        ollama = FakeOllama("- Multicast mDNS on 5353 is harmless local chatter\n- Telnet probes from the WAN are real attacks")
        service = main.LearningService(self.db, ollama)
        before = int(time.time())
        result = asyncio.run(service.distill())
        self.assertEqual(result["examples_used"], 6)
        self.assertEqual(result["bullets"], [
            "Multicast mDNS on 5353 is harmless local chatter", "Telnet probes from the WAN are real attacks",
        ])
        self.assertEqual(Path(result["path"]), self.learned)
        self.assertEqual(
            self.learned.read_text(encoding="utf-8"),
            "- Multicast mDNS on 5353 is harmless local chatter\n- Telnet probes from the WAN are real attacks\n",
        )
        self.assertGreaterEqual(self.db.get_setting(main.DISTILL_SETTING), before)
        [(messages, kwargs)] = ollama.calls
        self.assertEqual(kwargs["max_tokens"], main.DISTILL_REPLY_TOKENS)
        self.assertEqual(len(messages[1]["content"].splitlines()), 1 + 6)
        self.assertIn('"verdict":"true_threat"', messages[1]["content"])
        prompt = main.build_triage_system_prompt("firewall")
        self.assertIn("LEARNED_NETWORK_CONTEXT", prompt)
        self.assertTrue(prompt.endswith("- Telnet probes from the WAN are real attacks"))
        status = service.status()
        self.assertEqual((status["context_active"], status["context_lines"], status["last_error"]), (True, 2, None))
        self.assertTrue(status["last_distilled_at"])

    def test_failed_distillations_keep_the_previous_summary(self):
        service = main.LearningService(self.db, FakeOllama("- placeholder"))
        with self.assertRaises(main.NoVerdictsError):
            asyncio.run(service.distill())
        self.rate(1)
        main.write_learned_context(["previous knowledge stays"])
        for reply, error in (
            ("I cannot summarise that.", main.TriageError), (main.OllamaUnavailable("down"), main.OllamaUnavailable),
        ):
            with self.subTest(error=error.__name__):
                with self.assertRaises(error):
                    asyncio.run(main.LearningService(self.db, FakeOllama(reply)).distill())
        self.assertEqual(self.learned.read_text(encoding="utf-8"), "- previous knowledge stays\n")
        self.assertIsNone(self.db.get_setting(main.DISTILL_SETTING))
        with self.assertRaises(main.TriageError):
            asyncio.run(main.LearningService(self.db, FakeOllama("- x", num_ctx=1024)).distill())

    def test_distill_endpoint_reports_success_and_maps_failures(self):
        async def call(distill):
            state = SimpleNamespace(learning=SimpleNamespace(distill=distill))
            with mock.patch.object(main, "STATE", state):
                return await main.api_learning_distill()

        ok = asyncio.run(call(mock.AsyncMock(return_value={"bullets": ["a bullet here"], "examples_used": 1})))
        self.assertEqual((ok["ok"], ok["bullets"], ok["examples_used"]), (True, ["a bullet here"], 1))
        for error, status in (
            (main.NoVerdictsError("nothing yet"), 409), (main.OllamaUnavailable("down"), 502), (main.TriageError("empty"), 502),
        ):
            with self.subTest(error=type(error).__name__), self.assertRaises(HTTPException) as caught:
                asyncio.run(call(mock.AsyncMock(side_effect=error)))
            self.assertEqual(caught.exception.status_code, status)

    def test_weekly_loop_needs_enough_verdicts_and_runs_again_only_when_a_week_has_passed(self):
        ollama = FakeOllama("- A recurring pattern worth remembering")
        service = main.LearningService(self.db, ollama)

        async def scenario():
            async def run_loop_for(seconds, until=None):
                task = asyncio.create_task(service.loop())
                deadline = time.monotonic() + seconds
                while time.monotonic() < deadline and not (until and until()):
                    await asyncio.sleep(0.01)
                await asyncio.sleep(0.05)
                task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await task

            with mock.patch.object(main, "DISTILL_STARTUP_DELAY_SECONDS", 0), \
                    mock.patch.object(main, "DISTILL_CHECK_SECONDS", 0.01):
                await asyncio.to_thread(self.rate, main.DISTILL_MIN_EXAMPLES - 1)
                await run_loop_for(0.3)
                self.assertEqual(len(ollama.calls), 0)  # too few verdicts for a scheduled run
                await asyncio.to_thread(self.rate, 1)
                await run_loop_for(5, until=lambda: ollama.calls)
                self.assertEqual(len(ollama.calls), 1)
                await run_loop_for(0.3)
                self.assertEqual(len(ollama.calls), 1)  # distilled just now: the next run is a week away
                self.db.set_setting(main.DISTILL_SETTING, int(time.time()) - main.DISTILL_INTERVAL_SECONDS - 5)
                await run_loop_for(5, until=lambda: len(ollama.calls) > 1)
                self.assertEqual(len(ollama.calls), 2)
                ollama.reply = RuntimeError("model crashed")
                self.db.set_setting(main.DISTILL_SETTING, 0)
                await run_loop_for(0.3)  # a failing run is logged and retried, never fatal
                self.assertGreaterEqual(len(ollama.calls), 3)
                self.assertEqual(service.last_error, "model crashed")

        asyncio.run(scenario())
        self.assertEqual(self.learned.read_text(encoding="utf-8"), "- A recurring pattern worth remembering\n")


if __name__ == "__main__":
    unittest.main()
