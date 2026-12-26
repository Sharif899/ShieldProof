import json
import unittest
from datetime import datetime, timedelta, timezone

from shieldproof.demo import demo_csv, demo_jsonl, run_demo
from shieldproof.engine import analyse_text
from shieldproof.errors import ConfigurationError, InputTooLargeError, ParseError
from shieldproof.ingest import (
    dedupe_events,
    detect_format,
    parse_csv_text,
    parse_json_lines,
    parse_syslog_text,
    parse_text,
    parse_timestamp,
)
from shieldproof.models import Event, Severity
from shieldproof.rules import RuleConfig, run_rules

BASE = datetime(2026, 12, 20, 9, 0, tzinfo=timezone.utc)


def event(minutes=0, actor="amina.demo", action="login", outcome="success", **kwargs):
    return Event(
        timestamp=BASE + timedelta(minutes=minutes),
        actor=actor,
        action=action,
        outcome=outcome,
        **kwargs,
    )


class TimestampTests(unittest.TestCase):
    def test_iso_with_z(self):
        parsed = parse_timestamp("2026-12-20T09:00:00Z")
        self.assertEqual(parsed, BASE)

    def test_epoch_seconds_and_millis(self):
        seconds = int(BASE.timestamp())
        self.assertEqual(parse_timestamp(seconds), BASE)
        self.assertEqual(parse_timestamp(seconds * 1000), BASE)

    def test_space_format_treated_as_utc(self):
        self.assertEqual(parse_timestamp("2026-12-20 09:00:00"), BASE)

    def test_bad_timestamp_raises(self):
        with self.assertRaises(ParseError):
            parse_timestamp("not a time")

    def test_missing_timestamp_raises(self):
        with self.assertRaises(ParseError):
            parse_timestamp(None)


class IngestTests(unittest.TestCase):
    def test_json_lines_demo(self):
        result = parse_json_lines(demo_jsonl())
        self.assertEqual(len(result.events), 29)
        self.assertEqual(result.lines_skipped, 0)

    def test_csv_demo(self):
        result = parse_csv_text(demo_csv())
        self.assertEqual(len(result.events), 29)

    def test_json_list_and_wrapper(self):
        record = {
            "timestamp": "2026-12-20T09:00:00Z",
            "user": "amina.demo",
            "event": "login",
            "result": "success",
            "ip": "203.0.113.10",
        }
        listed = parse_text(json.dumps([record]))
        wrapped = parse_text(json.dumps({"events": [record]}))
        self.assertEqual(len(listed.events), 1)
        self.assertEqual(len(wrapped.events), 1)
        self.assertEqual(listed.events[0].actor, "amina.demo")

    def test_field_aliases_and_outcome_words(self):
        text = json.dumps(
            {
                "ts": "2026-12-20T09:00:00Z",
                "username": "bola.demo",
                "event_type": "failed_login",
                "status": "denied",
                "src_ip": "198.51.100.23",
                "bytes_sent": "2MB",
            }
        )
        result = parse_text(text)
        self.assertEqual(result.events[0].action, "login")
        self.assertEqual(result.events[0].outcome, "failure")
        self.assertEqual(result.events[0].bytes_out, 2 * 1024 * 1024)

    def test_malformed_line_becomes_warning(self):
        good = json.dumps(
            {
                "timestamp": "2026-12-20T09:00:00Z",
                "actor": "a.demo",
                "action": "login",
                "outcome": "success",
            }
        )
        result = parse_json_lines(good + "\n{broken json\n" + good)
        self.assertEqual(len(result.events), 2)
        self.assertEqual(result.lines_skipped, 1)
        self.assertTrue(result.warnings)

    def test_strict_mode_raises(self):
        with self.assertRaises(ParseError):
            parse_json_lines("{broken", strict=True)

    def test_syslog_failed_and_accepted(self):
        text = (
            "Dec 20 09:01:00 host1 sshd[101]: Failed password for user "
            "bola.demo from 198.51.100.23 port 22\n"
            "Dec 20 09:05:00 host1 sshd[102]: Accepted password for user "
            "amina.demo from 203.0.113.10 port 22\n"
        )
        result = parse_syslog_text(text, default_year=2026)
        self.assertEqual(len(result.events), 2)
        self.assertEqual(result.events[0].outcome, "failure")
        self.assertEqual(result.events[0].actor, "bola.demo")
        self.assertEqual(result.events[1].outcome, "success")

    def test_detect_format(self):
        self.assertEqual(detect_format('{"a": 1}'), "json")
        self.assertEqual(detect_format('{"a": 1}\n{"a": 2}'), "jsonl")
        self.assertEqual(
            detect_format("timestamp,actor,action\n2026,a,login"), "csv"
        )

    def test_empty_input_warns(self):
        result = parse_text("   ")
        self.assertEqual(result.events, [])
        self.assertTrue(result.warnings)

    def test_oversized_input_refused(self):
        with self.assertRaises(InputTooLargeError):
            parse_text("x" * (21 * 1024 * 1024))

    def test_control_characters_cleaned(self):
        record = {
            "timestamp": "2026-12-20T09:00:00Z",
            "actor": "a\x00demo",
            "action": "login",
            "outcome": "success",
            "message": "bad\x01text",
        }
        result = parse_text(json.dumps(record))
        self.assertNotIn("\x00", result.events[0].actor)

    def test_dedupe_exact_events(self):
        items = [event(0), event(0), event(1)]
        kept, removed = dedupe_events(items)
        self.assertEqual(len(kept), 2)
        self.assertEqual(removed, 1)


class RuleTests(unittest.TestCase):
    def test_demo_findings_cover_major_rules(self):
        result = run_demo()
        rules = {finding.rule_id for finding in result.findings}
        self.assertTrue(
            {
                "brute_force",
                "failure_then_success",
                "impossible_travel",
                "privilege_escalation",
                "data_exfiltration_volume",
                "dormant_account",
                "credential_stuffing_shape",
                "off_hours_sensitive_action",
            }.issubset(rules)
        )
        self.assertEqual(len(result.events), 29)
        self.assertGreaterEqual(len(result.findings), 8)

    def test_brute_force_threshold(self):
        failures = [
            event(index, outcome="failure", source_ip="198.51.100.23")
            for index in range(4)
        ]
        self.assertEqual(run_rules(failures), [])
        failures.append(event(4, outcome="failure"))
        findings = run_rules(failures)
        self.assertEqual(findings[0].rule_id, "brute_force")

    def test_brute_force_window_spread_out(self):
        failures = [
            event(index * 20, outcome="failure") for index in range(6)
        ]
        rules = {item.rule_id for item in run_rules(failures)}
        self.assertNotIn("brute_force", rules)

    def test_impossible_travel_needs_country_change(self):
        events = [
            event(0, country="NG"),
            event(30, country="NG"),
            event(400, country="GB"),
        ]
        rules = {item.rule_id for item in run_rules(events)}
        self.assertNotIn("impossible_travel", rules)

    def test_privilege_escalation_context_raises_severity(self):
        plain = run_rules(
            [event(0, action="role_grant", resource="reader role")]
        )
        risky = run_rules(
            [
                event(0, outcome="failure"),
                event(
                    5,
                    action="role_grant",
                    resource="admin role",
                    privilege_level=4,
                ),
            ]
        )
        plain_finding = [f for f in plain if f.rule_id == "privilege_escalation"][0]
        risky_finding = [f for f in risky if f.rule_id == "privilege_escalation"][0]
        self.assertGreater(
            risky_finding.severity.value, plain_finding.severity.value
        )

    def test_exfiltration_baseline(self):
        events = [
            event(index * 60, action="export", bytes_out=1024 * 1024)
            for index in range(3)
        ]
        events.append(
            event(300, action="export", bytes_out=20 * 1024 * 1024)
        )
        findings = [
            item
            for item in run_rules(events)
            if item.rule_id == "data_exfiltration_volume"
        ]
        self.assertEqual(len(findings), 1)
        self.assertTrue(findings[0].evidence["over_baseline"])

    def test_dormant_account(self):
        events = [event(0), event(60 * 24 * 60, action="export", bytes_out=10)]
        rules = {item.rule_id for item in run_rules(events)}
        self.assertIn("dormant_account", rules)

    def test_config_validation(self):
        with self.assertRaises(ConfigurationError):
            RuleConfig(brute_force_count=1).validate()
        with self.assertRaises(ConfigurationError):
            RuleConfig.from_dict({"unknown_setting": 3})

    def test_enabled_rules_filter(self):
        findings = run_rules(
            [event(index, outcome="failure") for index in range(6)],
            enabled=["dormant_account"],
        )
        self.assertEqual(findings, [])
        with self.assertRaises(ConfigurationError):
            run_rules([], enabled=["no_such_rule"])

    def test_severity_labels(self):
        self.assertEqual(Severity.from_label("high"), Severity.HIGH)
        self.assertEqual(Severity.HIGH.raised(), Severity.CRITICAL)
        with self.assertRaises(Exception):
            Severity.from_label("urgent")

    def test_analyse_text_end_to_end(self):
        result = analyse_text(demo_jsonl())
        self.assertEqual(result.risk_band, "critical")
        self.assertTrue(result.summary()["rule_counts"])


if __name__ == "__main__":
    unittest.main()
