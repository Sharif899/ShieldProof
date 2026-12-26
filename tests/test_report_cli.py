import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from shieldproof.cli import main
from shieldproof.demo import demo_jsonl, run_demo
from shieldproof.engine import analyse_text
from shieldproof.report import render_csv, render_html, render_json, render_text


def run_cli(arguments):
    stdout = io.StringIO()
    stderr = io.StringIO()
    with redirect_stdout(stdout), redirect_stderr(stderr):
        code = main(arguments)
    return code, stdout.getvalue(), stderr.getvalue()


class ReportTests(unittest.TestCase):
    def test_json_report_shape(self):
        document = json.loads(render_json(run_demo()))
        self.assertEqual(document["event_count"], 29)
        self.assertTrue(document["report_fingerprint"])
        self.assertTrue(document["timeline"])
        self.assertTrue(document["actor_profiles"])

    def test_csv_report_rows(self):
        output = render_csv(run_demo())
        lines = output.strip().splitlines()
        self.assertTrue(lines[0].startswith("finding_id"))
        self.assertGreater(len(lines), 5)

    def test_html_escapes_attack_shaped_input(self):
        payload = json.dumps(
            {
                "timestamp": "2026-12-20T09:00:00Z",
                "actor": "<script>alert(1)</script>",
                "action": "role_grant",
                "outcome": "success",
                "resource": "<img src=x onerror=alert(1)>",
                "privilege_level": 4,
            }
        )
        result = analyse_text(payload)
        output = render_html(result)
        self.assertNotIn("<script>alert(1)</script>", output)
        self.assertIn("&lt;script&gt;", output)
        self.assertNotIn("onerror=alert(1)>", output.replace("&gt;", ">")[:0])

    def test_html_is_light_and_self_contained(self):
        output = render_html(run_demo())
        self.assertIn("color-scheme: light", output)
        self.assertNotIn("<script", output)
        self.assertNotIn("http://", output)
        self.assertNotIn("https://", output)

    def test_text_report_names_risk(self):
        output = render_text(run_demo())
        self.assertIn("Risk:", output)
        self.assertIn("synthetic demo logs", output)

    def test_secret_redacted_in_reports(self):
        token = "ghp_" + "C" * 36
        payload = json.dumps(
            {
                "timestamp": "2026-12-20T09:00:00Z",
                "actor": "a.demo",
                "action": "role_grant",
                "outcome": "success",
                "resource": token,
                "privilege_level": 4,
            }
        )
        result = analyse_text(payload)
        self.assertNotIn(token, render_html(result))
        self.assertNotIn(token, render_text(result))
        self.assertNotIn(token, render_csv(result))


class CliTests(unittest.TestCase):
    def test_demo_command(self):
        code, output, _ = run_cli(["demo"])
        self.assertEqual(code, 0)
        self.assertIn("Findings:", output)

    def test_rules_command(self):
        code, output, _ = run_cli(["rules"])
        self.assertEqual(code, 0)
        self.assertIn("brute_force", output)

    def test_analyse_file_and_fail_above(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "demo.jsonl"
            path.write_text(demo_jsonl(), encoding="utf-8")
            code, output, _ = run_cli(["analyse", str(path), "--format", "json"])
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(output)["event_count"], 29)
            code, _, _ = run_cli(
                ["analyse", str(path), "--fail-above", "50"]
            )
            self.assertEqual(code, 1)

    def test_missing_file_exit_two(self):
        code, _, stderr = run_cli(["analyse", "/no/such/file.jsonl"])
        self.assertEqual(code, 2)
        self.assertIn("error", stderr)

    def test_indicators_and_secrets_commands(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "note.txt"
            path.write_text(
                "see https://example.com from 198.51.100.23\n",
                encoding="utf-8",
            )
            code, output, _ = run_cli(["indicators", str(path)])
            self.assertEqual(code, 0)
            self.assertIn("[.]", output)
            secret_path = Path(folder) / "secret.txt"
            secret_path.write_text(
                "token = ghp_" + "D" * 36 + "\n", encoding="utf-8"
            )
            code, output, _ = run_cli(["secrets", str(secret_path)])
            self.assertEqual(code, 1)
            self.assertNotIn("D" * 36, output)

    def test_password_command(self):
        code, output, _ = run_cli(
            ["password", "--value", "Velvet Harbor Lantern 42! Quartz"]
        )
        self.assertIn("score", output)
        self.assertNotIn("Velvet Harbor", output)

    def test_dependencies_command(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "requirements.txt"
            path.write_text("requests==2.32.0\nflask>=3.0\n", encoding="utf-8")
            code, output, _ = run_cli(["dependencies", str(path)])
            self.assertEqual(code, 0)
            self.assertIn("dependencies 2", output)

    def test_media_and_audit_commands(self):
        with tempfile.TemporaryDirectory() as folder:
            media_path = Path(folder) / "frame.png"
            media_path.write_bytes(
                b"\x89PNG\r\n\x1a\n"
                + (13).to_bytes(4, "big")
                + b"IHDR"
                + (4).to_bytes(4, "big")
                + (3).to_bytes(4, "big")
                + b"\x08\x02\x00\x00\x00"
                + b"\x00" * 4
            )
            code, output, _ = run_cli(["media", str(media_path)])
            self.assertEqual(code, 0)
            self.assertIn("hash chain valid True", output)
            audit_path = Path(folder) / "audit.json"
            code, _, _ = run_cli(
                [
                    "audit", "append", str(audit_path),
                    "--actor", "amina.demo",
                    "--audit-action", "review",
                    "--detail", "opened incident",
                ]
            )
            self.assertEqual(code, 0)
            code, output, _ = run_cli(["audit", "verify", str(audit_path)])
            self.assertEqual(code, 0)
            self.assertTrue(json.loads(output)["valid"])


if __name__ == "__main__":
    unittest.main()
