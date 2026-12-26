import json
import struct
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from shieldproof.audit_chain import AuditChain
from shieldproof.dependencies import analyse_manifest
from shieldproof.errors import IntegrityError
from shieldproof.ioc import defang, defang_text, extract_indicators, refang
from shieldproof.media_integrity import (
    annotation_batch_report,
    build_hash_chain,
    find_duplicates,
    hash_bytes,
    inspect_bytes,
    inspect_file,
    sniff_format,
    timestamp_gaps,
    verify_hash_chain,
    verify_records_against_chain,
)
from shieldproof.password_policy import check_password, compare_passwords
from shieldproof.secrets import (
    high_entropy_tokens,
    luhn_valid,
    redact_text,
    scan_text,
)

BASE = datetime(2026, 12, 20, 9, 0, tzinfo=timezone.utc)


def png_bytes(width=4, height=3):
    header = b"\x89PNG\r\n\x1a\n"
    ihdr_data = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    chunk = struct.pack(">I", len(ihdr_data)) + b"IHDR" + ihdr_data + b"\x00\x00\x00\x00"
    return header + chunk + b"synthetic pixels"


def gif_bytes(width=8, height=6):
    return b"GIF89a" + struct.pack("<HH", width, height) + b"\x00" * 20


def mp4_bytes():
    ftyp = struct.pack(">I", 24) + b"ftyp" + b"isom" + b"\x00" * 12
    mvhd_body = b"\x00" * 4 + struct.pack(">IIII", 0, 0, 1000, 5500)
    mvhd = struct.pack(">I", 8 + len(mvhd_body)) + b"mvhd" + mvhd_body
    moov = struct.pack(">I", 8 + len(mvhd)) + b"moov" + mvhd
    return ftyp + moov + b"synthetic frames"


class IndicatorTests(unittest.TestCase):
    def test_extract_and_defang(self):
        text = (
            "Contact analyst@example.com about https://bad.example.net/x "
            "from 198.51.100.23 and CVE-2026-12345"
        )
        report = extract_indicators(text)
        kinds = report.counts()
        self.assertEqual(kinds["url"], 1)
        self.assertEqual(kinds["email"], 1)
        self.assertEqual(kinds["ipv4"], 1)
        self.assertEqual(kinds["cve"], 1)
        for item in report.indicators:
            if item.kind in {"url", "email", "ipv4"}:
                self.assertIn("[.]", item.defanged)

    def test_defang_round_trip(self):
        original = "https://example.com/path"
        self.assertEqual(refang(defang(original)), original)

    def test_defang_text_removes_live_links(self):
        output = defang_text("see https://example.com and a@example.com")
        self.assertNotIn("https://example.com", output)
        self.assertIn("hxxps[://]", output)

    def test_invalid_ip_ignored(self):
        report = extract_indicators("address 999.999.999.999 here")
        self.assertNotIn("ipv4", report.counts())

    def test_hash_kinds(self):
        digest = hash_bytes(b"evidence")["sha256"]
        report = extract_indicators(f"hash {digest}")
        self.assertEqual(report.counts()["sha256"], 1)


class SecretTests(unittest.TestCase):
    def test_github_token_redacted(self):
        token = "ghp_" + "A" * 36
        report = scan_text(f"token = {token}")
        self.assertTrue(report.real_findings)
        rendered = json.dumps(report.to_dict())
        self.assertNotIn(token, rendered)
        self.assertNotIn(token, redact_text(f"token = {token}"))

    def test_placeholder_marked(self):
        report = scan_text("api_key = your_example_key_here")
        self.assertTrue(report.findings)
        self.assertTrue(report.findings[0].likely_placeholder)

    def test_private_key_block(self):
        report = scan_text("-----BEGIN PRIVATE KEY-----")
        self.assertEqual(report.findings[0].severity, "critical")

    def test_credit_card_luhn(self):
        self.assertTrue(luhn_valid("4111 1111 1111 1111"))
        self.assertFalse(luhn_valid("4111 1111 1111 1112"))
        report = scan_text("card 4111 1111 1111 1111 end")
        self.assertIn("credit_card_shape", report.counts())

    def test_high_entropy_token(self):
        token = "aB3dF6hJ9kL2mN5pQ8rS1tV4wX7yZ0"
        results = high_entropy_tokens(f"value {token}")
        self.assertTrue(results)
        self.assertNotIn(token, json.dumps(results))


class PasswordTests(unittest.TestCase):
    def test_common_password_rejected(self):
        report = check_password("Password123")
        self.assertFalse(report.acceptable)
        self.assertTrue(report.problems)

    def test_strong_passphrase_scores_higher(self):
        weak = check_password("qwerty123")
        strong = check_password("Velvet Harbor Lantern 42! Quartz")
        self.assertGreater(strong.score, weak.score)

    def test_personal_term_flagged(self):
        report = check_password(
            "SherifLantern42!Quartz", personal_terms=["sherif"]
        )
        self.assertFalse(report.checks["no_personal_terms"])

    def test_compare_never_echoes_passwords(self):
        ranked = compare_passwords(["Password123", "Velvet Harbor 42! Quartz"])
        rendered = json.dumps(ranked)
        self.assertNotIn("Password123", rendered)
        self.assertEqual(ranked[0]["rank"], 1)

    def test_sequence_and_repeat_detected(self):
        report = check_password("abcd1111!!!!")
        self.assertFalse(report.checks["no_sequence"])
        self.assertFalse(report.checks["repeat_run"])


class DependencyTests(unittest.TestCase):
    def test_requirements_pinning_and_typosquat(self):
        text = "requests==2.32.0\nflask>=3.0\nreqeusts==1.0\nnumpy\n"
        report = analyse_manifest(text, name="requirements.txt")
        issues = {item.issue for item in report.findings}
        self.assertIn("floating version range", issues)
        self.assertIn("unpinned dependency", issues)
        self.assertIn("name resembles a popular package", issues)
        self.assertEqual(report.to_dict()["pinned_count"], 2)

    def test_package_json_scripts_and_ranges(self):
        payload = {
            "name": "demo",
            "dependencies": {"express": "^4.18.0", "lodash": "4.17.21"},
            "scripts": {"postinstall": "node setup.js"},
        }
        report = analyse_manifest(json.dumps(payload), name="package.json")
        issues = {item.issue for item in report.findings}
        self.assertIn("install time script", issues)
        self.assertIn("caret range", issues)

    def test_direct_url_dependency(self):
        text = "demo @ https://example.com/demo.tar.gz\n"
        report = analyse_manifest(text, name="requirements.txt")
        issues = {item.issue for item in report.findings}
        self.assertIn("direct source dependency", issues)

    def test_pyproject_and_go_mod(self):
        pyproject = '[project]\ndependencies = [\n  "httpx>=0.27",\n]\n'
        report = analyse_manifest(pyproject, name="pyproject.toml")
        self.assertEqual(len(report.dependencies), 1)
        go_mod = "module example.com/demo\n\nrequire (\n\tgithub.com/pkg/errors v0.9.1\n)\n"
        go_report = analyse_manifest(go_mod, name="go.mod")
        self.assertEqual(len(go_report.dependencies), 1)
        self.assertTrue(go_report.dependencies[0].pinned)


class MediaTests(unittest.TestCase):
    def test_png_metadata_and_hash(self):
        record = inspect_bytes(png_bytes(640, 480), name="frame.png")
        self.assertEqual(record.format_name, "png")
        self.assertEqual(record.kind, "image")
        self.assertEqual(record.metadata["width"], 640)
        self.assertEqual(record.metadata["height"], 480)
        self.assertEqual(len(record.sha256), 64)

    def test_gif_and_mp4_metadata(self):
        gif = inspect_bytes(gif_bytes(), name="clip.gif")
        self.assertEqual(gif.metadata["width"], 8)
        video = inspect_bytes(mp4_bytes(), name="clip.mp4")
        self.assertEqual(video.kind, "video")
        self.assertEqual(video.metadata["duration_seconds"], 5.5)

    def test_extension_mismatch_warned(self):
        record = inspect_bytes(png_bytes(), name="frame.jpg")
        self.assertTrue(any("extension" in item for item in record.warnings))

    def test_sniff_unknown(self):
        self.assertEqual(sniff_format(b"plain text here"), "unknown")

    def test_duplicates_and_label_conflict(self):
        first = inspect_bytes(png_bytes(), name="a.png", label="cat")
        second = inspect_bytes(png_bytes(), name="b.png", label="dog")
        duplicates = find_duplicates([first, second])
        self.assertEqual(len(duplicates), 1)
        self.assertTrue(duplicates[0]["label_conflict"])

    def test_timestamp_gaps(self):
        first = inspect_bytes(png_bytes(), name="a.png", captured_at=BASE)
        second = inspect_bytes(
            png_bytes(5, 5),
            name="b.png",
            captured_at=BASE + timedelta(hours=5),
        )
        gaps = timestamp_gaps([first, second], max_gap_seconds=3600)
        self.assertEqual(len(gaps), 1)
        self.assertEqual(gaps[0]["gap_seconds"], 5 * 3600)

    def test_hash_chain_tamper_detected(self):
        records = [
            inspect_bytes(png_bytes(), name="a.png", label="cat"),
            inspect_bytes(gif_bytes(), name="b.gif", label="dog"),
        ]
        chain = build_hash_chain(records)
        self.assertTrue(verify_hash_chain(chain)["valid"])
        self.assertTrue(verify_records_against_chain(records, chain)["valid"])
        tampered = json.loads(json.dumps(chain))
        tampered[0]["label"] = "changed"
        self.assertFalse(verify_hash_chain(tampered)["valid"])

    def test_batch_report_and_file_inspection(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "frame.png"
            path.write_bytes(png_bytes())
            record = inspect_file(path, label="cat")
            report = annotation_batch_report([record])
            self.assertEqual(report["item_count"], 1)
            self.assertTrue(report["chain_verification"]["valid"])


class AuditTests(unittest.TestCase):
    def test_chain_verify_and_tamper(self):
        chain = AuditChain()
        chain.append("amina.demo", "review", "opened incident",
                     timestamp=BASE)
        chain.append("amina.demo", "close", "confirmed with owner",
                     timestamp=BASE + timedelta(minutes=5))
        self.assertTrue(chain.verify()["valid"])
        data = chain.to_dict()
        data["entries"][0]["detail"] = "edited history"
        broken = AuditChain.from_dict(data)
        self.assertFalse(broken.verify()["valid"])
        with self.assertRaises(IntegrityError):
            broken.assert_valid()

    def test_secrets_redacted_in_audit_detail(self):
        chain = AuditChain()
        token = "ghp_" + "B" * 36
        entry = chain.append("a.demo", "note", f"saw {token}", timestamp=BASE)
        self.assertNotIn(token, entry.detail)

    def test_save_and_load_round_trip(self):
        chain = AuditChain()
        chain.append("a.demo", "review", "checked", timestamp=BASE)
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "audit.json"
            chain.save(path)
            loaded = AuditChain.load(path)
            self.assertEqual(loaded.head_hash, chain.head_hash)
            self.assertTrue(loaded.verify()["valid"])


if __name__ == "__main__":
    unittest.main()
