"""Local secret scanning with redaction.

The scanner looks for credential shaped text in material the analyst
already holds, reports the kind and location, and redacts the value in
every output. It never transmits, validates or uses a discovered secret.
Findings carry a short fingerprint so two reports can be compared
without exposing the secret itself.
"""

from __future__ import annotations

import hashlib
import math
import re
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .errors import InputTooLargeError, ValidationError

MAX_SCAN_CHARS = 5_000_000
MAX_FINDINGS = 2_000
REDACTION = "[redacted]"

PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    (
        "private_key_block",
        "critical",
        re.compile(
            r"-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----"
        ),
    ),
    (
        "aws_access_key_id",
        "high",
        re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ),
    (
        "github_token",
        "high",
        re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,255}\b"),
    ),
    (
        "github_fine_grained_token",
        "high",
        re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,255}\b"),
    ),
    (
        "slack_token",
        "high",
        re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b"),
    ),
    (
        "google_api_key",
        "high",
        re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"),
    ),
    (
        "jwt",
        "medium",
        re.compile(
            r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\."
            r"[A-Za-z0-9_\-]{8,}\b"
        ),
    ),
    (
        "bearer_token",
        "medium",
        re.compile(r"(?i)\bbearer\s+[A-Za-z0-9_\-\.]{16,}"),
    ),
    (
        "basic_auth_url",
        "high",
        re.compile(r"\bhttps?://[^\s/:@]+:[^\s/@]+@[^\s/]+"),
    ),
    (
        "assigned_secret",
        "medium",
        re.compile(
            r"(?i)\b(?:api[_-]?key|secret|password|passwd|token|"
            r"client[_-]?secret|access[_-]?key)\s*[:=]\s*"
            r"[\"']?([^\s\"',;]{8,})"
        ),
    ),
    (
        "credit_card_shape",
        "high",
        re.compile(r"\b(?:\d[ \-]?){13,19}\b"),
    ),
)

PLACEHOLDER_WORDS = (
    "example",
    "placeholder",
    "your_",
    "your-",
    "changeme",
    "change_me",
    "redacted",
    "xxxx",
    "0000",
    "test",
    "dummy",
    "sample",
    "insert",
    "replace",
    "<",
    "${",
    "{{",
    "env.",
    "process.env",
    "os.environ",
    "getenv",
)


@dataclass(frozen=True)
class SecretFinding:
    kind: str
    severity: str
    line_number: int
    column: int
    fingerprint: str
    preview: str
    likely_placeholder: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "severity": self.severity,
            "line_number": self.line_number,
            "column": self.column,
            "fingerprint": self.fingerprint,
            "preview": self.preview,
            "likely_placeholder": self.likely_placeholder,
        }


@dataclass
class SecretScanReport:
    findings: list[SecretFinding] = field(default_factory=list)
    lines_scanned: int = 0
    truncated: bool = False

    @property
    def real_findings(self) -> list[SecretFinding]:
        return [item for item in self.findings if not item.likely_placeholder]

    def counts(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for item in self.findings:
            counts[item.kind] = counts.get(item.kind, 0) + 1
        return dict(sorted(counts.items()))

    def to_dict(self) -> dict[str, Any]:
        return {
            "finding_count": len(self.findings),
            "real_finding_count": len(self.real_findings),
            "lines_scanned": self.lines_scanned,
            "truncated": self.truncated,
            "counts": self.counts(),
            "findings": [item.to_dict() for item in self.findings],
            "note": "values are redacted and never leave this machine",
        }


def secret_fingerprint(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:16]


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    total = len(value)
    return -sum(
        (count / total) * math.log2(count / total)
        for count in counts.values()
    )


def looks_like_placeholder(value: str) -> bool:
    lowered = value.lower()
    if any(word in lowered for word in PLACEHOLDER_WORDS):
        return True
    if len(set(value)) <= 3:
        return True
    return False


def luhn_valid(digits: str) -> bool:
    cleaned = [int(ch) for ch in digits if ch.isdigit()]
    if len(cleaned) < 13 or len(cleaned) > 19:
        return False
    total = 0
    parity = len(cleaned) % 2
    for index, digit in enumerate(cleaned):
        value = digit
        if index % 2 == parity:
            value *= 2
            if value > 9:
                value -= 9
        total += value
    return total % 10 == 0


def redact_value(value: str) -> str:
    if len(value) <= 12:
        return REDACTION
    return f"{value[:2]}...{REDACTION}...{value[-2:]}"


def scan_text(text: str, include_placeholders: bool = True) -> SecretScanReport:
    if len(text) > MAX_SCAN_CHARS:
        raise InputTooLargeError("secret scan text", len(text), MAX_SCAN_CHARS)
    report = SecretScanReport()
    lines = text.splitlines()
    report.lines_scanned = len(lines)
    seen: set[tuple[str, int, int, int]] = set()
    for line_number, line in enumerate(lines, start=1):
        for kind, severity, pattern in PATTERNS:
            for match in pattern.finditer(line):
                value = match.group(1) if match.groups() else match.group(0)
                if kind == "credit_card_shape":
                    digits = re.sub(r"\D", "", value)
                    if not luhn_valid(digits):
                        continue
                    value = digits
                if kind == "assigned_secret":
                    if shannon_entropy(value) < 2.5 and len(value) < 16:
                        continue
                placeholder = looks_like_placeholder(value)
                if placeholder and not include_placeholders:
                    continue
                key = (kind, line_number, match.start(), match.end())
                if key in seen:
                    continue
                seen.add(key)
                if len(report.findings) >= MAX_FINDINGS:
                    report.truncated = True
                    return report
                report.findings.append(
                    SecretFinding(
                        kind=kind,
                        severity=severity,
                        line_number=line_number,
                        column=match.start() + 1,
                        fingerprint=secret_fingerprint(value),
                        preview=redact_value(value),
                        likely_placeholder=placeholder,
                    )
                )
    report.findings.sort(
        key=lambda item: (item.line_number, item.column, item.kind)
    )
    return report


def redact_text(text: str) -> str:
    """Return the text with every detected secret value removed."""
    if len(text) > MAX_SCAN_CHARS:
        raise InputTooLargeError("redact text", len(text), MAX_SCAN_CHARS)
    result = text
    for kind, _severity, pattern in PATTERNS:
        def replace(match: re.Match[str], kind: str = kind) -> str:
            whole = match.group(0)
            if kind == "credit_card_shape":
                digits = re.sub(r"\D", "", whole)
                if not luhn_valid(digits):
                    return whole
                return REDACTION
            if match.groups():
                value = match.group(1)
                return whole.replace(value, REDACTION, 1)
            return REDACTION

        result = pattern.sub(replace, result)
    return result


def scan_file(path: str | Path) -> SecretScanReport:
    file_path = Path(path)
    if not file_path.is_file():
        raise ValidationError(f"file not found: {file_path}")
    size = file_path.stat().st_size
    if size > MAX_SCAN_CHARS:
        raise InputTooLargeError("secret scan file", size, MAX_SCAN_CHARS)
    text = file_path.read_text(encoding="utf-8", errors="replace")
    return scan_text(text)


def high_entropy_tokens(
    text: str, minimum_length: int = 24, minimum_entropy: float = 4.2
) -> list[dict[str, Any]]:
    """Flag long random looking tokens that match no known pattern."""
    if len(text) > MAX_SCAN_CHARS:
        raise InputTooLargeError("entropy scan text", len(text), MAX_SCAN_CHARS)
    token_pattern = re.compile(r"[A-Za-z0-9_\-+/=]{%d,}" % minimum_length)
    results: list[dict[str, Any]] = []
    for line_number, line in enumerate(text.splitlines(), start=1):
        for match in token_pattern.finditer(line):
            value = match.group(0)
            entropy = shannon_entropy(value)
            if entropy < minimum_entropy:
                continue
            if looks_like_placeholder(value):
                continue
            results.append(
                {
                    "line_number": line_number,
                    "column": match.start() + 1,
                    "length": len(value),
                    "entropy": round(entropy, 3),
                    "fingerprint": secret_fingerprint(value),
                    "preview": redact_value(value),
                }
            )
            if len(results) >= MAX_FINDINGS:
                return results
    return results
