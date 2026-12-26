"""Indicator extraction and defanging for defensive reporting.

Indicators are extracted from text the analyst already holds. Nothing in
this module resolves, fetches or contacts an indicator. Defanged output
is safe to paste into tickets and reports without creating live links.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse

from .errors import InputTooLargeError
from .ingest import ip_scope

MAX_TEXT_CHARS = 2_000_000
MAX_INDICATORS = 5_000

URL_PATTERN = re.compile(r"\bhttps?://[^\s<>\"')\]]+", re.IGNORECASE)
EMAIL_PATTERN = re.compile(
    r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"
)
IPV4_PATTERN = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
IPV6_PATTERN = re.compile(
    r"\b(?:[0-9A-Fa-f]{1,4}:){2,7}[0-9A-Fa-f]{1,4}\b"
)
DOMAIN_PATTERN = re.compile(
    r"\b(?:[A-Za-z0-9\-]+\.)+(?:com|net|org|io|co|ng|info|biz|xyz|top|"
    r"online|site|app|dev|gov|edu|mil|int|eu|uk|us|de|fr|ru|cn|br|in)\b",
    re.IGNORECASE,
)
MD5_PATTERN = re.compile(r"\b[a-fA-F0-9]{32}\b")
SHA1_PATTERN = re.compile(r"\b[a-fA-F0-9]{40}\b")
SHA256_PATTERN = re.compile(r"\b[a-fA-F0-9]{64}\b")
CVE_PATTERN = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
FILE_PATTERN = re.compile(
    r"\b[\w\-]+\.(?:exe|dll|ps1|bat|cmd|sh|js|jar|zip|rar|7z|pdf|docx?|"
    r"xlsx?|png|jpe?g|gif|webp|mp4|mov|bin|dat|log)\b",
    re.IGNORECASE,
)
TRAILING_PUNCT = ".,;:!?\"')]}>"


@dataclass(frozen=True)
class Indicator:
    kind: str
    value: str
    defanged: str
    context: str = ""
    scope: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "value": self.value,
            "defanged": self.defanged,
            "scope": self.scope,
            "context": self.context,
        }


@dataclass
class IndicatorReport:
    indicators: list[Indicator] = field(default_factory=list)
    truncated: bool = False

    def by_kind(self) -> dict[str, list[Indicator]]:
        grouped: dict[str, list[Indicator]] = {}
        for item in self.indicators:
            grouped.setdefault(item.kind, []).append(item)
        return grouped

    def counts(self) -> dict[str, int]:
        return {
            kind: len(items) for kind, items in sorted(self.by_kind().items())
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "indicator_count": len(self.indicators),
            "counts": self.counts(),
            "truncated": self.truncated,
            "indicators": [item.to_dict() for item in self.indicators],
        }


def defang(value: str) -> str:
    """Make a URL, address or email safe to share as plain text."""
    text = str(value).strip()
    text = re.sub(r"^https://", "hxxps://", text, flags=re.IGNORECASE)
    text = re.sub(r"^http://", "hxxp://", text, flags=re.IGNORECASE)
    text = text.replace("@", "[at]")
    text = text.replace(".", "[.]")
    text = text.replace("://", "[://]")
    return text


def refang(value: str) -> str:
    """Restore a defanged value for local comparison only."""
    text = str(value).strip()
    text = text.replace("[://]", "://")
    text = text.replace("[.]", ".").replace("(.)", ".")
    text = text.replace("[at]", "@").replace("(at)", "@")
    text = re.sub(r"^hxxps://", "https://", text, flags=re.IGNORECASE)
    text = re.sub(r"^hxxp://", "http://", text, flags=re.IGNORECASE)
    return text


def clean_match(value: str) -> str:
    return value.strip().rstrip(TRAILING_PUNCT)


def context_window(text: str, start: int, end: int, width: int = 60) -> str:
    left = max(0, start - width)
    right = min(len(text), end + width)
    snippet = text[left:right].replace("\n", " ").replace("\r", " ")
    snippet = re.sub(r"\s+", " ", snippet).strip()
    return snippet[:180]


def is_valid_domain(value: str) -> bool:
    if len(value) > 253 or ".." in value:
        return False
    labels = value.split(".")
    if len(labels) < 2:
        return False
    for label in labels:
        if not label or len(label) > 63:
            return False
        if label.startswith("-") or label.endswith("-"):
            return False
        if not re.fullmatch(r"[A-Za-z0-9\-]+", label):
            return False
    return labels[-1].isalpha() and len(labels[-1]) >= 2


def url_host(value: str) -> str:
    try:
        parsed = urlparse(value)
    except ValueError:
        return ""
    return (parsed.hostname or "").lower()


def url_uses_ip_host(value: str) -> bool:
    host = url_host(value)
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def extract_indicators(text: str, include_context: bool = True) -> IndicatorReport:
    if len(text) > MAX_TEXT_CHARS:
        raise InputTooLargeError("indicator text", len(text), MAX_TEXT_CHARS)
    found: dict[tuple[str, str], Indicator] = {}
    truncated = False

    def add(kind: str, value: str, start: int, end: int, scope: str = "") -> None:
        nonlocal truncated
        key = (kind, value.lower())
        if key in found:
            return
        if len(found) >= MAX_INDICATORS:
            truncated = True
            return
        found[key] = Indicator(
            kind=kind,
            value=value,
            defanged=defang(value),
            context=context_window(text, start, end) if include_context else "",
            scope=scope,
        )

    for match in URL_PATTERN.finditer(text):
        value = clean_match(match.group(0))
        scope = "ip host" if url_uses_ip_host(value) else "named host"
        add("url", value, match.start(), match.end(), scope)
    for match in EMAIL_PATTERN.finditer(text):
        add("email", clean_match(match.group(0)), match.start(), match.end())
    for match in SHA256_PATTERN.finditer(text):
        add("sha256", match.group(0).lower(), match.start(), match.end())
    for match in SHA1_PATTERN.finditer(text):
        value = match.group(0).lower()
        if any(value in key[1] for key in found if key[0] == "sha256"):
            continue
        add("sha1", value, match.start(), match.end())
    for match in MD5_PATTERN.finditer(text):
        value = match.group(0).lower()
        if any(value in key[1] for key in found if key[0] in {"sha1", "sha256"}):
            continue
        add("md5", value, match.start(), match.end())
    for match in IPV4_PATTERN.finditer(text):
        value = match.group(0)
        try:
            ipaddress.IPv4Address(value)
        except ValueError:
            continue
        add("ipv4", value, match.start(), match.end(), ip_scope(value))
    for match in IPV6_PATTERN.finditer(text):
        value = match.group(0)
        try:
            address = ipaddress.IPv6Address(value)
        except ValueError:
            continue
        add("ipv6", str(address), match.start(), match.end(), ip_scope(str(address)))
    url_hosts = {url_host(item.value) for item in found.values() if item.kind == "url"}
    email_domains = {
        item.value.rsplit("@", 1)[-1].lower()
        for item in found.values()
        if item.kind == "email"
    }
    for match in DOMAIN_PATTERN.finditer(text):
        value = clean_match(match.group(0)).lower()
        if not is_valid_domain(value):
            continue
        if value in url_hosts or value in email_domains:
            scope = "seen in url or email"
        else:
            scope = "standalone"
        add("domain", value, match.start(), match.end(), scope)
    for match in CVE_PATTERN.finditer(text):
        add("cve", match.group(0).upper(), match.start(), match.end())
    for match in FILE_PATTERN.finditer(text):
        add("file_name", clean_match(match.group(0)), match.start(), match.end())

    ordered = sorted(found.values(), key=lambda item: (item.kind, item.value))
    return IndicatorReport(indicators=ordered, truncated=truncated)


def defang_text(text: str) -> str:
    """Defang every indicator shaped token inside a block of text."""
    if len(text) > MAX_TEXT_CHARS:
        raise InputTooLargeError("defang text", len(text), MAX_TEXT_CHARS)
    result = URL_PATTERN.sub(lambda match: defang(clean_match(match.group(0))), text)
    result = EMAIL_PATTERN.sub(
        lambda match: defang(clean_match(match.group(0))), result
    )
    result = IPV4_PATTERN.sub(lambda match: defang(match.group(0)), result)
    return result


def indicator_fingerprint(report: IndicatorReport) -> str:
    payload = "\n".join(
        f"{item.kind}:{item.value.lower()}" for item in report.indicators
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def summarise_indicators(report: IndicatorReport) -> list[str]:
    lines: list[str] = []
    for kind, items in sorted(report.by_kind().items()):
        lines.append(f"{kind}: {len(items)}")
        for item in items[:10]:
            lines.append(f"  {item.defanged}")
        if len(items) > 10:
            lines.append(f"  and {len(items) - 10} more")
    if report.truncated:
        lines.append("output truncated at the indicator cap")
    return lines
