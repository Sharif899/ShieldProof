"""Safe ingestion of security logs in JSON, CSV and syslog style text.

Design choices that matter for defensive tooling:

* Input is capped in bytes, lines and fields before parsing starts.
* Parsers never evaluate code and never follow external references.
* Unknown fields are preserved in the raw record for evidence, while the
  normalised fields drive detection.
* A malformed line becomes a warning with its line number instead of
  aborting the whole run, unless strict mode is requested.
* Timestamps accept ISO 8601, epoch seconds, epoch milliseconds and a
  small set of common log formats. Naive values are treated as UTC and
  that assumption is documented rather than hidden.
"""

from __future__ import annotations

import csv
import io
from decimal import Decimal, InvalidOperation
import ipaddress
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from .errors import InputTooLargeError, ParseError, ValidationError
from .models import Event, ensure_aware

MAX_INPUT_BYTES = 20 * 1024 * 1024
MAX_LINES = 200_000
MAX_FIELD_CHARS = 8_192
MAX_EVENTS = 100_000

FIELD_ALIASES: dict[str, tuple[str, ...]] = {
    "timestamp": ("timestamp", "time", "ts", "datetime", "date", "@timestamp", "event_time"),
    "actor": ("actor", "user", "username", "account", "principal", "user_id", "email"),
    "action": ("action", "event", "event_type", "operation", "activity", "type"),
    "outcome": ("outcome", "result", "status", "success", "decision"),
    "source_ip": ("source_ip", "src_ip", "ip", "ip_address", "remote_ip", "client_ip"),
    "country": ("country", "country_code", "geo_country", "location_country"),
    "resource": ("resource", "target", "object", "path", "url", "file", "dataset"),
    "bytes_out": ("bytes_out", "bytes_sent", "egress_bytes", "download_bytes", "size_out"),
    "bytes_in": ("bytes_in", "bytes_received", "ingress_bytes", "upload_bytes", "size_in"),
    "user_agent": ("user_agent", "agent", "ua", "client"),
    "session_id": ("session_id", "session", "sid"),
    "privilege_level": ("privilege_level", "privilege", "role_level", "access_level"),
    "message": ("message", "msg", "detail", "description", "reason"),
}

ACTION_ALIASES = {
    "login_failed": "login",
    "failed_login": "login",
    "login_success": "login",
    "successful_login": "login",
    "auth_failure": "login",
    "auth_success": "login",
    "signin": "login",
    "sign_in": "login",
    "logon": "login",
    "grant_admin": "admin_grant",
    "make_admin": "admin_grant",
    "role_assigned": "role_grant",
    "download_file": "download",
    "file_download": "download",
    "export_data": "export",
}

TIMESTAMP_FORMATS = (
    "%Y-%m-%dT%H:%M:%S.%f%z",
    "%Y-%m-%dT%H:%M:%S%z",
    "%Y-%m-%d %H:%M:%S.%f",
    "%Y-%m-%d %H:%M:%S",
    "%Y/%m/%d %H:%M:%S",
    "%d/%b/%Y:%H:%M:%S %z",
    "%b %d %H:%M:%S",
    "%Y-%m-%d",
)

SYSLOG_PATTERN = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+"
    r"(?P<clock>\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+"
    r"(?P<program>[\w.\-]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<message>.*)$"
)
KEY_VALUE_PATTERN = re.compile(r"(\w+)=([^\s]+)")
IP_IN_TEXT = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
USER_IN_TEXT = re.compile(
    r"\b(?:user|actor|account)\s*[=:]?\s*([A-Za-z0-9._%+\-@]+)", re.IGNORECASE
)


@dataclass
class IngestResult:
    events: list[Event] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    format_detected: str = "unknown"
    lines_read: int = 0
    lines_skipped: int = 0

    def summary(self) -> dict[str, Any]:
        return {
            "format_detected": self.format_detected,
            "events": len(self.events),
            "warnings": list(self.warnings),
            "lines_read": self.lines_read,
            "lines_skipped": self.lines_skipped,
        }


def check_size(text: str, label: str = "log input") -> None:
    size = len(text.encode("utf-8", errors="ignore"))
    if size > MAX_INPUT_BYTES:
        raise InputTooLargeError(label, size, MAX_INPUT_BYTES)


def parse_timestamp(value: Any, default_year: int | None = None) -> datetime:
    """Parse one timestamp value into an aware UTC datetime."""
    if isinstance(value, datetime):
        return ensure_aware(value)
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        number = float(value)
        if number >= 100_000_000_000_000_000:
            number = number / 1_000_000_000.0
        elif number >= 100_000_000_000_000:
            number = number / 1_000_000.0
        elif number > 10_000_000_000:
            number = number / 1000.0
        if not 0 <= number <= 32_503_680_000:
            raise ParseError(f"epoch timestamp out of range: {value!r}")
        try:
            return datetime.fromtimestamp(number, tz=timezone.utc)
        except (OverflowError, OSError, ValueError) as exc:
            raise ParseError(f"epoch timestamp out of range: {value!r}") from exc
    if value is None:
        raise ParseError("missing timestamp")
    text = str(value).strip()
    if not text:
        raise ParseError("empty timestamp")
    if re.fullmatch(r"\d{10}(\.\d+)?", text) or re.fullmatch(
        r"\d{13}|\d{16}|\d{19}", text
    ):
        return parse_timestamp(float(text))
    candidate = text.replace("Z", "+00:00") if text.endswith("Z") else text
    try:
        return ensure_aware(datetime.fromisoformat(candidate))
    except ValueError:
        pass
    compact = candidate.replace(":", "", 1) if candidate.count(":") > 2 else candidate
    for fmt in TIMESTAMP_FORMATS:
        for attempt in (text, candidate, compact):
            try:
                parsed = datetime.strptime(attempt, fmt)
            except ValueError:
                continue
            if parsed.year == 1900:
                year = default_year or datetime.now(timezone.utc).year
                parsed = parsed.replace(year=year)
            return ensure_aware(parsed)
    raise ParseError(f"unrecognised timestamp format: {text[:80]!r}")


def clean_text(value: Any, limit: int = MAX_FIELD_CHARS) -> str:
    if value is None:
        return ""
    text = str(value).replace("\x00", "")
    text = "".join(ch if ch >= " " or ch in "\t\n" else " " for ch in text)
    return text.strip()[:limit]


def clean_int(value: Any) -> int:
    if isinstance(value, bool):
        return 0
    if isinstance(value, int):
        return max(0, value)
    if isinstance(value, float):
        return max(0, int(value))
    text = clean_text(value).replace(",", "").replace("_", "")
    if not text:
        return 0
    multiplier = 1
    suffixes = {"kb": 1024, "mb": 1024**2, "gb": 1024**3, "k": 1024, "m": 1024**2}
    lowered = text.lower()
    for suffix, factor in suffixes.items():
        if lowered.endswith(suffix):
            multiplier = factor
            text = text[: len(text) - len(suffix)].strip()
            break
    try:
        return max(0, int(Decimal(text) * multiplier))
    except (InvalidOperation, ValueError, OverflowError):
        return 0


def valid_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value.strip())
        return True
    except ValueError:
        return False


def ip_scope(value: str) -> str:
    """Classify an address for evidence summaries."""
    try:
        address = ipaddress.ip_address(value.strip())
    except ValueError:
        return "invalid"
    if address.is_loopback:
        return "loopback"
    if address.is_private:
        return "private"
    if address.is_multicast:
        return "multicast"
    if address.is_reserved:
        return "reserved"
    return "public"


def lookup(record: dict[str, Any], canonical: str) -> Any:
    lowered = {str(key).strip().lower(): value for key, value in record.items()}
    for alias in FIELD_ALIASES[canonical]:
        if alias in lowered and lowered[alias] not in (None, ""):
            return lowered[alias]
    return None


def normalise_action(value: Any, outcome_hint: str = "") -> str:
    action = clean_text(value).lower().replace(" ", "_").replace("-", "_")
    action = re.sub(r"[^a-z0-9_]", "", action) or "unknown"
    if action in ACTION_ALIASES:
        return ACTION_ALIASES[action]
    return action


def normalise_outcome(value: Any, action_text: str = "") -> str:
    if isinstance(value, bool):
        return "success" if value else "failure"
    text = clean_text(value).lower()
    combined = f"{text} {action_text.lower()}"
    failure_words = ("fail", "denied", "reject", "blocked", "invalid", "error")
    success_words = ("success", "succeeded", "allowed", "granted", "ok", "pass")
    if any(word in combined for word in failure_words):
        return "failure"
    if any(word in combined for word in success_words):
        return "success"
    if text in {"200", "201", "204"}:
        return "success"
    if text in {"401", "403", "429"}:
        return "failure"
    return text or "unknown"


def record_to_event(record: dict[str, Any], line_number: int = 0) -> Event:
    if not isinstance(record, dict):
        raise ParseError("record is not an object", line_number or None)
    raw_action = lookup(record, "action")
    outcome = normalise_outcome(lookup(record, "outcome"), clean_text(raw_action))
    source_ip = clean_text(lookup(record, "source_ip"), 64)
    if source_ip and not valid_ip(source_ip):
        found = IP_IN_TEXT.search(source_ip)
        source_ip = found.group(0) if found else source_ip
    raw = {}
    for key, value in list(record.items())[:64]:
        raw[clean_text(key, 128)] = clean_text(value, 1024) if not isinstance(
            value, (int, float, bool)
        ) else value
    return Event(
        timestamp=parse_timestamp(lookup(record, "timestamp")),
        actor=clean_text(lookup(record, "actor"), 256) or "unknown",
        action=normalise_action(raw_action),
        outcome=outcome,
        source_ip=source_ip,
        country=clean_text(lookup(record, "country"), 8),
        resource=clean_text(lookup(record, "resource"), 1024),
        bytes_out=clean_int(lookup(record, "bytes_out")),
        bytes_in=clean_int(lookup(record, "bytes_in")),
        user_agent=clean_text(lookup(record, "user_agent"), 512),
        session_id=clean_text(lookup(record, "session_id"), 256),
        privilege_level=clean_int(lookup(record, "privilege_level")),
        message=clean_text(lookup(record, "message"), 2048),
        raw=raw,
        source_line=line_number,
    )


def detect_format(text: str, hint: str = "") -> str:
    hint = hint.strip().lower()
    if hint in {"json", "jsonl", "csv", "syslog", "text"}:
        return hint
    stripped = text.lstrip()
    if stripped.startswith("["):
        return "json"
    if stripped.startswith("{"):
        lines = [line for line in stripped.splitlines() if line.strip()]
        if len(lines) > 1 and all(line.lstrip().startswith("{") for line in lines[:5]):
            return "jsonl"
        return "json"
    first = next((line for line in text.splitlines() if line.strip()), "")
    if SYSLOG_PATTERN.match(first.strip()):
        return "syslog"
    if "," in first and any(
        word in first.lower() for word in ("timestamp", "actor", "user", "action")
    ):
        return "csv"
    if first.count(",") >= 3:
        return "csv"
    return "text"


def parse_json_text(text: str, strict: bool = False) -> IngestResult:
    result = IngestResult(format_detected="json")
    try:
        payload = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ParseError(f"invalid JSON document: {exc.msg}") from exc
    if isinstance(payload, dict):
        records = payload.get("events") or payload.get("records") or [payload]
    elif isinstance(payload, list):
        records = payload
    else:
        raise ParseError("JSON document must contain an object or a list")
    if not isinstance(records, list):
        raise ParseError("events field must contain a list")
    if len(records) > MAX_EVENTS:
        raise InputTooLargeError("event count", len(records), MAX_EVENTS)
    for index, record in enumerate(records, start=1):
        result.lines_read += 1
        try:
            result.events.append(record_to_event(record, index))
        except (ParseError, ValidationError, ValueError) as exc:
            if strict:
                raise
            result.lines_skipped += 1
            result.warnings.append(f"record {index}: {exc}")
    return result


def parse_json_lines(text: str, strict: bool = False) -> IngestResult:
    result = IngestResult(format_detected="jsonl")
    for number, line in enumerate(text.splitlines(), start=1):
        if number > MAX_LINES:
            raise InputTooLargeError("line count", number, MAX_LINES)
        if not line.strip():
            continue
        result.lines_read += 1
        try:
            record = json.loads(line)
            result.events.append(record_to_event(record, number))
        except (json.JSONDecodeError, ParseError, ValidationError, ValueError) as exc:
            if strict:
                raise ParseError(str(exc), number) from exc
            result.lines_skipped += 1
            result.warnings.append(f"line {number}: {exc}")
    return result


def parse_csv_text(text: str, strict: bool = False) -> IngestResult:
    result = IngestResult(format_detected="csv")
    reader = csv.DictReader(io.StringIO(text))
    if not reader.fieldnames:
        raise ParseError("CSV input has no header row")
    headers = [clean_text(name, 128) for name in reader.fieldnames if name]
    if len(headers) > 64:
        raise InputTooLargeError("CSV column count", len(headers), 64)
    for number, row in enumerate(reader, start=2):
        if number > MAX_LINES:
            raise InputTooLargeError("line count", number, MAX_LINES)
        if not row or all(not clean_text(value) for value in row.values()):
            continue
        result.lines_read += 1
        record = {
            clean_text(key, 128): value
            for key, value in row.items()
            if key is not None
        }
        try:
            result.events.append(record_to_event(record, number))
        except (ParseError, ValidationError, ValueError) as exc:
            if strict:
                raise
            result.lines_skipped += 1
            result.warnings.append(f"line {number}: {exc}")
    return result


def infer_syslog_action(message: str) -> tuple[str, str]:
    lowered = message.lower()
    pairs = (
        (("failed password", "authentication failure", "login failed"), "login", "failure"),
        (("accepted password", "login success", "session opened"), "login", "success"),
        (("sudo", "privilege", "admin grant", "role grant"), "privilege_escalation", "success"),
        (("export", "bulk download", "download"), "export", "success"),
        (("password changed", "password reset"), "password_change", "success"),
        (("account created", "user created"), "account_create", "success"),
        (("account disabled", "user disabled"), "account_disable", "success"),
    )
    for needles, action, outcome in pairs:
        if any(needle in lowered for needle in needles):
            return action, outcome
    return "unknown", "unknown"


def parse_syslog_text(
    text: str, strict: bool = False, default_year: int | None = None
) -> IngestResult:
    result = IngestResult(format_detected="syslog")
    year = default_year or datetime.now(timezone.utc).year
    for number, line in enumerate(text.splitlines(), start=1):
        if number > MAX_LINES:
            raise InputTooLargeError("line count", number, MAX_LINES)
        stripped = line.strip()
        if not stripped:
            continue
        result.lines_read += 1
        match = SYSLOG_PATTERN.match(stripped)
        if not match:
            if strict:
                raise ParseError("line does not match syslog shape", number)
            result.lines_skipped += 1
            result.warnings.append(f"line {number}: unrecognised syslog shape")
            continue
        message = match.group("message")
        pairs = dict(KEY_VALUE_PATTERN.findall(message))
        action, outcome = infer_syslog_action(message)
        if "action" in pairs:
            action = normalise_action(pairs["action"])
        if "outcome" in pairs:
            outcome = normalise_outcome(pairs["outcome"])
        actor = pairs.get("user") or pairs.get("actor") or ""
        if not actor:
            found = USER_IN_TEXT.search(message)
            actor = found.group(1) if found else "unknown"
        source_ip = pairs.get("ip") or pairs.get("source_ip") or ""
        if not source_ip:
            found_ip = IP_IN_TEXT.search(message)
            source_ip = found_ip.group(0) if found_ip else ""
        stamp_text = (
            f"{match.group('month')} {int(match.group('day')):02d} "
            f"{match.group('clock')}"
        )
        try:
            stamp = parse_timestamp(stamp_text, default_year=year)
            event = Event(
                timestamp=stamp,
                actor=clean_text(actor, 256),
                action=action,
                outcome=outcome,
                source_ip=clean_text(source_ip, 64),
                country=clean_text(pairs.get("country", ""), 8),
                resource=clean_text(pairs.get("resource", ""), 1024),
                bytes_out=clean_int(pairs.get("bytes_out")),
                bytes_in=clean_int(pairs.get("bytes_in")),
                message=clean_text(message, 2048),
                raw={
                    "host": match.group("host"),
                    "program": match.group("program"),
                    "pid": match.group("pid") or "",
                },
                source_line=number,
            )
            result.events.append(event)
        except (ParseError, ValidationError, ValueError) as exc:
            if strict:
                raise
            result.lines_skipped += 1
            result.warnings.append(f"line {number}: {exc}")
    return result


def parse_text(
    text: str, hint: str = "", strict: bool = False
) -> IngestResult:
    check_size(text)
    if not text.strip():
        return IngestResult(format_detected="empty", warnings=["input was empty"])
    detected = detect_format(text, hint)
    if detected == "json":
        result = parse_json_text(text, strict=strict)
    elif detected == "jsonl":
        result = parse_json_lines(text, strict=strict)
    elif detected == "csv":
        result = parse_csv_text(text, strict=strict)
    elif detected == "syslog":
        result = parse_syslog_text(text, strict=strict)
    else:
        result = parse_syslog_text(text, strict=False)
        result.format_detected = "text"
        if not result.events:
            result.warnings.append(
                "no events recognised; expected JSON, CSV or syslog style lines"
            )
    if len(result.events) > MAX_EVENTS:
        raise InputTooLargeError("event count", len(result.events), MAX_EVENTS)
    result.events.sort(key=lambda event: (event.timestamp, event.source_line))
    return result


def read_log_file(path: str | Path, hint: str = "", strict: bool = False) -> IngestResult:
    file_path = Path(path)
    if not file_path.is_file():
        raise ParseError(f"log file not found: {file_path}")
    size = file_path.stat().st_size
    if size > MAX_INPUT_BYTES:
        raise InputTooLargeError("log file", size, MAX_INPUT_BYTES)
    suffix = file_path.suffix.lower().lstrip(".")
    if not hint and suffix in {"json", "jsonl", "csv", "log", "txt"}:
        hint = "syslog" if suffix in {"log", "txt"} else suffix
    text = file_path.read_text(encoding="utf-8", errors="replace")
    return parse_text(text, hint=hint, strict=strict)


def dedupe_events(events: Iterable[Event]) -> tuple[list[Event], int]:
    seen: set[str] = set()
    kept: list[Event] = []
    removed = 0
    for event in events:
        key = event.event_id
        if key in seen:
            removed += 1
            continue
        seen.add(key)
        kept.append(event)
    return kept, removed
