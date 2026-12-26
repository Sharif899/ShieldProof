"""Core data model for ShieldProof.

The model is deliberately small and explicit. An Event is one normalised
log record. A Finding is one detection with the evidence that produced it.
An Incident groups related findings for one actor. Every type can render
itself as plain JSON safe data so reports never leak internal objects.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from .errors import ValidationError


class Severity(Enum):
    """Ordered severity levels used across every detector."""

    INFO = 1
    LOW = 2
    MEDIUM = 3
    HIGH = 4
    CRITICAL = 5

    @property
    def label(self) -> str:
        return self.name.lower()

    @property
    def weight(self) -> int:
        return {1: 2, 2: 8, 3: 20, 4: 40, 5: 70}[self.value]

    @classmethod
    def from_label(cls, label: str) -> "Severity":
        key = str(label).strip().upper()
        if key not in cls.__members__:
            raise ValidationError(f"unknown severity label: {label!r}")
        return cls[key]

    def raised(self, steps: int = 1) -> "Severity":
        value = min(5, max(1, self.value + steps))
        return Severity(value)


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def ensure_aware(moment: datetime) -> datetime:
    """Return a timezone aware copy, treating naive values as UTC."""
    if moment.tzinfo is None:
        return moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc)


def isoformat(moment: datetime | None) -> str | None:
    if moment is None:
        return None
    return ensure_aware(moment).isoformat().replace("+00:00", "Z")


def stable_json(payload: Any) -> str:
    """Serialise data deterministically for hashing and comparison."""
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        default=str,
    )


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def fingerprint(payload: Any) -> str:
    return sha256_text(stable_json(payload))


@dataclass(frozen=True)
class Event:
    """One normalised security log record."""

    timestamp: datetime
    actor: str
    action: str
    outcome: str = "unknown"
    source_ip: str = ""
    country: str = ""
    resource: str = ""
    bytes_out: int = 0
    bytes_in: int = 0
    user_agent: str = ""
    session_id: str = ""
    privilege_level: int = 0
    message: str = ""
    raw: dict[str, Any] = field(default_factory=dict)
    source_line: int = 0

    def __post_init__(self) -> None:
        object.__setattr__(self, "timestamp", ensure_aware(self.timestamp))
        object.__setattr__(self, "actor", str(self.actor).strip() or "unknown")
        object.__setattr__(self, "action", str(self.action).strip().lower() or "unknown")
        outcome = str(self.outcome).strip().lower()
        if outcome in {"ok", "allowed", "pass", "passed", "granted"}:
            outcome = "success"
        if outcome in {"denied", "blocked", "reject", "rejected", "error"}:
            outcome = "failure"
        object.__setattr__(self, "outcome", outcome or "unknown")
        object.__setattr__(self, "country", str(self.country).strip().upper()[:2])
        for name in ("bytes_out", "bytes_in", "privilege_level"):
            value = getattr(self, name)
            if not isinstance(value, int) or isinstance(value, bool):
                raise ValidationError(f"{name} must be an integer")
            if value < 0:
                raise ValidationError(f"{name} must not be negative")

    @property
    def event_id(self) -> str:
        return fingerprint(self.to_dict(include_raw=False))[:16]

    @property
    def is_failure(self) -> bool:
        return self.outcome == "failure"

    @property
    def is_success(self) -> bool:
        return self.outcome == "success"

    @property
    def is_login(self) -> bool:
        return self.action in {
            "login",
            "logon",
            "sign_in",
            "signin",
            "auth",
            "authentication",
            "token_use",
        }

    @property
    def is_privilege_change(self) -> bool:
        return self.action in {
            "privilege_escalation",
            "role_grant",
            "role_change",
            "sudo",
            "admin_grant",
            "permission_grant",
            "elevate",
        }

    @property
    def is_export(self) -> bool:
        return self.action in {
            "export",
            "download",
            "data_export",
            "bulk_download",
            "copy",
            "transfer",
            "upload_external",
        }

    def to_dict(self, include_raw: bool = True) -> dict[str, Any]:
        data: dict[str, Any] = {
            "timestamp": isoformat(self.timestamp),
            "actor": self.actor,
            "action": self.action,
            "outcome": self.outcome,
            "source_ip": self.source_ip,
            "country": self.country,
            "resource": self.resource,
            "bytes_out": self.bytes_out,
            "bytes_in": self.bytes_in,
            "user_agent": self.user_agent,
            "session_id": self.session_id,
            "privilege_level": self.privilege_level,
            "message": self.message,
            "source_line": self.source_line,
        }
        if include_raw:
            data["raw"] = self.raw
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Event":
        from .ingest import parse_timestamp

        return cls(
            timestamp=parse_timestamp(data.get("timestamp")),
            actor=str(data.get("actor", "unknown")),
            action=str(data.get("action", "unknown")),
            outcome=str(data.get("outcome", "unknown")),
            source_ip=str(data.get("source_ip", "")),
            country=str(data.get("country", "")),
            resource=str(data.get("resource", "")),
            bytes_out=int(data.get("bytes_out", 0) or 0),
            bytes_in=int(data.get("bytes_in", 0) or 0),
            user_agent=str(data.get("user_agent", "")),
            session_id=str(data.get("session_id", "")),
            privilege_level=int(data.get("privilege_level", 0) or 0),
            message=str(data.get("message", "")),
            raw=dict(data.get("raw", {})),
            source_line=int(data.get("source_line", 0) or 0),
        )


@dataclass(frozen=True)
class Finding:
    """One detection produced by a rule, with its supporting evidence."""

    rule_id: str
    title: str
    severity: Severity
    actor: str
    summary: str
    first_seen: datetime
    last_seen: datetime
    event_ids: tuple[str, ...] = ()
    evidence: dict[str, Any] = field(default_factory=dict)
    recommendation: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "first_seen", ensure_aware(self.first_seen))
        object.__setattr__(self, "last_seen", ensure_aware(self.last_seen))
        if self.last_seen < self.first_seen:
            raise ValidationError("finding last_seen precedes first_seen")
        if not self.rule_id.strip():
            raise ValidationError("finding rule_id must not be empty")

    @property
    def finding_id(self) -> str:
        payload = {
            "rule": self.rule_id,
            "actor": self.actor,
            "first": isoformat(self.first_seen),
            "last": isoformat(self.last_seen),
            "events": list(self.event_ids),
        }
        return fingerprint(payload)[:16]

    @property
    def score(self) -> int:
        bonus = min(20, 2 * max(0, len(self.event_ids) - 1))
        return min(100, self.severity.weight + bonus)

    def to_dict(self) -> dict[str, Any]:
        return {
            "finding_id": self.finding_id,
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity.label,
            "score": self.score,
            "actor": self.actor,
            "summary": self.summary,
            "first_seen": isoformat(self.first_seen),
            "last_seen": isoformat(self.last_seen),
            "event_ids": list(self.event_ids),
            "evidence": self.evidence,
            "recommendation": self.recommendation,
        }


@dataclass
class Incident:
    """A group of findings that share an actor and a time neighbourhood."""

    actor: str
    findings: list[Finding] = field(default_factory=list)

    @property
    def first_seen(self) -> datetime | None:
        if not self.findings:
            return None
        return min(item.first_seen for item in self.findings)

    @property
    def last_seen(self) -> datetime | None:
        if not self.findings:
            return None
        return max(item.last_seen for item in self.findings)

    @property
    def severity(self) -> Severity:
        if not self.findings:
            return Severity.INFO
        return max(
            (item.severity for item in self.findings),
            key=lambda level: level.value,
        )

    @property
    def score(self) -> int:
        if not self.findings:
            return 0
        scores = sorted((item.score for item in self.findings), reverse=True)
        total = scores[0]
        for extra in scores[1:]:
            total += extra // 4
        distinct_rules = len({item.rule_id for item in self.findings})
        total += 5 * max(0, distinct_rules - 1)
        return min(100, total)

    @property
    def incident_id(self) -> str:
        payload = {
            "actor": self.actor,
            "findings": sorted(item.finding_id for item in self.findings),
        }
        return fingerprint(payload)[:16]

    def to_dict(self) -> dict[str, Any]:
        return {
            "incident_id": self.incident_id,
            "actor": self.actor,
            "severity": self.severity.label,
            "score": self.score,
            "first_seen": isoformat(self.first_seen),
            "last_seen": isoformat(self.last_seen),
            "finding_count": len(self.findings),
            "rule_ids": sorted({item.rule_id for item in self.findings}),
            "findings": [item.to_dict() for item in self.findings],
        }


@dataclass(frozen=True)
class AnalysisResult:
    """The complete output of one analysis run."""

    events: tuple[Event, ...]
    findings: tuple[Finding, ...]
    incidents: tuple[Incident, ...]
    generated_at: datetime
    source_label: str = "local input"
    warnings: tuple[str, ...] = ()

    @property
    def risk_score(self) -> int:
        if not self.incidents:
            return 0
        return max(item.score for item in self.incidents)

    @property
    def risk_band(self) -> str:
        score = self.risk_score
        if score >= 80:
            return "critical"
        if score >= 60:
            return "high"
        if score >= 35:
            return "medium"
        if score >= 15:
            return "low"
        return "minimal"

    def severity_counts(self) -> dict[str, int]:
        counts = {level.label: 0 for level in Severity}
        for finding in self.findings:
            counts[finding.severity.label] += 1
        return counts

    def rule_counts(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for finding in self.findings:
            counts[finding.rule_id] = counts.get(finding.rule_id, 0) + 1
        return dict(sorted(counts.items()))

    def actor_counts(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for event in self.events:
            counts[event.actor] = counts.get(event.actor, 0) + 1
        return dict(sorted(counts.items(), key=lambda pair: (-pair[1], pair[0])))

    def summary(self) -> dict[str, Any]:
        return {
            "source_label": self.source_label,
            "generated_at": isoformat(self.generated_at),
            "event_count": len(self.events),
            "finding_count": len(self.findings),
            "incident_count": len(self.incidents),
            "risk_score": self.risk_score,
            "risk_band": self.risk_band,
            "severity_counts": self.severity_counts(),
            "rule_counts": self.rule_counts(),
            "actor_counts": self.actor_counts(),
            "warnings": list(self.warnings),
        }

    def to_dict(self, include_events: bool = False) -> dict[str, Any]:
        data = self.summary()
        data["incidents"] = [item.to_dict() for item in self.incidents]
        data["findings"] = [item.to_dict() for item in self.findings]
        if include_events:
            data["events"] = [item.to_dict() for item in self.events]
        data["report_fingerprint"] = fingerprint(
            {
                "summary": self.summary(),
                "findings": [item.finding_id for item in self.findings],
            }
        )
        return data
