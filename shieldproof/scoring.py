"""Incident grouping, scoring explanation and timeline building."""

from __future__ import annotations

from collections import defaultdict
from datetime import timedelta
from typing import Any, Iterable

from .models import Event, Finding, Incident, isoformat


def group_incidents(
    findings: Iterable[Finding], gap_hours: int = 24
) -> list[Incident]:
    """Group findings by actor, splitting clusters separated by a long gap."""
    if gap_hours < 1 or gap_hours > 24 * 30:
        raise ValueError("gap_hours must be between 1 and 720")
    by_actor: dict[str, list[Finding]] = defaultdict(list)
    for finding in findings:
        by_actor[finding.actor].append(finding)
    incidents: list[Incident] = []
    gap = timedelta(hours=gap_hours)
    for actor, actor_findings in by_actor.items():
        ordered = sorted(actor_findings, key=lambda item: item.first_seen)
        current: list[Finding] = []
        cluster_end = None
        for finding in ordered:
            if (
                current
                and cluster_end is not None
                and finding.first_seen - cluster_end > gap
            ):
                incidents.append(Incident(actor=actor, findings=current))
                current = []
            current.append(finding)
            if cluster_end is None or finding.last_seen > cluster_end:
                cluster_end = finding.last_seen
        if current:
            incidents.append(Incident(actor=actor, findings=current))
    incidents.sort(key=lambda item: (-item.score, item.actor))
    return incidents


def explain_incident_score(incident: Incident) -> dict[str, Any]:
    """Show the arithmetic behind an incident score for audit review."""
    if not incident.findings:
        return {"score": 0, "parts": [], "note": "no findings"}
    scores = sorted(
        ((item.rule_id, item.score) for item in incident.findings),
        key=lambda pair: pair[1],
        reverse=True,
    )
    parts: list[dict[str, Any]] = [
        {"label": f"strongest finding {scores[0][0]}", "points": scores[0][1]}
    ]
    for rule_id, score in scores[1:]:
        parts.append(
            {"label": f"supporting finding {rule_id}", "points": score // 4}
        )
    distinct = len({item.rule_id for item in incident.findings})
    if distinct > 1:
        parts.append(
            {
                "label": "distinct rule corroboration",
                "points": 5 * (distinct - 1),
            }
        )
    raw_total = sum(part["points"] for part in parts)
    return {
        "score": min(100, raw_total),
        "raw_total": raw_total,
        "capped_at_100": raw_total > 100,
        "parts": parts,
    }


def risk_band(score: int) -> str:
    if score >= 80:
        return "critical"
    if score >= 60:
        return "high"
    if score >= 35:
        return "medium"
    if score >= 15:
        return "low"
    return "minimal"


def build_timeline(
    events: Iterable[Event],
    findings: Iterable[Finding] = (),
    limit: int = 500,
) -> list[dict[str, Any]]:
    """Merge events and findings into one chronological evidence timeline."""
    if limit < 1 or limit > 10000:
        raise ValueError("limit must be between 1 and 10000")
    entries: list[dict[str, Any]] = []
    for event in events:
        entries.append(
            {
                "timestamp": isoformat(event.timestamp),
                "kind": "event",
                "actor": event.actor,
                "label": f"{event.action} {event.outcome}",
                "detail": event.resource or event.message,
                "event_id": event.event_id,
                "source_ip": event.source_ip,
                "country": event.country,
            }
        )
    for finding in findings:
        entries.append(
            {
                "timestamp": isoformat(finding.first_seen),
                "kind": "finding",
                "actor": finding.actor,
                "label": finding.title,
                "detail": finding.summary,
                "finding_id": finding.finding_id,
                "rule_id": finding.rule_id,
                "severity": finding.severity.label,
                "score": finding.score,
            }
        )
    entries.sort(key=lambda item: (str(item["timestamp"]), item["kind"]))
    return entries[:limit]


def actor_profiles(
    events: Iterable[Event], findings: Iterable[Finding] = ()
) -> list[dict[str, Any]]:
    """Summarise each actor with counts an analyst can sanity check."""
    grouped: dict[str, list[Event]] = defaultdict(list)
    for event in events:
        grouped[event.actor].append(event)
    finding_counts: dict[str, int] = defaultdict(int)
    for finding in findings:
        finding_counts[finding.actor] += 1
    profiles: list[dict[str, Any]] = []
    for actor, actor_events in grouped.items():
        ordered = sorted(actor_events, key=lambda item: item.timestamp)
        profiles.append(
            {
                "actor": actor,
                "event_count": len(ordered),
                "first_seen": isoformat(ordered[0].timestamp),
                "last_seen": isoformat(ordered[-1].timestamp),
                "login_failures": sum(
                    1 for item in ordered if item.is_login and item.is_failure
                ),
                "login_successes": sum(
                    1 for item in ordered if item.is_login and item.is_success
                ),
                "exports": sum(1 for item in ordered if item.is_export),
                "bytes_out": sum(item.bytes_out for item in ordered),
                "countries": sorted(
                    {item.country for item in ordered if item.country}
                ),
                "source_ips": sorted(
                    {item.source_ip for item in ordered if item.source_ip}
                )[:20],
                "finding_count": finding_counts.get(actor, 0),
            }
        )
    profiles.sort(key=lambda item: (-item["finding_count"], -item["event_count"]))
    return profiles


def hourly_heatmap(events: Iterable[Event]) -> dict[str, int]:
    """Count events per UTC hour to expose unusual working patterns."""
    counts = {f"{hour:02d}": 0 for hour in range(24)}
    for event in events:
        counts[f"{event.timestamp.hour:02d}"] += 1
    return counts


def outcome_counts(events: Iterable[Event]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for event in events:
        counts[event.outcome] = counts.get(event.outcome, 0) + 1
    return dict(sorted(counts.items()))


def action_counts(events: Iterable[Event]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for event in events:
        counts[event.action] = counts.get(event.action, 0) + 1
    return dict(sorted(counts.items(), key=lambda pair: (-pair[1], pair[0])))
