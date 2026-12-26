"""Detection rules for normalised security events.

Each rule is a pure function over sorted events. Rules return findings
with evidence counts and event identifiers so an analyst can reproduce
every alert from the source log. Thresholds live in one configuration
object with validation, so tuning is explicit and testable.

Rules implemented:

* brute force: repeated login failures inside a short window
* credential stuffing shape: many actors failing from one address
* impossible travel simplified: two successful logins in different
  countries closer together than a plausible travel gap
* privilege escalation: role grants and elevation, stronger when the
  actor had recent failures or acts outside business hours
* data exfiltration volume: export bytes above a threshold, stronger
  when the volume is far above the actor baseline
* dormant account: activity after a long silence for that actor
* off hours sensitive action: exports and privilege changes at night
* failure then success: a success immediately after a failure burst
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta
from statistics import median
from typing import Callable, Iterable

from .errors import ConfigurationError
from .ingest import ip_scope
from .models import Event, Finding, Severity, isoformat


@dataclass(frozen=True)
class RuleConfig:
    brute_force_count: int = 5
    brute_force_window_minutes: int = 10
    stuffing_actor_count: int = 8
    stuffing_window_minutes: int = 15
    travel_min_gap_minutes: int = 240
    exfiltration_bytes: int = 50 * 1024 * 1024
    exfiltration_baseline_multiple: float = 5.0
    dormant_days: int = 45
    off_hours_start: int = 0
    off_hours_end: int = 5
    failure_success_window_minutes: int = 30

    def validate(self) -> "RuleConfig":
        checks = (
            ("brute_force_count", self.brute_force_count, 2, 1000),
            ("brute_force_window_minutes", self.brute_force_window_minutes, 1, 1440),
            ("stuffing_actor_count", self.stuffing_actor_count, 2, 10000),
            ("stuffing_window_minutes", self.stuffing_window_minutes, 1, 1440),
            ("travel_min_gap_minutes", self.travel_min_gap_minutes, 1, 10080),
            ("exfiltration_bytes", self.exfiltration_bytes, 1, 10**15),
            ("dormant_days", self.dormant_days, 1, 3650),
            ("off_hours_start", self.off_hours_start, 0, 23),
            ("off_hours_end", self.off_hours_end, 0, 23),
            (
                "failure_success_window_minutes",
                self.failure_success_window_minutes,
                1,
                1440,
            ),
        )
        for name, value, low, high in checks:
            if not isinstance(value, int) or isinstance(value, bool):
                raise ConfigurationError(f"{name} must be an integer")
            if value < low or value > high:
                raise ConfigurationError(
                    f"{name} must be between {low} and {high}"
                )
        if self.exfiltration_baseline_multiple <= 1.0:
            raise ConfigurationError(
                "exfiltration_baseline_multiple must exceed 1.0"
            )
        return self

    def to_dict(self) -> dict[str, object]:
        return {
            "brute_force_count": self.brute_force_count,
            "brute_force_window_minutes": self.brute_force_window_minutes,
            "stuffing_actor_count": self.stuffing_actor_count,
            "stuffing_window_minutes": self.stuffing_window_minutes,
            "travel_min_gap_minutes": self.travel_min_gap_minutes,
            "exfiltration_bytes": self.exfiltration_bytes,
            "exfiltration_baseline_multiple": self.exfiltration_baseline_multiple,
            "dormant_days": self.dormant_days,
            "off_hours_start": self.off_hours_start,
            "off_hours_end": self.off_hours_end,
            "failure_success_window_minutes": self.failure_success_window_minutes,
        }

    @classmethod
    def from_dict(cls, data: dict[str, object]) -> "RuleConfig":
        allowed = set(cls().to_dict())
        unknown = sorted(set(data) - allowed)
        if unknown:
            raise ConfigurationError(
                "unknown rule settings: " + ", ".join(unknown)
            )
        return cls(**data).validate()  # type: ignore[arg-type]


def sorted_events(events: Iterable[Event]) -> list[Event]:
    return sorted(events, key=lambda item: (item.timestamp, item.source_line))


def group_by_actor(events: Iterable[Event]) -> dict[str, list[Event]]:
    grouped: dict[str, list[Event]] = defaultdict(list)
    for event in sorted_events(events):
        grouped[event.actor].append(event)
    return dict(grouped)


def group_by_ip(events: Iterable[Event]) -> dict[str, list[Event]]:
    grouped: dict[str, list[Event]] = defaultdict(list)
    for event in sorted_events(events):
        if event.source_ip:
            grouped[event.source_ip].append(event)
    return dict(grouped)


def sliding_windows(
    events: list[Event], window: timedelta
) -> list[list[Event]]:
    """Return greedy maximal bursts that each fit inside the window.

    Bursts do not overlap. Each burst starts at the earliest event not
    already claimed by a prior burst and extends as far as the window
    allows, which keeps one incident from being reported many times.
    """
    bursts: list[list[Event]] = []
    start = 0
    while start < len(events):
        end = start
        while (
            end + 1 < len(events)
            and events[end + 1].timestamp - events[start].timestamp <= window
        ):
            end += 1
        bursts.append(events[start : end + 1])
        start = end + 1
    return bursts


def is_off_hours(moment: datetime, config: RuleConfig) -> bool:
    hour = moment.hour
    start = config.off_hours_start
    end = config.off_hours_end
    if start == end:
        return False
    if start < end:
        return start <= hour < end
    return hour >= start or hour < end


def human_bytes(value: int) -> str:
    units = ("bytes", "KiB", "MiB", "GiB", "TiB")
    amount = float(value)
    index = 0
    while amount >= 1024 and index < len(units) - 1:
        amount /= 1024
        index += 1
    if index == 0:
        return f"{value} bytes"
    return f"{amount:.1f} {units[index]}"


def rule_brute_force(
    events: list[Event], config: RuleConfig
) -> list[Finding]:
    findings: list[Finding] = []
    window = timedelta(minutes=config.brute_force_window_minutes)
    for actor, actor_events in group_by_actor(events).items():
        failures = [
            event
            for event in actor_events
            if event.is_login and event.is_failure
        ]
        for burst in sliding_windows(failures, window):
            if len(burst) < config.brute_force_count:
                continue
            addresses = sorted({event.source_ip for event in burst if event.source_ip})
            severity = Severity.HIGH
            if len(burst) >= config.brute_force_count * 3:
                severity = Severity.CRITICAL
            elif len(burst) >= config.brute_force_count * 2:
                severity = Severity.HIGH
            findings.append(
                Finding(
                    rule_id="brute_force",
                    title="Repeated login failures",
                    severity=severity,
                    actor=actor,
                    summary=(
                        f"{actor} had {len(burst)} failed logins within "
                        f"{config.brute_force_window_minutes} minutes."
                    ),
                    first_seen=burst[0].timestamp,
                    last_seen=burst[-1].timestamp,
                    event_ids=tuple(event.event_id for event in burst),
                    evidence={
                        "failure_count": len(burst),
                        "window_minutes": config.brute_force_window_minutes,
                        "source_ips": addresses,
                        "source_ip_scopes": sorted(
                            {ip_scope(address) for address in addresses}
                        ),
                    },
                    recommendation=(
                        "Confirm whether the account owner recognises this "
                        "activity, then enforce lockout and strong factors."
                    ),
                )
            )
    return findings


def rule_credential_stuffing_shape(
    events: list[Event], config: RuleConfig
) -> list[Finding]:
    findings: list[Finding] = []
    window = timedelta(minutes=config.stuffing_window_minutes)
    for address, ip_events in group_by_ip(events).items():
        failures = [
            event for event in ip_events if event.is_login and event.is_failure
        ]
        for burst in sliding_windows(failures, window):
            actors = sorted({event.actor for event in burst})
            if len(actors) < config.stuffing_actor_count:
                continue
            findings.append(
                Finding(
                    rule_id="credential_stuffing_shape",
                    title="Many accounts failing from one address",
                    severity=Severity.HIGH,
                    actor="multiple accounts",
                    summary=(
                        f"{len(actors)} distinct accounts failed to log in "
                        f"from {address} within "
                        f"{config.stuffing_window_minutes} minutes."
                    ),
                    first_seen=burst[0].timestamp,
                    last_seen=burst[-1].timestamp,
                    event_ids=tuple(event.event_id for event in burst),
                    evidence={
                        "source_ip": address,
                        "source_ip_scope": ip_scope(address),
                        "distinct_actors": len(actors),
                        "actors_sample": actors[:20],
                        "failure_count": len(burst),
                    },
                    recommendation=(
                        "Rate limit the source, require strong factors and "
                        "check whether any targeted account later succeeded."
                    ),
                )
            )
    return findings


def rule_impossible_travel(
    events: list[Event], config: RuleConfig
) -> list[Finding]:
    """Simplified travel check using country changes and time gaps.

    This rule does not claim geographic precision. It flags successful
    logins in two different countries closer together than a configured
    plausible gap, which is a triage signal for human review.
    """
    findings: list[Finding] = []
    minimum_gap = timedelta(minutes=config.travel_min_gap_minutes)
    for actor, actor_events in group_by_actor(events).items():
        logins = [
            event
            for event in actor_events
            if event.is_login and event.is_success and event.country
        ]
        for previous, current in zip(logins, logins[1:]):
            if previous.country == current.country:
                continue
            gap = current.timestamp - previous.timestamp
            if gap < timedelta(0) or gap >= minimum_gap:
                continue
            gap_minutes = int(gap.total_seconds() // 60)
            severity = Severity.HIGH if gap_minutes < 60 else Severity.MEDIUM
            findings.append(
                Finding(
                    rule_id="impossible_travel",
                    title="Successful logins in two countries too close together",
                    severity=severity,
                    actor=actor,
                    summary=(
                        f"{actor} logged in from {previous.country} and then "
                        f"{current.country} only {gap_minutes} minutes later."
                    ),
                    first_seen=previous.timestamp,
                    last_seen=current.timestamp,
                    event_ids=(previous.event_id, current.event_id),
                    evidence={
                        "from_country": previous.country,
                        "to_country": current.country,
                        "gap_minutes": gap_minutes,
                        "minimum_plausible_gap_minutes": (
                            config.travel_min_gap_minutes
                        ),
                        "from_ip": previous.source_ip,
                        "to_ip": current.source_ip,
                        "method": "country change with time gap, simplified",
                    },
                    recommendation=(
                        "Ask the account owner to confirm travel and review "
                        "active sessions before closing this finding."
                    ),
                )
            )
    return findings


def rule_privilege_escalation(
    events: list[Event], config: RuleConfig
) -> list[Finding]:
    findings: list[Finding] = []
    grouped = group_by_actor(events)
    for actor, actor_events in grouped.items():
        failures = [
            event for event in actor_events if event.is_login and event.is_failure
        ]
        for event in actor_events:
            if not event.is_privilege_change:
                continue
            recent_failures = [
                failure
                for failure in failures
                if timedelta(0)
                <= event.timestamp - failure.timestamp
                <= timedelta(hours=1)
            ]
            severity = Severity.MEDIUM
            reasons: list[str] = []
            if event.privilege_level >= 3:
                severity = severity.raised()
                reasons.append("high privilege level granted")
            if recent_failures:
                severity = severity.raised()
                reasons.append("recent login failures before the grant")
            if is_off_hours(event.timestamp, config):
                severity = severity.raised()
                reasons.append("grant happened in off hours")
            if event.outcome == "failure":
                severity = Severity.LOW
                reasons.append("grant attempt failed")
            findings.append(
                Finding(
                    rule_id="privilege_escalation",
                    title="Privilege change recorded",
                    severity=severity,
                    actor=actor,
                    summary=(
                        f"{actor} recorded {event.action} on "
                        f"{event.resource or 'an unnamed resource'} with "
                        f"outcome {event.outcome}."
                    ),
                    first_seen=event.timestamp,
                    last_seen=event.timestamp,
                    event_ids=tuple(
                        [item.event_id for item in recent_failures]
                        + [event.event_id]
                    ),
                    evidence={
                        "action": event.action,
                        "resource": event.resource,
                        "privilege_level": event.privilege_level,
                        "recent_failure_count": len(recent_failures),
                        "off_hours": is_off_hours(event.timestamp, config),
                        "reasons": reasons,
                    },
                    recommendation=(
                        "Match the grant to an approved change record and "
                        "confirm the new privilege is still required."
                    ),
                )
            )
    return findings


def actor_export_baseline(events: list[Event]) -> int:
    volumes = [
        event.bytes_out for event in events if event.is_export and event.bytes_out
    ]
    if len(volumes) < 3:
        return 0
    return int(median(volumes))


def rule_data_exfiltration(
    events: list[Event], config: RuleConfig
) -> list[Finding]:
    findings: list[Finding] = []
    for actor, actor_events in group_by_actor(events).items():
        baseline = actor_export_baseline(actor_events)
        exports = [event for event in actor_events if event.is_export]
        for event in exports:
            over_threshold = event.bytes_out >= config.exfiltration_bytes
            over_baseline = bool(
                baseline
                and event.bytes_out
                >= baseline * config.exfiltration_baseline_multiple
                and event.bytes_out >= 1024 * 1024
            )
            if not over_threshold and not over_baseline:
                continue
            severity = Severity.HIGH
            if event.bytes_out >= config.exfiltration_bytes * 4:
                severity = Severity.CRITICAL
            elif over_baseline and not over_threshold:
                severity = Severity.MEDIUM
            if is_off_hours(event.timestamp, config):
                severity = severity.raised()
            findings.append(
                Finding(
                    rule_id="data_exfiltration_volume",
                    title="Large data export volume",
                    severity=severity,
                    actor=actor,
                    summary=(
                        f"{actor} exported {human_bytes(event.bytes_out)} "
                        f"from {event.resource or 'an unnamed resource'}."
                    ),
                    first_seen=event.timestamp,
                    last_seen=event.timestamp,
                    event_ids=(event.event_id,),
                    evidence={
                        "bytes_out": event.bytes_out,
                        "human_bytes_out": human_bytes(event.bytes_out),
                        "threshold_bytes": config.exfiltration_bytes,
                        "actor_baseline_bytes": baseline,
                        "over_threshold": over_threshold,
                        "over_baseline": over_baseline,
                        "resource": event.resource,
                        "off_hours": is_off_hours(event.timestamp, config),
                    },
                    recommendation=(
                        "Confirm the business reason, the destination and "
                        "whether the exported data was approved for release."
                    ),
                )
            )
    return findings


def rule_dormant_account(
    events: list[Event], config: RuleConfig
) -> list[Finding]:
    findings: list[Finding] = []
    silence = timedelta(days=config.dormant_days)
    for actor, actor_events in group_by_actor(events).items():
        for previous, current in zip(actor_events, actor_events[1:]):
            gap = current.timestamp - previous.timestamp
            if gap < silence:
                continue
            sensitive = current.is_privilege_change or current.is_export
            severity = Severity.HIGH if sensitive else Severity.MEDIUM
            if current.is_login and current.is_failure:
                severity = Severity.LOW
            findings.append(
                Finding(
                    rule_id="dormant_account",
                    title="Dormant account became active",
                    severity=severity,
                    actor=actor,
                    summary=(
                        f"{actor} was silent for {gap.days} days and then "
                        f"recorded {current.action}."
                    ),
                    first_seen=previous.timestamp,
                    last_seen=current.timestamp,
                    event_ids=(previous.event_id, current.event_id),
                    evidence={
                        "silent_days": gap.days,
                        "dormant_threshold_days": config.dormant_days,
                        "previous_action": previous.action,
                        "returning_action": current.action,
                        "returning_outcome": current.outcome,
                        "previous_seen": isoformat(previous.timestamp),
                    },
                    recommendation=(
                        "Confirm the owner still needs the account and "
                        "rotate credentials if ownership is unclear."
                    ),
                )
            )
    return findings


def rule_off_hours_sensitive(
    events: list[Event], config: RuleConfig
) -> list[Finding]:
    findings: list[Finding] = []
    for event in sorted_events(events):
        sensitive = event.is_export or event.is_privilege_change
        if not sensitive or not event.is_success:
            continue
        if not is_off_hours(event.timestamp, config):
            continue
        findings.append(
            Finding(
                rule_id="off_hours_sensitive_action",
                title="Sensitive action in off hours",
                severity=Severity.MEDIUM,
                actor=event.actor,
                summary=(
                    f"{event.actor} recorded {event.action} at "
                    f"{event.timestamp.strftime('%H:%M')} UTC."
                ),
                first_seen=event.timestamp,
                last_seen=event.timestamp,
                event_ids=(event.event_id,),
                evidence={
                    "action": event.action,
                    "hour_utc": event.timestamp.hour,
                    "off_hours_window_utc": [
                        config.off_hours_start,
                        config.off_hours_end,
                    ],
                    "resource": event.resource,
                },
                recommendation=(
                    "Check whether the timing matches an approved work "
                    "pattern for this account and timezone."
                ),
            )
        )
    return findings


def rule_failure_then_success(
    events: list[Event], config: RuleConfig
) -> list[Finding]:
    findings: list[Finding] = []
    window = timedelta(minutes=config.failure_success_window_minutes)
    for actor, actor_events in group_by_actor(events).items():
        failures = [
            event for event in actor_events if event.is_login and event.is_failure
        ]
        successes = [
            event for event in actor_events if event.is_login and event.is_success
        ]
        for success in successes:
            prior = [
                failure
                for failure in failures
                if timedelta(0) < success.timestamp - failure.timestamp <= window
            ]
            if len(prior) < max(3, config.brute_force_count - 1):
                continue
            new_address = bool(
                success.source_ip
                and prior
                and success.source_ip
                not in {failure.source_ip for failure in prior}
            )
            severity = Severity.CRITICAL if new_address else Severity.HIGH
            findings.append(
                Finding(
                    rule_id="failure_then_success",
                    title="Login success after a failure burst",
                    severity=severity,
                    actor=actor,
                    summary=(
                        f"{actor} succeeded after {len(prior)} failures "
                        f"within {config.failure_success_window_minutes} "
                        "minutes."
                    ),
                    first_seen=prior[0].timestamp,
                    last_seen=success.timestamp,
                    event_ids=tuple(
                        [item.event_id for item in prior] + [success.event_id]
                    ),
                    evidence={
                        "failure_count": len(prior),
                        "success_ip": success.source_ip,
                        "failure_ips": sorted(
                            {item.source_ip for item in prior if item.source_ip}
                        ),
                        "success_from_new_address": new_address,
                        "success_country": success.country,
                    },
                    recommendation=(
                        "Treat the session as suspect until the owner "
                        "confirms it, and review actions taken in it."
                    ),
                )
            )
    return findings


RULES: tuple[tuple[str, Callable[[list[Event], RuleConfig], list[Finding]]], ...] = (
    ("brute_force", rule_brute_force),
    ("credential_stuffing_shape", rule_credential_stuffing_shape),
    ("impossible_travel", rule_impossible_travel),
    ("privilege_escalation", rule_privilege_escalation),
    ("data_exfiltration_volume", rule_data_exfiltration),
    ("dormant_account", rule_dormant_account),
    ("off_hours_sensitive_action", rule_off_hours_sensitive),
    ("failure_then_success", rule_failure_then_success),
)


def run_rules(
    events: Iterable[Event],
    config: RuleConfig | None = None,
    enabled: Iterable[str] | None = None,
) -> list[Finding]:
    active_config = (config or RuleConfig()).validate()
    ordered = sorted_events(events)
    enabled_set = set(enabled) if enabled is not None else None
    if enabled_set is not None:
        known = {name for name, _ in RULES}
        unknown = sorted(enabled_set - known)
        if unknown:
            raise ConfigurationError("unknown rules: " + ", ".join(unknown))
    findings: list[Finding] = []
    for name, rule in RULES:
        if enabled_set is not None and name not in enabled_set:
            continue
        findings.extend(rule(ordered, active_config))
    findings.sort(
        key=lambda item: (
            -item.severity.value,
            -item.score,
            item.first_seen,
            item.rule_id,
            item.actor,
        )
    )
    return findings


def rule_catalogue() -> list[dict[str, str]]:
    return [
        {
            "rule_id": "brute_force",
            "title": "Repeated login failures",
            "description": "Login failures for one account inside a short window.",
        },
        {
            "rule_id": "credential_stuffing_shape",
            "title": "Many accounts failing from one address",
            "description": "Distinct accounts failing from one source address.",
        },
        {
            "rule_id": "impossible_travel",
            "title": "Successful logins in two countries too close together",
            "description": "Country change with a gap below a plausible travel time.",
        },
        {
            "rule_id": "privilege_escalation",
            "title": "Privilege change recorded",
            "description": "Role grants and elevation with context scoring.",
        },
        {
            "rule_id": "data_exfiltration_volume",
            "title": "Large data export volume",
            "description": "Export volume above a threshold or actor baseline.",
        },
        {
            "rule_id": "dormant_account",
            "title": "Dormant account became active",
            "description": "Activity after a long silence for the same account.",
        },
        {
            "rule_id": "off_hours_sensitive_action",
            "title": "Sensitive action in off hours",
            "description": "Exports and privilege changes during night hours UTC.",
        },
        {
            "rule_id": "failure_then_success",
            "title": "Login success after a failure burst",
            "description": "A success shortly after repeated failures.",
        },
    ]
