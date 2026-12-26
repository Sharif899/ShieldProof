"""Synthetic labelled demo data.

Every record here is invented for demonstration and testing. Names,
addresses and accounts are fictional. The demo plants one clear example
of each major detection so a reviewer can see the rules fire and then
read the evidence behind each finding.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from typing import Any

from .engine import analyse_events
from .models import AnalysisResult, Event

BASE = datetime(2026, 12, 20, 9, 0, tzinfo=timezone.utc)


def demo_events() -> list[Event]:
    events: list[Event] = []
    line = 0

    def add(
        minutes: int,
        actor: str,
        action: str,
        outcome: str,
        source_ip: str = "203.0.113.10",
        country: str = "NG",
        resource: str = "",
        bytes_out: int = 0,
        privilege_level: int = 0,
        message: str = "",
        days: int = 0,
    ) -> None:
        nonlocal line
        line += 1
        events.append(
            Event(
                timestamp=BASE + timedelta(days=days, minutes=minutes),
                actor=actor,
                action=action,
                outcome=outcome,
                source_ip=source_ip,
                country=country,
                resource=resource,
                bytes_out=bytes_out,
                privilege_level=privilege_level,
                message=message or "synthetic demo record",
                raw={"synthetic": True},
                source_line=line,
            )
        )

    # Normal working pattern for a fictional analyst.
    add(0, "amina.demo", "login", "success")
    add(30, "amina.demo", "export", "success", resource="weekly summary", bytes_out=2 * 1024 * 1024)
    add(90, "amina.demo", "export", "success", resource="weekly summary", bytes_out=3 * 1024 * 1024)
    add(150, "amina.demo", "export", "success", resource="weekly summary", bytes_out=2 * 1024 * 1024)

    # Brute force burst followed by a success from a new address.
    for index in range(7):
        add(
            200 + index,
            "bola.demo",
            "login",
            "failure",
            source_ip="198.51.100.23",
            country="NG",
        )
    add(
        212,
        "bola.demo",
        "login",
        "success",
        source_ip="198.51.100.99",
        country="NG",
    )

    # Impossible travel simplified: two countries minutes apart.
    add(300, "chidi.demo", "login", "success", country="NG")
    add(
        330,
        "chidi.demo",
        "login",
        "success",
        source_ip="192.0.2.44",
        country="GB",
    )

    # Privilege escalation in off hours after failures.
    add(60, "dara.demo", "login", "failure", source_ip="203.0.113.77")
    add(62, "dara.demo", "login", "failure", source_ip="203.0.113.77")
    night = BASE.replace(hour=2, minute=15) + timedelta(days=1)
    line += 1
    events.append(
        Event(
            timestamp=night,
            actor="dara.demo",
            action="role_grant",
            outcome="success",
            source_ip="203.0.113.77",
            country="NG",
            resource="billing admin role",
            privilege_level=4,
            message="synthetic demo record",
            raw={"synthetic": True},
            source_line=line,
        )
    )

    # Large export far above the actor baseline.
    add(
        420,
        "amina.demo",
        "export",
        "success",
        resource="customer archive",
        bytes_out=240 * 1024 * 1024,
    )

    # Dormant account returns with a sensitive action.
    add(10, "eze.demo", "login", "success", days=-90)
    add(
        500,
        "eze.demo",
        "export",
        "success",
        resource="payroll archive",
        bytes_out=80 * 1024 * 1024,
    )

    # Credential stuffing shape from one address across many accounts.
    for index in range(9):
        add(
            600 + index,
            f"target{index}.demo",
            "login",
            "failure",
            source_ip="198.51.100.200",
            country="NG",
        )

    events.sort(key=lambda item: item.timestamp)
    return events


def demo_jsonl() -> str:
    lines = []
    for event in demo_events():
        record: dict[str, Any] = {
            "timestamp": event.timestamp.isoformat().replace("+00:00", "Z"),
            "actor": event.actor,
            "action": event.action,
            "outcome": event.outcome,
            "source_ip": event.source_ip,
            "country": event.country,
            "resource": event.resource,
            "bytes_out": event.bytes_out,
            "privilege_level": event.privilege_level,
            "message": "synthetic demo record",
        }
        lines.append(json.dumps(record, sort_keys=True))
    return "\n".join(lines) + "\n"


def demo_csv() -> str:
    header = (
        "timestamp,actor,action,outcome,source_ip,country,resource,"
        "bytes_out,privilege_level"
    )
    rows = [header]
    for event in demo_events():
        rows.append(
            ",".join(
                [
                    event.timestamp.isoformat().replace("+00:00", "Z"),
                    event.actor,
                    event.action,
                    event.outcome,
                    event.source_ip,
                    event.country,
                    event.resource.replace(",", " "),
                    str(event.bytes_out),
                    str(event.privilege_level),
                ]
            )
        )
    return "\n".join(rows) + "\n"


def run_demo() -> AnalysisResult:
    return analyse_events(
        demo_events(), source_label="synthetic demo logs"
    )


def demo_summary() -> dict[str, Any]:
    result = run_demo()
    summary = result.summary()
    summary["synthetic"] = True
    summary["note"] = (
        "all demo accounts, addresses and records are fictional"
    )
    return summary
