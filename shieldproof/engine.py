"""The analysis pipeline that joins ingestion, rules and incidents."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

from .ingest import dedupe_events, parse_text, read_log_file
from .models import AnalysisResult, Event
from .rules import RuleConfig, run_rules
from .scoring import group_incidents


def analyse_events(
    events: Iterable[Event],
    config: RuleConfig | None = None,
    source_label: str = "local input",
    warnings: Iterable[str] = (),
    dedupe: bool = True,
    enabled_rules: Iterable[str] | None = None,
) -> AnalysisResult:
    ordered = sorted(events, key=lambda item: (item.timestamp, item.source_line))
    warning_list = list(warnings)
    if dedupe:
        ordered, removed = dedupe_events(ordered)
        if removed:
            warning_list.append(f"removed {removed} exact duplicate events")
    findings = run_rules(ordered, config=config, enabled=enabled_rules)
    incidents = group_incidents(findings)
    return AnalysisResult(
        events=tuple(ordered),
        findings=tuple(findings),
        incidents=tuple(incidents),
        generated_at=datetime.now(timezone.utc),
        source_label=source_label,
        warnings=tuple(warning_list),
    )


def analyse_text(
    text: str,
    hint: str = "",
    config: RuleConfig | None = None,
    source_label: str = "pasted log text",
    strict: bool = False,
) -> AnalysisResult:
    ingested = parse_text(text, hint=hint, strict=strict)
    warnings = list(ingested.warnings)
    warnings.append(f"detected input format: {ingested.format_detected}")
    return analyse_events(
        ingested.events,
        config=config,
        source_label=source_label,
        warnings=warnings,
    )


def analyse_file(
    path: str | Path,
    config: RuleConfig | None = None,
    strict: bool = False,
) -> AnalysisResult:
    ingested = read_log_file(path, strict=strict)
    warnings = list(ingested.warnings)
    warnings.append(f"detected input format: {ingested.format_detected}")
    return analyse_events(
        ingested.events,
        config=config,
        source_label=Path(path).name,
        warnings=warnings,
    )
