"""Report export in JSON, CSV and light themed HTML.

Every value that reaches HTML passes through html.escape. The HTML
report is a single self contained file with a light theme, no scripts
and no external references, so it can be attached to a ticket safely.
"""

from __future__ import annotations

import csv
import html
import io
import json
from pathlib import Path
from typing import Any, Iterable

from .errors import ValidationError
from .models import AnalysisResult, Finding
from .scoring import actor_profiles, build_timeline, explain_incident_score
from .secrets import redact_text

REPORT_FORMATS = ("json", "csv", "html", "text")


def safe_text(value: Any, redact: bool = True) -> str:
    text = "" if value is None else str(value)
    if redact:
        text = redact_text(text)
    return text


def report_document(
    result: AnalysisResult, include_events: bool = False
) -> dict[str, Any]:
    document = result.to_dict(include_events=include_events)
    document["actor_profiles"] = actor_profiles(result.events, result.findings)
    document["timeline"] = build_timeline(result.events, result.findings)
    document["incident_score_explanations"] = {
        incident.incident_id: explain_incident_score(incident)
        for incident in result.incidents
    }
    document["method_note"] = (
        "Detections are deterministic rules over normalised events. "
        "Impossible travel uses country changes with a time gap and is "
        "a triage signal, not geographic proof."
    )
    return document


def render_json(result: AnalysisResult, include_events: bool = False) -> str:
    return json.dumps(
        report_document(result, include_events=include_events),
        indent=2,
        sort_keys=True,
    ) + "\n"


def findings_csv(findings: Iterable[Finding]) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(
        [
            "finding_id",
            "rule_id",
            "title",
            "severity",
            "score",
            "actor",
            "first_seen",
            "last_seen",
            "summary",
            "recommendation",
            "event_ids",
        ]
    )
    for finding in findings:
        data = finding.to_dict()
        writer.writerow(
            [
                data["finding_id"],
                data["rule_id"],
                safe_text(data["title"]),
                data["severity"],
                data["score"],
                safe_text(data["actor"]),
                data["first_seen"],
                data["last_seen"],
                safe_text(data["summary"]),
                safe_text(data["recommendation"]),
                " ".join(data["event_ids"]),
            ]
        )
    return buffer.getvalue()


def render_csv(result: AnalysisResult) -> str:
    return findings_csv(result.findings)


def render_text(result: AnalysisResult) -> str:
    summary = result.summary()
    lines = [
        "ShieldProof analysis",
        f"Source: {summary['source_label']}",
        f"Generated: {summary['generated_at']}",
        f"Events: {summary['event_count']}",
        f"Findings: {summary['finding_count']}",
        f"Incidents: {summary['incident_count']}",
        f"Risk: {summary['risk_score']} of 100 ({summary['risk_band']})",
        "",
    ]
    if result.warnings:
        lines.append("Warnings")
        for warning in result.warnings:
            lines.append(f"  {safe_text(warning)}")
        lines.append("")
    if not result.findings:
        lines.append("No findings. The rules found nothing to report.")
    for incident in result.incidents:
        lines.append(
            f"Incident {incident.incident_id} actor {safe_text(incident.actor)} "
            f"score {incident.score} severity {incident.severity.label}"
        )
        for finding in incident.findings:
            lines.append(
                f"  [{finding.severity.label}] {finding.title}: "
                f"{safe_text(finding.summary)}"
            )
            lines.append(f"    Action: {safe_text(finding.recommendation)}")
        lines.append("")
    lines.append(
        "Method note: impossible travel uses country changes with a time "
        "gap and is a triage signal, not geographic proof."
    )
    return "\n".join(lines) + "\n"


HTML_STYLE = """
:root { color-scheme: light; }
* { box-sizing: border-box; }
body { margin: 0; font-family: system-ui, sans-serif; background: #f4f8fc;
  color: #12263a; line-height: 1.55; }
main { max-width: 1080px; margin: 0 auto; padding: 32px 20px 56px; }
header { background: #ffffff; border: 1px solid #d7e6f2; border-radius: 18px;
  padding: 28px; box-shadow: 0 12px 32px rgba(18, 80, 140, 0.08); }
h1 { margin: 0 0 8px; font-size: 2rem; }
h2 { margin: 28px 0 12px; }
.lede { color: #405a70; margin: 0; }
.cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
  gap: 14px; margin: 20px 0; }
.card { background: #ffffff; border: 1px solid #d7e6f2; border-radius: 14px;
  padding: 16px; }
.card strong { display: block; font-size: 1.7rem; }
.card span { color: #5a7288; font-size: 0.9rem; }
.incident { background: #ffffff; border: 1px solid #d7e6f2;
  border-radius: 16px; padding: 20px; margin: 16px 0; }
.finding { border-top: 1px solid #e4eef6; padding: 14px 0; }
.finding:first-of-type { border-top: 0; }
.badge { display: inline-block; padding: 2px 10px; border-radius: 999px;
  font-size: 0.8rem; font-weight: 700; text-transform: uppercase; }
.critical { background: #fde3e3; color: #8c1d1d; }
.high { background: #ffe9d6; color: #8a4a00; }
.medium { background: #fff3bf; color: #7a5b00; }
.low { background: #e2f2e4; color: #1e5c2e; }
.info { background: #e3edf7; color: #234a6b; }
code { background: #eef5fb; padding: 1px 6px; border-radius: 6px; }
table { width: 100%; border-collapse: collapse; background: #ffffff; }
th, td { border: 1px solid #d7e6f2; padding: 8px 10px; text-align: left;
  vertical-align: top; }
th { background: #eaf3fb; }
footer { color: #5a7288; margin-top: 32px; font-size: 0.92rem; }
""".strip()


def esc(value: Any) -> str:
    return html.escape(safe_text(value), quote=True)


def render_html(result: AnalysisResult) -> str:
    summary = result.summary()
    cards = "".join(
        [
            f'<div class="card"><strong>{summary["event_count"]}</strong>'
            "<span>events analysed</span></div>",
            f'<div class="card"><strong>{summary["finding_count"]}</strong>'
            "<span>findings</span></div>",
            f'<div class="card"><strong>{summary["incident_count"]}</strong>'
            "<span>incidents</span></div>",
            f'<div class="card"><strong>{summary["risk_score"]}</strong>'
            f'<span>risk of 100, {esc(summary["risk_band"])}</span></div>',
        ]
    )
    incidents_html: list[str] = []
    if not result.incidents:
        incidents_html.append(
            '<section class="incident"><h2>No incidents</h2>'
            "<p>The rules found nothing to report in this input.</p></section>"
        )
    for incident in result.incidents:
        findings_html: list[str] = []
        for finding in incident.findings:
            evidence_items = "".join(
                f"<li><code>{esc(key)}</code>: {esc(value)}</li>"
                for key, value in sorted(finding.evidence.items())
            )
            findings_html.append(
                '<article class="finding">'
                f'<span class="badge {esc(finding.severity.label)}">'
                f"{esc(finding.severity.label)}</span> "
                f"<strong>{esc(finding.title)}</strong> "
                f"<code>{esc(finding.rule_id)}</code>"
                f"<p>{esc(finding.summary)}</p>"
                f"<p><strong>Action:</strong> {esc(finding.recommendation)}</p>"
                f"<ul>{evidence_items}</ul>"
                "</article>"
            )
        incidents_html.append(
            '<section class="incident">'
            f"<h2>Incident for {esc(incident.actor)}</h2>"
            f"<p>Score {incident.score} of 100. "
            f"Severity {esc(incident.severity.label)}. "
            f"Findings {len(incident.findings)}.</p>"
            + "".join(findings_html)
            + "</section>"
        )
    profiles = actor_profiles(result.events, result.findings)
    profile_rows = "".join(
        "<tr>"
        f"<td>{esc(profile['actor'])}</td>"
        f"<td>{profile['event_count']}</td>"
        f"<td>{profile['login_failures']}</td>"
        f"<td>{profile['login_successes']}</td>"
        f"<td>{profile['exports']}</td>"
        f"<td>{profile['finding_count']}</td>"
        "</tr>"
        for profile in profiles
    )
    warnings_html = ""
    if result.warnings:
        items = "".join(f"<li>{esc(warning)}</li>" for warning in result.warnings)
        warnings_html = f"<h2>Warnings</h2><ul>{items}</ul>"
    return (
        "<!DOCTYPE html>\n"
        '<html lang="en">\n<head>\n<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        "<title>ShieldProof analysis report</title>\n"
        f"<style>{HTML_STYLE}</style>\n</head>\n<body>\n<main>\n"
        "<header><h1>ShieldProof analysis report</h1>"
        f'<p class="lede">Source {esc(summary["source_label"])}. '
        f'Generated {esc(summary["generated_at"])}. '
        "Defensive evidence review over normalised log events.</p></header>\n"
        f'<section class="cards">{cards}</section>\n'
        f"{warnings_html}\n"
        + "\n".join(incidents_html)
        + "\n<h2>Actor summary</h2>\n<table><thead><tr>"
        "<th>Actor</th><th>Events</th><th>Login failures</th>"
        "<th>Login successes</th><th>Exports</th><th>Findings</th>"
        f"</tr></thead><tbody>{profile_rows}</tbody></table>\n"
        "<footer>Method note: impossible travel uses country changes "
        "with a time gap and is a triage signal, not geographic proof. "
        "Secret shaped values are redacted in this report.</footer>\n"
        "</main>\n</body>\n</html>\n"
    )


def render_report(result: AnalysisResult, format_name: str) -> str:
    kind = format_name.strip().lower()
    if kind == "json":
        return render_json(result)
    if kind == "csv":
        return render_csv(result)
    if kind == "html":
        return render_html(result)
    if kind == "text":
        return render_text(result)
    raise ValidationError(
        "report format must be one of: " + ", ".join(REPORT_FORMATS)
    )


def write_report(
    result: AnalysisResult, path: str | Path, format_name: str = ""
) -> Path:
    target = Path(path)
    kind = format_name.strip().lower()
    if not kind:
        suffix = target.suffix.lower().lstrip(".")
        kind = {"htm": "html", "txt": "text"}.get(suffix, suffix or "json")
    content = render_report(result, kind)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")
    return target
