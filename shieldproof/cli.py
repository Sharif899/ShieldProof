"""Command line interface for ShieldProof.

Commands:

* analyse: run detection rules over a log file or standard input
* demo: run the synthetic labelled demo and print measured results
* indicators: extract and defang indicators from a text file
* secrets: scan a file for credential shaped text with redaction
* redact: write a redacted copy of a text file
* password: check one password locally, read from a prompt or argument
* dependencies: check a manifest for offline supply chain hygiene
* media: hash and inspect image or video evidence files
* audit: create, append to and verify an audit chain file
* rules: list the detection catalogue

Exit codes: 0 success, 1 findings above the chosen threshold or a
failed verification, 2 usage or input error.
"""

from __future__ import annotations

import argparse
import getpass
import json
import sys
from pathlib import Path
from typing import Any, Sequence

from . import __version__
from .audit_chain import AuditChain
from .demo import demo_jsonl, run_demo
from .dependencies import analyse_manifest_file
from .engine import analyse_file, analyse_text
from .errors import ShieldProofError
from .ioc import defang_text, extract_indicators, summarise_indicators
from .media_integrity import annotation_batch_report, inspect_file
from .password_policy import PasswordPolicy, check_password
from .report import render_report, write_report
from .rules import RuleConfig, rule_catalogue
from .secrets import high_entropy_tokens, redact_text, scan_file, scan_text


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="shieldproof",
        description=(
            "Defensive security evidence platform. Analyse logs, verify "
            "media integrity and export reports that can be checked."
        ),
    )
    parser.add_argument(
        "--version", action="version", version=f"ShieldProof {__version__}"
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    analyse = subparsers.add_parser(
        "analyse", help="analyse a log file with the detection rules"
    )
    analyse.add_argument("path", nargs="?", default="-",
                         help="log file path, or dash for standard input")
    analyse.add_argument("--format", default="text",
                         choices=("text", "json", "csv", "html"))
    analyse.add_argument("--output", default="",
                         help="write the report to this file")
    analyse.add_argument("--input-format", default="",
                         choices=("", "json", "jsonl", "csv", "syslog"))
    analyse.add_argument("--strict", action="store_true",
                         help="fail on the first malformed record")
    analyse.add_argument("--fail-above", type=int, default=-1,
                         help="exit 1 when risk score exceeds this value")
    analyse.add_argument("--brute-force-count", type=int, default=5)
    analyse.add_argument("--exfiltration-mib", type=int, default=50)
    analyse.add_argument("--dormant-days", type=int, default=45)

    demo = subparsers.add_parser(
        "demo", help="run the synthetic labelled demo"
    )
    demo.add_argument("--format", default="text",
                      choices=("text", "json", "csv", "html"))
    demo.add_argument("--output", default="")
    demo.add_argument("--write-logs", default="",
                      help="write the synthetic demo logs to this file")

    indicators = subparsers.add_parser(
        "indicators", help="extract and defang indicators from text"
    )
    indicators.add_argument("path", nargs="?", default="-")
    indicators.add_argument("--format", default="text",
                            choices=("text", "json"))
    indicators.add_argument("--defang-file", default="",
                            help="also write a defanged copy to this file")

    secrets = subparsers.add_parser(
        "secrets", help="scan a file for credential shaped text"
    )
    secrets.add_argument("path", nargs="?", default="-")
    secrets.add_argument("--format", default="text",
                         choices=("text", "json"))
    secrets.add_argument("--entropy", action="store_true",
                         help="also flag long high entropy tokens")

    redact = subparsers.add_parser(
        "redact", help="write a redacted copy of a text file"
    )
    redact.add_argument("path")
    redact.add_argument("--output", required=True)

    password = subparsers.add_parser(
        "password", help="check one password locally"
    )
    password.add_argument("--value", default="",
                          help="password to check; prompt used when omitted")
    password.add_argument("--minimum-length", type=int, default=12)
    password.add_argument("--personal", action="append", default=[],
                          help="personal term that must not appear")
    password.add_argument("--format", default="text",
                          choices=("text", "json"))

    dependencies = subparsers.add_parser(
        "dependencies", help="check a dependency manifest offline"
    )
    dependencies.add_argument("path")
    dependencies.add_argument("--format", default="text",
                              choices=("text", "json"))

    media = subparsers.add_parser(
        "media", help="hash and inspect image or video evidence"
    )
    media.add_argument("paths", nargs="+")
    media.add_argument("--format", default="text", choices=("text", "json"))
    media.add_argument("--max-gap-hours", type=float, default=1.0)
    media.add_argument("--label", default="")

    audit = subparsers.add_parser(
        "audit", help="work with a tamper evident audit chain"
    )
    audit.add_argument("action", choices=("append", "verify", "summary"))
    audit.add_argument("path")
    audit.add_argument("--actor", default="")
    audit.add_argument("--audit-action", default="")
    audit.add_argument("--detail", default="")

    subparsers.add_parser("rules", help="list the detection catalogue")
    return parser


def read_input(path: str) -> str:
    if path == "-":
        return sys.stdin.read()
    file_path = Path(path)
    if not file_path.is_file():
        raise ShieldProofError(f"input file not found: {path}")
    return file_path.read_text(encoding="utf-8", errors="replace")


def emit(content: str, output: str = "") -> None:
    if output:
        target = Path(output)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
        print(f"wrote {target}")
    else:
        sys.stdout.write(content)
        if not content.endswith("\n"):
            sys.stdout.write("\n")


def emit_json(payload: Any, output: str = "") -> None:
    emit(json.dumps(payload, indent=2, sort_keys=True) + "\n", output)


def command_analyse(args: argparse.Namespace) -> int:
    config = RuleConfig(
        brute_force_count=args.brute_force_count,
        exfiltration_bytes=max(1, args.exfiltration_mib) * 1024 * 1024,
        dormant_days=args.dormant_days,
    ).validate()
    if args.path == "-":
        text = sys.stdin.read()
        result = analyse_text(
            text,
            hint=args.input_format,
            config=config,
            source_label="standard input",
            strict=args.strict,
        )
    else:
        result = analyse_file(args.path, config=config, strict=args.strict)
    if args.output:
        write_report(result, args.output, format_name=args.format)
        print(f"wrote {args.output}")
        print(
            f"events {len(result.events)} findings {len(result.findings)} "
            f"incidents {len(result.incidents)} risk {result.risk_score}"
        )
    else:
        emit(render_report(result, args.format))
    if args.fail_above >= 0 and result.risk_score > args.fail_above:
        return 1
    return 0


def command_demo(args: argparse.Namespace) -> int:
    if args.write_logs:
        emit(demo_jsonl(), args.write_logs)
    result = run_demo()
    if args.output:
        write_report(result, args.output, format_name=args.format)
        print(f"wrote {args.output}")
    else:
        emit(render_report(result, args.format))
    return 0


def command_indicators(args: argparse.Namespace) -> int:
    text = read_input(args.path)
    report = extract_indicators(text)
    if args.defang_file:
        emit(defang_text(text), args.defang_file)
    if args.format == "json":
        emit_json(report.to_dict())
    else:
        lines = summarise_indicators(report)
        emit("\n".join(lines) if lines else "no indicators found")
    return 0


def command_secrets(args: argparse.Namespace) -> int:
    if args.path == "-":
        text = sys.stdin.read()
        report = scan_text(text)
    else:
        text = read_input(args.path)
        report = scan_file(args.path)
    entropy = high_entropy_tokens(text) if args.entropy else []
    if args.format == "json":
        payload = report.to_dict()
        if args.entropy:
            payload["high_entropy_tokens"] = entropy
        emit_json(payload)
    else:
        if not report.findings:
            print("no credential shaped text found")
        for finding in report.findings:
            marker = "placeholder " if finding.likely_placeholder else ""
            print(
                f"line {finding.line_number} column {finding.column} "
                f"{marker}{finding.kind} severity {finding.severity} "
                f"preview {finding.preview}"
            )
        for token in entropy:
            print(
                f"line {token['line_number']} high entropy token "
                f"length {token['length']} preview {token['preview']}"
            )
        print("values are redacted and never leave this machine")
    return 1 if report.real_findings else 0


def command_redact(args: argparse.Namespace) -> int:
    text = read_input(args.path)
    emit(redact_text(text), args.output)
    return 0


def command_password(args: argparse.Namespace) -> int:
    value = args.value
    if not value:
        value = getpass.getpass("Password to check locally: ")
    policy = PasswordPolicy(minimum_length=args.minimum_length)
    report = check_password(
        value, policy=policy, personal_terms=args.personal
    )
    if args.format == "json":
        emit_json(report.to_dict())
    else:
        print(f"score {report.score} of 100 band {report.band}")
        print(f"length {report.length} entropy {report.entropy_bits:.1f} bits")
        for problem in report.problems:
            print(f"problem: {problem}")
        for suggestion in report.suggestions:
            print(f"suggestion: {suggestion}")
        print(
            "checked locally; this is not a breach database lookup"
        )
    return 0 if report.acceptable else 1


def command_dependencies(args: argparse.Namespace) -> int:
    report = analyse_manifest_file(args.path)
    if args.format == "json":
        emit_json(report.to_dict())
    else:
        print(
            f"manifest {report.manifest_kind} dependencies "
            f"{len(report.dependencies)} pinned "
            f"{sum(1 for item in report.dependencies if item.pinned)} "
            f"risk {report.risk_score} of 100"
        )
        for warning in report.warnings:
            print(f"warning: {warning}")
        for finding in report.findings:
            print(
                f"[{finding.severity}] {finding.name}: {finding.issue}. "
                f"{finding.detail}. Action: {finding.recommendation}."
            )
        print(
            "offline hygiene checks only; confirm advisories against a "
            "current vulnerability database"
        )
    return 1 if report.risk_score >= 50 else 0


def command_media(args: argparse.Namespace) -> int:
    records = [
        inspect_file(path, label=args.label) for path in args.paths
    ]
    report = annotation_batch_report(
        records, max_gap_seconds=int(args.max_gap_hours * 3600)
    )
    if args.format == "json":
        emit_json(report)
    else:
        print(f"items {report['item_count']} kinds {report['kinds']}")
        print(f"formats {report['formats']} total bytes {report['total_bytes']}")
        for record in records:
            print(
                f"{record.name} {record.kind} {record.format_name} "
                f"{record.size_bytes} bytes sha256 {record.sha256[:16]}..."
            )
            if record.metadata:
                print(f"  metadata {record.metadata}")
            for warning in record.warnings:
                print(f"  warning: {warning}")
        print(f"duplicate groups {report['duplicate_groups']}")
        print(f"timestamp gaps {len(report['timestamp_gaps'])}")
        verification = report["chain_verification"]
        print(
            f"hash chain valid {verification['valid']} "
            f"head {str(verification.get('head_hash', ''))[:16]}..."
        )
    return 0 if report["chain_verification"]["valid"] else 1


def command_audit(args: argparse.Namespace) -> int:
    path = Path(args.path)
    if args.action == "append":
        if not args.actor or not args.audit_action:
            raise ShieldProofError(
                "append needs --actor and --audit-action"
            )
        chain = AuditChain.load(path) if path.is_file() else AuditChain()
        entry = chain.append(args.actor, args.audit_action, args.detail)
        chain.save(path)
        print(
            f"appended entry {entry.index} digest {entry.digest[:16]}... "
            f"head {chain.head_hash[:16]}..."
        )
        return 0
    chain = AuditChain.load(path)
    if args.action == "verify":
        result = chain.verify()
        emit_json(result)
        return 0 if result["valid"] else 1
    emit_json(chain.summary())
    return 0


def command_rules(_args: argparse.Namespace) -> int:
    for rule in rule_catalogue():
        print(f"{rule['rule_id']}: {rule['title']}")
        print(f"  {rule['description']}")
    return 0


COMMANDS = {
    "analyse": command_analyse,
    "demo": command_demo,
    "indicators": command_indicators,
    "secrets": command_secrets,
    "redact": command_redact,
    "password": command_password,
    "dependencies": command_dependencies,
    "media": command_media,
    "audit": command_audit,
    "rules": command_rules,
}


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    handler = COMMANDS.get(args.command)
    if handler is None:
        parser.print_help()
        return 2
    try:
        return int(handler(args))
    except ShieldProofError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except BrokenPipeError:
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
