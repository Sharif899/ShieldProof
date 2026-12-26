"""Dependency manifest risk checks that run fully offline.

The checker reads manifests the analyst already holds and flags supply
chain hygiene problems: unpinned versions, floating ranges, direct URL
or git sources, missing lock style integrity data, suspicious names
that resemble popular packages and install scripts in package.json.

It does not claim a package is vulnerable. Vulnerability truth needs a
current advisory database, and this module says that plainly instead of
inventing findings from stale built in data.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .errors import InputTooLargeError, ParseError, ValidationError

MAX_MANIFEST_CHARS = 2_000_000
MAX_DEPENDENCIES = 5_000

POPULAR_PACKAGES = (
    "requests", "flask", "django", "numpy", "pandas", "pytest", "click",
    "setuptools", "pip", "wheel", "cryptography", "pillow", "sqlalchemy",
    "fastapi", "uvicorn", "pydantic", "httpx", "aiohttp", "celery",
    "redis", "boto3", "tensorflow", "torch", "scikit-learn", "express",
    "react", "lodash", "axios", "chalk", "commander", "debug", "moment",
    "underscore", "async", "request", "bluebird", "colors", "minimist",
)

RISKY_SCRIPT_KEYS = ("preinstall", "install", "postinstall", "prepare")


@dataclass(frozen=True)
class Dependency:
    name: str
    specifier: str
    ecosystem: str
    source: str = "registry"
    pinned: bool = False
    extras: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "specifier": self.specifier,
            "ecosystem": self.ecosystem,
            "source": self.source,
            "pinned": self.pinned,
            "extras": list(self.extras),
        }


@dataclass(frozen=True)
class DependencyFinding:
    name: str
    severity: str
    issue: str
    detail: str
    recommendation: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "severity": self.severity,
            "issue": self.issue,
            "detail": self.detail,
            "recommendation": self.recommendation,
        }


@dataclass
class DependencyReport:
    manifest_kind: str
    dependencies: list[Dependency] = field(default_factory=list)
    findings: list[DependencyFinding] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    @property
    def risk_score(self) -> int:
        weights = {"critical": 40, "high": 25, "medium": 12, "low": 5}
        total = sum(weights.get(item.severity, 5) for item in self.findings)
        return min(100, total)

    def to_dict(self) -> dict[str, Any]:
        return {
            "manifest_kind": self.manifest_kind,
            "dependency_count": len(self.dependencies),
            "pinned_count": sum(1 for item in self.dependencies if item.pinned),
            "finding_count": len(self.findings),
            "risk_score": self.risk_score,
            "warnings": list(self.warnings),
            "dependencies": [item.to_dict() for item in self.dependencies],
            "findings": [item.to_dict() for item in self.findings],
            "note": (
                "offline hygiene checks only; confirm advisories against "
                "a current vulnerability database before acting"
            ),
        }


def levenshtein(left: str, right: str) -> int:
    if left == right:
        return 0
    if not left:
        return len(right)
    if not right:
        return len(left)
    previous = list(range(len(right) + 1))
    for i, left_char in enumerate(left, start=1):
        current = [i]
        for j, right_char in enumerate(right, start=1):
            cost = 0 if left_char == right_char else 1
            current.append(
                min(
                    previous[j] + 1,
                    current[j - 1] + 1,
                    previous[j - 1] + cost,
                )
            )
        previous = current
    return previous[-1]


def normalised_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name.strip().lower())


def typosquat_suspect(name: str) -> str:
    candidate = normalised_name(name).split("/")[-1]
    if len(candidate) > 32:
        return ""
    for popular in POPULAR_PACKAGES:
        target = normalised_name(popular)
        if candidate == target:
            return ""
        if abs(len(candidate) - len(target)) > 2:
            continue
        distance = levenshtein(candidate, target)
        if distance == 1 or (distance == 2 and len(target) >= 8):
            return popular
        if candidate.replace("-", "") == target.replace("-", ""):
            return popular
    return ""


def check_dependency(dependency: Dependency) -> list[DependencyFinding]:
    findings: list[DependencyFinding] = []
    name = dependency.name
    specifier = dependency.specifier.strip()
    if dependency.source in {"url", "git", "file"}:
        findings.append(
            DependencyFinding(
                name=name,
                severity="high",
                issue="direct source dependency",
                detail=f"{name} is fetched from a {dependency.source} source",
                recommendation=(
                    "pin the exact commit or archive hash and review the "
                    "source before every update"
                ),
            )
        )
    if not specifier or specifier in {"*", "latest", "x", "X"}:
        findings.append(
            DependencyFinding(
                name=name,
                severity="high",
                issue="unpinned dependency",
                detail=f"{name} has no version constraint",
                recommendation="pin an exact reviewed version",
            )
        )
    elif any(token in specifier for token in (">=", "<=", "~=", "^", "~", ">", "<")):
        if dependency.ecosystem == "npm" and specifier.startswith("^"):
            severity = "low"
            issue = "caret range"
        else:
            severity = "medium"
            issue = "floating version range"
        findings.append(
            DependencyFinding(
                name=name,
                severity=severity,
                issue=issue,
                detail=f"{name} allows a range: {specifier}",
                recommendation=(
                    "commit a lock file so builds resolve one exact version"
                ),
            )
        )
    suspect = typosquat_suspect(name)
    if suspect:
        findings.append(
            DependencyFinding(
                name=name,
                severity="high",
                issue="name resembles a popular package",
                detail=f"{name} is close to {suspect}",
                recommendation=(
                    "confirm the spelling against the official project page"
                ),
            )
        )
    if re.search(r"(?i)(free|hack|crack|keygen|miner|stealer)", name):
        findings.append(
            DependencyFinding(
                name=name,
                severity="medium",
                issue="suspicious package name wording",
                detail=f"{name} contains wording common in malicious packages",
                recommendation="verify the publisher and source repository",
            )
        )
    return findings


def finalise_report(report: DependencyReport) -> DependencyReport:
    if len(report.dependencies) > MAX_DEPENDENCIES:
        raise InputTooLargeError(
            "dependency count", len(report.dependencies), MAX_DEPENDENCIES
        )
    seen: dict[str, int] = {}
    for dependency in report.dependencies:
        key = normalised_name(dependency.name)
        seen[key] = seen.get(key, 0) + 1
        report.findings.extend(check_dependency(dependency))
    for name, count in sorted(seen.items()):
        if count > 1:
            report.findings.append(
                DependencyFinding(
                    name=name,
                    severity="low",
                    issue="duplicate dependency entry",
                    detail=f"{name} appears {count} times in the manifest",
                    recommendation="keep one reviewed entry per package",
                )
            )
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    report.findings.sort(
        key=lambda item: (order.get(item.severity, 4), item.name, item.issue)
    )
    return report


REQUIREMENT_PATTERN = re.compile(
    r"^(?P<name>[A-Za-z0-9_.\-]+)(?P<extras>\[[^\]]+\])?\s*"
    r"(?P<specifier>(?:===?|>=|<=|~=|!=|>|<)[^;#]+)?"
    r"(?:\s*;\s*(?P<marker>.+))?$"
)


def parse_requirements(text: str) -> DependencyReport:
    if len(text) > MAX_MANIFEST_CHARS:
        raise InputTooLargeError("manifest", len(text), MAX_MANIFEST_CHARS)
    report = DependencyReport(manifest_kind="requirements")
    for number, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith(("-r", "--requirement")):
            report.warnings.append(
                f"line {number}: nested requirement file not followed offline"
            )
            continue
        if line.startswith(("-e", "--editable")):
            target = line.split(maxsplit=1)[-1]
            report.dependencies.append(
                Dependency(
                    name=target,
                    specifier="editable",
                    ecosystem="pypi",
                    source="git" if "git" in target else "file",
                )
            )
            continue
        if " @ " in line:
            name, target = [part.strip() for part in line.split(" @ ", 1)]
            source = "git" if target.startswith("git+") else "url"
            report.dependencies.append(
                Dependency(
                    name=name,
                    specifier=target,
                    ecosystem="pypi",
                    source=source,
                    pinned=bool(re.search(r"@[0-9a-f]{7,40}\b", target)),
                )
            )
            continue
        cleaned = line.split(" #", 1)[0].strip()
        match = REQUIREMENT_PATTERN.match(cleaned)
        if not match:
            report.warnings.append(
                f"line {number}: could not parse requirement safely"
            )
            continue
        specifier = (match.group("specifier") or "").strip()
        extras_text = match.group("extras") or ""
        extras = tuple(
            part.strip()
            for part in extras_text.strip("[]").split(",")
            if part.strip()
        )
        report.dependencies.append(
            Dependency(
                name=match.group("name"),
                specifier=specifier,
                ecosystem="pypi",
                pinned=specifier.startswith("=="),
                extras=extras,
            )
        )
    return finalise_report(report)


def parse_package_json(text: str) -> DependencyReport:
    if len(text) > MAX_MANIFEST_CHARS:
        raise InputTooLargeError("manifest", len(text), MAX_MANIFEST_CHARS)
    try:
        payload = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ParseError(f"invalid package.json: {exc.msg}") from exc
    if not isinstance(payload, dict):
        raise ParseError("package.json must contain an object")
    report = DependencyReport(manifest_kind="package.json")
    for section in (
        "dependencies",
        "devDependencies",
        "peerDependencies",
        "optionalDependencies",
    ):
        entries = payload.get(section) or {}
        if not isinstance(entries, dict):
            report.warnings.append(f"{section} is not an object and was skipped")
            continue
        for name, specifier in entries.items():
            spec_text = str(specifier)
            source = "registry"
            if spec_text.startswith(("http://", "https://")):
                source = "url"
            elif spec_text.startswith(("git+", "git://", "github:")):
                source = "git"
            elif spec_text.startswith(("file:", "link:")):
                source = "file"
            report.dependencies.append(
                Dependency(
                    name=str(name),
                    specifier=spec_text,
                    ecosystem="npm",
                    source=source,
                    pinned=bool(
                        re.fullmatch(r"\d+\.\d+\.\d+(?:[-+][\w.]+)?", spec_text)
                    ),
                )
            )
    scripts = payload.get("scripts") or {}
    if isinstance(scripts, dict):
        for key in RISKY_SCRIPT_KEYS:
            if key in scripts:
                report.findings.append(
                    DependencyFinding(
                        name=str(payload.get("name", "package")),
                        severity="medium",
                        issue="install time script",
                        detail=f"scripts.{key} runs during installation",
                        recommendation=(
                            "review the script and prefer installs with "
                            "scripts disabled in automation"
                        ),
                    )
                )
    return finalise_report(report)


def parse_pyproject(text: str) -> DependencyReport:
    """Read dependency arrays from pyproject text without executing it."""
    if len(text) > MAX_MANIFEST_CHARS:
        raise InputTooLargeError("manifest", len(text), MAX_MANIFEST_CHARS)
    report = DependencyReport(manifest_kind="pyproject")
    in_dependencies = False
    buffer = ""
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if re.match(r"dependencies\s*=\s*\[", line):
            in_dependencies = True
            buffer = line.split("[", 1)[1]
            if "]" in buffer:
                in_dependencies = False
            quoted = re.findall(r"[\"']([^\"']+)[\"']", buffer)
            for item in quoted:
                report.dependencies.append(
                    requirement_string_to_dependency(item)
                )
            continue
        if in_dependencies:
            if "]" in line:
                in_dependencies = False
            for item in re.findall(r"[\"']([^\"']+)[\"']", line):
                report.dependencies.append(
                    requirement_string_to_dependency(item)
                )
    if not report.dependencies:
        report.warnings.append(
            "no dependency array recognised in the pyproject text"
        )
    return finalise_report(report)


def requirement_string_to_dependency(item: str) -> Dependency:
    match = REQUIREMENT_PATTERN.match(item.strip())
    if not match:
        return Dependency(name=item.strip(), specifier="", ecosystem="pypi")
    specifier = (match.group("specifier") or "").strip()
    return Dependency(
        name=match.group("name"),
        specifier=specifier,
        ecosystem="pypi",
        pinned=specifier.startswith("=="),
    )


def parse_go_mod(text: str) -> DependencyReport:
    if len(text) > MAX_MANIFEST_CHARS:
        raise InputTooLargeError("manifest", len(text), MAX_MANIFEST_CHARS)
    report = DependencyReport(manifest_kind="go.mod")
    in_block = False
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if line.startswith("require ("):
            in_block = True
            continue
        if in_block and line == ")":
            in_block = False
            continue
        candidate = ""
        if in_block and line and not line.startswith("//"):
            candidate = line
        elif line.startswith("require "):
            candidate = line[len("require ") :].strip()
        if not candidate:
            continue
        parts = candidate.split()
        if len(parts) >= 2:
            version = parts[1]
            report.dependencies.append(
                Dependency(
                    name=parts[0],
                    specifier=version,
                    ecosystem="go",
                    pinned=bool(re.match(r"v\d+\.\d+\.\d+", version)),
                )
            )
    return finalise_report(report)


def detect_manifest_kind(name: str, text: str) -> str:
    lowered = name.lower()
    if lowered.endswith("package.json"):
        return "package.json"
    if lowered.endswith("pyproject.toml"):
        return "pyproject"
    if lowered.endswith("go.mod"):
        return "go.mod"
    if "requirement" in lowered or lowered.endswith(".txt"):
        return "requirements"
    stripped = text.lstrip()
    if stripped.startswith("{") and '"dependencies"' in text:
        return "package.json"
    if "module " in text and "require" in text:
        return "go.mod"
    if "[project]" in text or "dependencies = [" in text:
        return "pyproject"
    return "requirements"


def analyse_manifest(text: str, name: str = "") -> DependencyReport:
    kind = detect_manifest_kind(name, text)
    if kind == "package.json":
        return parse_package_json(text)
    if kind == "pyproject":
        return parse_pyproject(text)
    if kind == "go.mod":
        return parse_go_mod(text)
    return parse_requirements(text)


def analyse_manifest_file(path: str | Path) -> DependencyReport:
    file_path = Path(path)
    if not file_path.is_file():
        raise ValidationError(f"manifest file not found: {file_path}")
    if file_path.stat().st_size > MAX_MANIFEST_CHARS:
        raise InputTooLargeError(
            "manifest file", file_path.stat().st_size, MAX_MANIFEST_CHARS
        )
    text = file_path.read_text(encoding="utf-8", errors="replace")
    return analyse_manifest(text, name=file_path.name)
