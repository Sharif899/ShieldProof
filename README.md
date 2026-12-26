# ShieldProof

![ShieldProof premium 3D cover with a glass shield, photo frame, video frame, fingerprint seal and hash chain](assets/cover.webp)

**Security evidence you can verify.** ShieldProof is a defensive security evidence platform built by Sherif Olabode. It analyses security logs with deterministic detection rules, verifies image and video evidence with content hashes and hash chains, defangs indicators, scans text for credential shaped values with redaction, checks dependency manifests offline, checks password policy locally and exports reports an analyst can reproduce from the source data.

Live console: https://sharif899.github.io/ShieldProof/

## Why this exists

Security work fails when a finding cannot be checked. A screenshot of an alert is not evidence. ShieldProof takes the opposite route. Every detection names the rule, the actor, the time window, the supporting event identifiers and the evidence counts. Every media record carries content hashes. Every batch can be sealed in a hash chain so later tampering breaks verification. Reports carry a fingerprint so two copies can be compared without trusting either one.

## Proof at a glance

| Measure | Value |
| --- | --- |
| Production Python lines | 5191 |
| Web console lines | 710 |
| Automated tests | 77 passing |
| Synthetic demo events | 29 |
| Synthetic demo findings | 9 |
| Synthetic demo incidents | 6 |
| Synthetic demo risk score | 100 of 100 |
| Runtime dependencies | 0, standard library only |
| Python version | 3.12 |

Production lines count the `shieldproof` package only. Tests, documentation and the web console are counted separately or excluded. Measured demo output lives in [RESULTS.md](RESULTS.md).

## What it detects

| Rule | Signal |
| --- | --- |
| `brute_force` | Repeated login failures for one account inside a short window |
| `credential_stuffing_shape` | Many distinct accounts failing from one source address |
| `impossible_travel` | Successful logins in two countries closer than a plausible travel gap |
| `privilege_escalation` | Role grants and elevation scored with recent failures, privilege level and off hours context |
| `data_exfiltration_volume` | Export volume above a fixed threshold or far above the actor baseline |
| `dormant_account` | Activity after a long silence for the same account |
| `off_hours_sensitive_action` | Exports and privilege changes during night hours UTC |
| `failure_then_success` | A login success shortly after a failure burst |

Impossible travel is simplified on purpose. It uses country changes with a time gap and is a triage signal for human review, not geographic proof. The report says so every time.

## Evidence features

* Log ingestion for JSON, JSON lines, CSV and syslog style text, with field aliases, timestamp parsing, size caps and line numbered warnings.
* Incident grouping by actor with an explainable score. The JSON report shows the arithmetic behind every incident score.
* Indicator extraction for URLs, emails, addresses, hashes, CVE identifiers and file names, with defanged output that is safe to paste into tickets. Nothing is resolved, fetched or contacted.
* Media integrity for image and video annotation evidence. Content hashes, container metadata from header bytes, exact duplicate detection, label conflict flags, timestamp gap checks and a hash chain over a batch.
* Secret scanning with redaction. Findings carry kind, location and a short fingerprint. Values never appear in output.
* Dependency manifest checks for requirements files, package.json, pyproject and go.mod. Pinning, floating ranges, direct sources, install scripts and names that resemble popular packages.
* Password policy and breached pattern checks that run locally. Common passwords, keyboard walks, sequences, repeats, dates and personal terms. No password or hash leaves the machine.
* A tamper evident audit chain for analyst actions. Editing, deleting or reordering history breaks verification at the first touched entry.
* Report export in JSON, CSV, text and a light themed self contained HTML file with escaped values, no scripts and no external references.
* A light web console for GitHub Pages with a client side log analyser, local media hashing and defanged indicator scanning. Nothing is uploaded.

## Quick start

```bash
python3 -m shieldproof demo
python3 -m shieldproof analyse examples/synthetic_logs.jsonl
python3 -m shieldproof analyse examples/synthetic_logs.csv --format html --output report.html
python3 -m shieldproof rules
```

The demo data is synthetic and labelled. Every account, address and record in the demo is fictional.

## Command line tour

```bash
python3 -m shieldproof analyse access.jsonl --format json --fail-above 50
python3 -m shieldproof indicators ticket.txt
python3 -m shieldproof secrets config.txt
python3 -m shieldproof redact config.txt --output config.redacted.txt
python3 -m shieldproof dependencies requirements.txt
python3 -m shieldproof media frame1.png clip1.mp4
python3 -m shieldproof audit append audit.json --actor amina.demo --audit-action review --detail "opened incident"
python3 -m shieldproof audit verify audit.json
python3 -m shieldproof password
```

Exit codes are stable for automation. Zero means success, one means findings above the chosen threshold or a failed verification, and two means a usage or input error.

## Library use

```python
from shieldproof import analyse_file, analyse_text

result = analyse_file("access.jsonl")
print(result.risk_score, result.risk_band)
for incident in result.incidents:
    print(incident.actor, incident.score, incident.severity.label)
```

## Architecture

```text
logs and files
     |
     v
ingest with caps and aliases ----> normalised events
                                        |
                                        v
                              deterministic rules
                                        |
                                        v
                         findings with evidence ids
                                        |
                                        v
                    incidents with explained scores
                                        |
              +-------------------------+-------------------------+
              v                         v                         v
        JSON report               CSV findings            HTML report

media files ----> hashes and metadata ----> duplicates, gaps, hash chain
text -----------> indicators defanged, secrets redacted
manifests ------> offline supply chain hygiene findings
actions --------> audit chain with tamper evidence
```

Design tradeoffs, stated plainly:

* Deterministic rules over model judgement, because a finding must be reproducible from the source log.
* Standard library only, because evidence tooling should run anywhere with no supply chain of its own.
* Local analysis only, because logs and media are sensitive and free tiers must never receive them.
* Greedy non overlapping bursts, because one incident should be reported once with its full evidence.
* Country level travel checks, because precise geolocation data is not available offline and pretending otherwise would be dishonest.

## Role relevance

This project is portfolio evidence for senior cybersecurity work: detection engineering, incident triage, evidence integrity, secure input handling, supply chain hygiene and honest reporting of limits. A secondary angle covers image and video annotation integrity, where the reviewed file must provably match the labelled file through hashes, duplicate checks and sealed batches.

ShieldProof is an independent personal project. It is not affiliated with, endorsed by or built for any employer or assessment provider, and it contains no assessment material.

## Honest limits

* Detection quality depends on log quality. Missing country, address or byte fields weaken the rules that need them.
* Impossible travel is a simplified triage signal, not proof of account compromise.
* A hash proves a file matches a sealed record. It does not prove authorship or what an image shows.
* Dependency checks are offline hygiene checks. Advisory truth needs a current vulnerability database.
* The password checker uses a small built in list and structural patterns. It is not a breach database.
* Syslog timestamps carry no year or timezone. The parser assumes a stated year and UTC, and documents that assumption.
* The audit chain proves integrity of the record. It does not prove who wrote an entry.

## Testing and second review

```bash
python3 -m unittest discover -s tests -v
node --check docs/app.js
```

The suite covers ingestion shapes, every detection rule, indicator defanging, secret redaction, password patterns, dependency manifests, media metadata and hash chains, audit tampering, report escaping with attack shaped input and the full command line surface.

The code was second reviewed live with Gemini and Groq free tools. Verified real findings were fixed with regression tests. Flags that did not survive checking against the code were rejected with reasons. The full record is in [RESULTS.md](RESULTS.md).

## Safety

Defensive use only. ShieldProof contains no exploit tooling, no credential testing against third parties, no network probing and no code that contacts an extracted indicator. See [SECURITY.md](SECURITY.md).

## Licence

MIT. Copyright 2026 Sherif Olabode. See [LICENSE](LICENSE).
