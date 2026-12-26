# Security Policy

## Defensive scope

ShieldProof is defensive tooling. It analyses logs and files the operator already holds, verifies evidence integrity and produces reports. It contains no exploit tooling, no credential testing against third parties, no network probing and no code that contacts an extracted indicator.

## Data handling

* Analysis runs locally. The Python package uses the standard library only and makes no network calls.
* The web console runs in the browser. Log text, indicator text and media files stay on the device.
* Secret scanning reports kind, location and a short fingerprint. Values are redacted in findings, reports and audit details.
* Password checks run locally against a small built in list and structural patterns. No password or password hash leaves the machine.
* Demo data is synthetic and labelled. Demo accounts, addresses and records are fictional.

## Input safety

* Log, manifest, text and media inputs carry documented size caps.
* Parsers never evaluate code and never follow external references.
* HTML reports escape every value and contain no scripts or external references.
* Malformed records become warnings with line numbers unless strict mode is requested.

## Reporting a problem

Open a GitHub issue with a synthetic reproduction. Never paste a real secret, a real customer log or personal data into an issue. If a credential shaped value was exposed anywhere, rotate it first and report the shape only.

## Honest limits

* A hash proves a file matches a sealed record. It does not prove authorship or image content.
* Impossible travel is simplified to a country change with a time gap. It is a triage signal, not geographic proof.
* Dependency checks are offline hygiene checks. Advisory truth needs a current vulnerability database.
* The password checker is a screening aid, not a breach database.
