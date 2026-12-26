# ShieldProof Measured Results

Every number here was measured by running the code in this repository. Demo data is synthetic and labelled. Accounts, addresses and records are fictional.

## Demo run

Command:

```bash
python3 -m shieldproof demo --format json
```

Measured output summary:

| Measure | Value |
| --- | --- |
| Events analysed | 29 |
| Findings | 9 |
| Incidents | 6 |
| Risk score | 100 of 100 |
| Risk band | critical |

Findings by rule:

| Rule | Count |
| --- | --- |
| brute_force | 1 |
| credential_stuffing_shape | 1 |
| data_exfiltration_volume | 2 |
| dormant_account | 1 |
| failure_then_success | 1 |
| impossible_travel | 1 |
| off_hours_sensitive_action | 1 |
| privilege_escalation | 1 |

Incidents by actor, measured:

| Actor | Score | Severity | Story in the synthetic data |
| --- | --- | --- | --- |
| bola.demo | 100 | critical | Seven login failures then a success from a new address |
| dara.demo | 80 | critical | High privilege role grant in off hours after failures |
| amina.demo | 70 | critical | Export of 240 MiB against a small weekly baseline |
| eze.demo | 57 | high | Dormant for 90 days, then an 80 MiB payroll export |
| multiple accounts | 56 | high | Nine accounts failing from one address |
| chidi.demo | 42 | high | Logins in NG then GB only 30 minutes apart |

## Test run

Command:

```bash
python3 -m unittest discover -s tests
```

Result: 77 tests, all passing, covering ingestion, rules, indicators, secrets, passwords, dependencies, media integrity, audit chain, report escaping with attack shaped input and the command line surface.

Web console check:

```bash
node --check docs/app.js
```

Result: clean.

## Line counts

Measured with `wc -l`:

| Area | Lines |
| --- | --- |
| Production Python in the shieldproof package | 5191 |
| Web console HTML, CSS and JavaScript | 710 |
| Tests | 795 |

Tests and documentation are excluded from the production count.

## Second review record

The code was reviewed live with two free tools before release. Gemini used the model gemini 3.5 flash lite. Groq used the model openai gpt oss 120b. Both were asked for real bugs only, with severity, function and a concrete fix. Every flag was verified against the code before any change.

### Verified real findings, fixed with regression tests

| Tool | Finding | Fix |
| --- | --- | --- |
| Gemini | Numeric epoch timestamps had no explicit range bound | Epoch parsing now supports seconds, milliseconds, microseconds and nanoseconds with an explicit range check |
| Gemini | Byte counts used float arithmetic, which can round large values | Byte parsing now uses Decimal arithmetic |
| Gemini | Short secret previews exposed first and last characters | Values up to 12 characters are now fully redacted |
| Gemini | Secret scan deduplication key could collide | The key now includes match start and end |
| Gemini | Media inspection read the file twice, so hashes and header could describe different bytes | Inspection is now a single pass that hashes and captures the header together |
| Groq | Burst windows could fragment overlapping activity | Burst detection is now a clear greedy maximal window with documented behaviour |
| Groq | Nanosecond epoch timestamps were not handled | Supported, with bounds, and covered by tests |
| Groq | Boolean values were accepted as byte counts | Booleans now count as zero |
| Groq | An assert guarded timestamp gap logic, which optimisation flags strip | Replaced with an explicit check |

### Flags rejected after checking the code

| Tool | Flag | Why it was rejected |
| --- | --- | --- |
| Gemini | Burst lookahead could index past the list end | The condition short circuits on the final index before the lookahead |
| Gemini | Timestamp gap block was incomplete | The block is complete in the code; the review excerpt was truncated |
| Groq | Empty input to burst detection raises an index error | The loop never runs on an empty list; a regression test now proves it |
| Groq | Byte suffix slicing kept a case variant suffix | Slicing by suffix length is correct; a test proves 10KB becomes 10240 |
| Groq | Audit head hash was not validated | The head hash is derived from the final entry and cannot diverge |
| Groq | Floating range detection could be evaded with spaces | The operator substring is still present with spaces around it |
| Groq | Media paths needed a trusted base directory | The operator explicitly chooses files to inspect; restricting paths would break the product. This is documented in SECURITY.md |
| Groq | A missing exception import would crash timestamp gaps | The exception is imported at module top; the review excerpt omitted imports |

One Gemini call returned a temporary high demand error and was retried successfully. No provider returned a rate limit error during the review.

## What the numbers do not prove

* Demo detections prove the rules fire on planted synthetic patterns. They do not prove detection rates on real production logs.
* Test counts prove the covered behaviour. They do not prove the absence of bugs.
* Hash chain verification proves records match the sealed chain. It does not prove authorship or image content.
