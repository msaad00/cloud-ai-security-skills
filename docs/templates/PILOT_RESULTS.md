# Detection pilot results

Copy this template to your private evidence store. Replace every placeholder;
use `unknown` or `not measured` where appropriate. Publish a sanitized summary
only with the data owner's approval. See the [pilot guide](../ADOPTION_PILOT.md).

## Scope and pre-agreed acceptance

- Owner / reviewer:
- Workflow and skill names:
- Repository commit / clean checkout or retained patch:
- Evidence level: synthetic demo / operator pilot / repeat pilot
- Account and region scope (sanitized alias for sharing):
- UTC input time window / export source / collection gaps:
- Maximum event count / analyst-time budget:
- Traceability and usefulness thresholds agreed before running:
- Private evidence location / access owner / retention deadline:

## Run evidence

- Run date / operator / runtime and dependency lock revision:
- Input SHA-256 / original event count:
- Normalized event count / findings emitted / SARIF result count:
- Exit status of each stage / stderr reviewed:
- Rejected inputs or unexplained count differences:
- Findings reviewed / traceable to original event:
- Known limitations (including missing target usernames):

## Independent review

- Labelled input sample selection / reviewer / sample size:
- TP / FP / FN / unlabelled (rule matches, not maliciousness):
- Precision / recall (or undefined with reason):
- Optional offline summary: `scripts/summarize_pilot.py`; input hash and missing-label counts:
- Recorded-review labor estimate / caller-supplied currency and hourly rate (or not measured):
- Analyst dispositions: actionable / expected-approved / unresolved:
- Setup minutes / total review minutes / investigations completed:
- Existing-process comparison on the same scope (or not measured):
- Sanitized example of useful evidence or missing context:

## Decision

- Continue / revise / stop, with threshold evidence:
- Remaining unknowns and owner:
- Second run date / comparable scope / result (or not performed):
- Deployment needs before continuous use:
- Approval to share sanitized results (name/date or not approved):

A pilot is not a production qualification, a certification, or a measurement
of detection accuracy outside the labelled sample.
