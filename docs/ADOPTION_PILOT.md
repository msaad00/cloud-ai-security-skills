# Evaluate a read-only detection pilot

Use this pilot after the [synthetic walkthrough](WALKTHROUGH.md) to decide
whether one detection workflow helps your analysts. Start with a finite local
CloudTrail export and `detect-aws-access-key-creation`. The pilot processes
local files; collecting the export and deploying a continuous runner are
separate operator tasks. It does not grant permissions or remediate findings.

## Agree on scope before running

Record the owner, reviewer, account/region scope, UTC time window, input source,
retention location, and a maximum event count in the
[pilot results template](templates/PILOT_RESULTS.md). Choose an analyst-time
budget and success thresholds before seeing the output. Suggested first scope:
one account, one day, and all findings manually reviewed within one working day.
These are planning defaults, not tested capacity guarantees.

Read the [ingester contract](../skills/ingestion/ingest-cloudtrail-ocsf/SKILL.md)
and [detector contract](../skills/detection/detect-aws-access-key-creation/SKILL.md).
Confirm your export uses a supported input shape and includes successful key
creation with a resolvable target username. Missing collection coverage or
implicit-user calls can limit results. Keep raw events for source-ID correlation;
normalization is a projection, not a lossless copy.

Store inputs and outputs in an approved local directory outside the checkout.
They can contain account IDs, principal names and source IPs. Do not attach raw
logs or findings to a public issue. Follow [data handling](DATA_HANDLING.md).
Installation accesses package registries; the three processing stages below
need no cloud credentials and make no cloud API calls.

## Run and retain stage evidence

First run `uv sync --frozen` and `uv run make demo` from the repository root.
Then run the following in **Bash**, setting `PILOT_INPUT` to the absolute path
of your approved export and `PILOT_OUTPUT_PARENT` to an existing approved
retention directory. A failed stage leaves an incomplete run directory for
investigation; it is not a valid report.

```bash
set -euo pipefail
: "${PILOT_INPUT:?Set an absolute path to the approved CloudTrail export}"
: "${PILOT_OUTPUT_PARENT:?Set an approved output directory outside the checkout}"
test -f "$PILOT_INPUT"
test -d "$PILOT_OUTPUT_PARENT"
umask 077
pilot_dir=$(mktemp -d "$PILOT_OUTPUT_PARENT/cloud-security-pilot.XXXXXX")
git rev-parse HEAD > "$pilot_dir/revision.txt"
git status --porcelain > "$pilot_dir/worktree-status.txt"
uv run --frozen python - "$PILOT_INPUT" > "$pilot_dir/input.sha256" <<'PY'
import hashlib
import sys
with open(sys.argv[1], "rb") as stream:
    print(hashlib.file_digest(stream, "sha256").hexdigest())
PY
uv run --frozen python skills/ingestion/ingest-cloudtrail-ocsf/src/ingest.py \
  "$PILOT_INPUT" > "$pilot_dir/events.ocsf.jsonl" 2> "$pilot_dir/ingest.stderr"
uv run --frozen python skills/detection/detect-aws-access-key-creation/src/detect.py \
  "$pilot_dir/events.ocsf.jsonl" > "$pilot_dir/findings.ocsf.jsonl" 2> "$pilot_dir/detect.stderr"
uv run --frozen python skills/view/convert-ocsf-to-sarif/src/convert.py \
  < "$pilot_dir/findings.ocsf.jsonl" > "$pilot_dir/findings.sarif" 2> "$pilot_dir/view.stderr"
printf 'All stages exited successfully; review evidence in %s\n' "$pilot_dir"
```

Retain the original export unchanged alongside its collection metadata. The
hash identifies the bytes processed; it does not authenticate the source or
prove collection completeness. A dirty checkout needs its patch retained
privately too, or a rerun from a clean revision before comparing results.

## Review usefulness and correctness separately

For each finding, trace `evidence.source_event` to the normalized event and
original export using account, region, and source event ID. Record whether the
operation matches the rule, whether the key creation was approved, what context
was missing, and how long investigation took. Approved key rotation is a valid
rule match and can still be operational noise.

| Measure | Record | Interpretation |
|---|---|---|
| Processing | input events, normalized events, stage exits, warnings | Explain discrepancies; zero findings alone says nothing about ingestion health |
| Traceability | findings linked to source / findings reviewed | Missing evidence blocks a useful investigation |
| Rule correctness | labelled TP, FP, FN and unlabelled count | Requires an independently reviewed input sample including nonmatches |
| Analyst usefulness | actionable, expected/approved, unresolved | Separate disposition from whether the rule matched correctly |
| Effort | setup minutes, review minutes, investigations completed | Compare with the team's existing process on the same bounded scope |
| Repeat use | second run date, operator, comparable scope | A repeat run is pilot evidence, not proof of broad adoption |

Only report precision as TP / (TP + FP) and recall as TP / (TP + FN) when
those denominators are nonzero and the labels cover the stated sample.
Labelled positives mean events that satisfy the documented detection rule,
not necessarily malicious activity. Mark unreviewed data as unknown. Synthetic
scorer results remain synthetic and cannot substitute for this review.

## Summarize a reviewed sample locally

The offline helper calculates metrics from your labels; it does not label events
or infer malicious intent. Try the committed synthetic example first:

```bash
python scripts/summarize_pilot.py docs/examples/pilot-review.synthetic.jsonl
```

Expected: five rows, TP=2, FP=1, FN=1, TN=1, precision and recall both 2/3.
This demonstrates the calculation, not detector performance.

For a real pilot, create JSONL in your private evidence store with one row per
independently reviewed source event (including nonmatches):

```json
{"event_id":"private-sample-alias","expected":true,"predicted":true,"disposition":"expected-approved","traceable":true,"review_minutes":2}
```

- `event_id`: unique nonblank sample identifier, at most 256 characters.
- `expected`: analyst judgement that the documented rule should match; boolean,
  or `null` when not reviewed. An approved operation may still be a true match.
- `predicted`: boolean indicating whether the detector emitted a matching finding.
  Derive it by tracing findings to source events, not by guessing from alert totals.
- Optional `disposition`: `actionable`, `expected-approved` or `unresolved` for a
  predicted finding. It measures usefulness independently of correctness.
- Optional `traceable`: boolean for predicted findings; omission stays unknown.
- Optional `review_minutes`: finite nonnegative recorded effort, never an estimate
  silently substituted for missing time.

Run `python scripts/summarize_pilot.py /private/path/review.jsonl`. Optional
`--hourly-rate 60` uses **your supplied rate and currency** to calculate only
recorded review labor. No default market price, setup cost, infrastructure bill
or savings claim is assumed. Missing review time is counted separately.

The helper rejects malformed/duplicate rows without emitting a partial report,
caps rows at 100,000 and each line at 64 KiB, and never includes event IDs in its
summary. It emits an input SHA-256 for reproducibility, not source authenticity.
Incomplete labels or zero denominators produce `null` metrics. Recall is only
meaningful for an independently reviewed sample that includes nonmatches;
a findings-only export cannot measure missed detections. Counts and hashes can
still be sensitive: review the summary before sharing. No reporting is automatic.

## Decide the next step

- **Continue:** all stages succeed, collection gaps are understood, reviewed
  findings are traceable, and the pre-agreed usefulness/time thresholds pass.
  Repeat on a second time window before choosing a runtime.
- **Revise:** findings are valid but noisy, or missing context prevents decisions.
  Record the exact gap and a sanitized reproducer before changing a rule.
- **Stop:** unsupported input, unexplained loss, failed stages, or unresolved
  provenance. Preserve the failed run as diagnostic evidence; do not call it
  a clean scan.

For a continuous trial, select a surface using the
[runtime boundary table](ARCHITECTURE.md#runtime-boundaries) and
[runner contract](RUNNER_CONTRACT.md). Assign ownership for credentials,
backpressure, replay/deduplication, failure alerts, storage, and retention.
Persistent compatibility alone does not provide those operations. Any later
remediation needs its own skill contract and [HITL policy](HITL_POLICY.md).

Share only an approved, sanitized summary using the template. A completed
local demo, an operator pilot, repeat use, and production qualification are
different evidence levels. This guide provides a method, not a claim that
customers have completed it. No telemetry or automatic reporting is added.
