---
name: ingest-cloudtrail-ocsf
description: >-
  Convert raw AWS CloudTrail events (JSON or NDJSON, single events or
  CloudTrail digest files) into OCSF 1.8 API Activity events (class 6003).
  Maps userIdentity to OCSF actor, sourceIPAddress to src_endpoint, eventName
  to api.operation, eventSource to api.service.name, and infers activity_id
  (Create / Read / Update / Delete) from the event verb. Sets status_id to
  Failure when CloudTrail records an errorCode. Use when the user mentions
  CloudTrail ingestion, AWS audit log normalization, OCSF pipeline for AWS,
  or feeding CloudTrail into a SIEM. Do NOT use for GCP audit logs (use
  ingest-gcp-audit-ocsf), Azure activity logs (use
  ingest-azure-activity-ocsf), or Kubernetes audit logs (use
  ingest-k8s-audit-ocsf). Do NOT use as a detection skill — this skill only
  normalises events, it does not flag anything.
purpose: Convert raw AWS CloudTrail events (JSON or NDJSON, single events or CloudTrail digest files) into OCSF 1.8 API Activity events (class 6003). Maps userIdentity to OCSF actor, sourceIPAddress to src_endpoint, eventName...
capability: ingest
capabilities:
  read_findings: false
  read_inventory: false
  read_audit_log: true
  write_findings: false
  outbound_http: false
  shell_exec: false
persistence: none
telemetry: stderr_jsonl
privilege_escalation: none
license: Apache-2.0
approval_model: none
execution_modes: jit, ci, mcp, persistent
side_effects: none
input_formats: raw
output_formats: ocsf, native
concurrency_safety: stateless
metadata:
  homepage: https://github.com/koda-ai-studio/cloud-ai-security-skills
  source: https://github.com/koda-ai-studio/cloud-ai-security-skills/tree/main/skills/ingestion/ingest-cloudtrail-ocsf
---

# ingest-cloudtrail-ocsf

Thin, single-purpose ingestion skill: raw CloudTrail JSON in → canonical event projection → OCSF 1.8 API Activity JSONL or native enriched JSONL out. No detection logic, no side effects, no AWS API calls. Reads files or stdin; writes JSONL or stdout.

## Wire contract

Reads either of the two CloudTrail layouts that are emitted by the AWS service:

1. **Single event** — one JSON object per line (NDJSON, e.g. EventBridge → Kinesis Firehose to S3)
2. **CloudTrail digest** — top-level `{"Records": [...]}` wrapping an array of events (the format `aws s3 cp` retrieves directly from the CloudTrail bucket)

The skill auto-detects which shape it's looking at and unwraps `Records` if present.

By default it writes OCSF 1.8 **API Activity** (`class_uid: 6003`, `category_uid: 6`). See [`../../detection-engineering/OCSF_CONTRACT.md`](../../detection-engineering/OCSF_CONTRACT.md) for the field-level pinning that every OCSF event matches.

When `--output-format native` is selected, it emits the same event in the repo's native enriched shape with stable `event_uid`, normalized provider/account/operation/status fields, and preserved actor/session/source context, but without the OCSF envelope fields.

## Failure behavior

Blank input and empty arrays are valid empty batches. Invalid JSON, non-object
records, malformed `Records` wrappers, missing event names, unusable primary
timestamps, upstream `skill_error` envelopes, and conversion shape errors
reject the batch. The CLI exits 1 with a payload-free `skill_error` envelope
on stdout and stderr; MCP reports `isError: true`. Previously these cases could
be skipped while the command returned success.

The CLI stages output until all input converts successfully, spilling above
1 MiB to a temporary file. On input rejection it emits no event rows and leaves
an existing `--output` file untouched. Use `--output` for that preservation;
shell `>` redirection truncates its destination before the skill runs. The
Python iterator raises `ContractError`; callers must exhaust it successfully
before publishing any yielded rows. Process finite batches in persistent runners.

When supplied, `eventID` must be a printable string of at most 1,024 characters.
Malformed values reject the batch without logging the value; containers are
never stringified into IDs. Missing, null, empty, or space-only IDs retain the
existing deterministic fallback. That fallback is a normalized-event reference,
not a CloudTrail-assigned ID or a guarantee of uniqueness. The access-key
detector preserves the normalized UID and its account/region context in findings.

## Field mapping

The native output field list, the `eventName` → `activity_id` prefix table, the `errorCode` → `status_id` rules, and the explicit "not mapped (yet)" scope live in [`references/field-map.md`](references/field-map.md). Keeping the detail there keeps this file under the progressive-disclosure target ([#247](https://github.com/koda-ai-studio/cloud-ai-security-skills/issues/247)) while detectors and reviewers still get the exact mapping one click away.

## Usage

```bash
set -o pipefail

# Single file
python src/ingest.py cloudtrail.json > cloudtrail.ocsf.jsonl

# Same input, native enriched output
python src/ingest.py cloudtrail.json --output-format native > cloudtrail.native.jsonl

# Piped from S3 sync
aws s3 cp s3://my-cloudtrail-bucket/AWSLogs/.../recent.json.gz - | gunzip | python src/ingest.py
```

## Tests

`tests/test_ingest.py` runs the ingester against [`../../detection-engineering/golden/cloudtrail_raw_sample.jsonl`](../../detection-engineering/golden/cloudtrail_raw_sample.jsonl) and asserts deep-equality against [`../../detection-engineering/golden/cloudtrail_sample.ocsf.jsonl`](../../detection-engineering/golden/cloudtrail_sample.ocsf.jsonl) with volatile fields scrubbed. Plus unit tests for the activity_id mapping table, status_id detection, and Records-wrapper auto-detection.
