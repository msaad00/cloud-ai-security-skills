---
name: detect-aws-access-key-creation
description: >-
  Detect successful AWS IAM `CreateAccessKey` API calls against IAM users from
  OCSF 1.8 API Activity records emitted by ingest-cloudtrail-ocsf. Emits an
  OCSF 1.8 Detection Finding (class 2004) tagged with MITRE ATT&CK T1098.001
  (Additional Cloud Credentials) when a principal creates an access key for an
  IAM user. Use when the user mentions "AWS access key created", "IAM user key
  issuance", "additional cloud credentials in AWS", or "T1098.001 via
  CloudTrail". Do NOT use as a posture-at-rest access-key inventory check, to
  infer console-password or login-profile creation, or to claim every AWS
  identity-pivot path. This first slice only covers successful
  `CreateAccessKey` operations.
purpose: Detect successful AWS IAM `CreateAccessKey` API calls against IAM users from OCSF 1.8 API Activity records emitted by ingest-cloudtrail-ocsf. Emits an OCSF 1.8 Detection Finding (class 2004) tagged with MITRE ATT&CK T...
capability: detect
capabilities:
  read_findings: false
  read_inventory: false
  read_audit_log: true
  write_findings: true
  outbound_http: false
  shell_exec: false
persistence: none
telemetry: stderr_jsonl
privilege_escalation: none
license: Apache-2.0
approval_model: none
execution_modes: jit, ci, mcp, persistent
side_effects: none
input_formats: ocsf
output_formats: native, ocsf
concurrency_safety: stateless
compatibility: >-
  Requires Python 3.11+. Read-only — consumes OCSF 1.8 API Activity records
  from stdin/file and emits OCSF 1.8 Detection Finding 2004 to stdout. No AWS
  SDK; pairs with ingest-cloudtrail-ocsf upstream.
metadata:
  author: msaad00
  homepage: https://github.com/koda-ai-studio/cloud-ai-security-skills
  source: https://github.com/koda-ai-studio/cloud-ai-security-skills/tree/main/skills/detection/detect-aws-access-key-creation
  version: 0.1.0
  frameworks:
    - OCSF 1.8
    - MITRE ATT&CK v14
  cloud: aws
  capability: read-only
---

# detect-aws-access-key-creation

Detector for new AWS IAM user access keys created through CloudTrail.
This is the first honest shipped AWS IAM-user persistence slice after the
role-session-centric depth in `detect-lateral-movement`.

## Use when

- You stream CloudTrail through `ingest-cloudtrail-ocsf` and want near-real-time findings on new IAM user access keys
- You want a narrow, high-confidence AWS persistence detector for additional cloud credentials
- You are closing the first AWS IAM-user / access-key gap under the ATT&CK roadmap without over-claiming login-profile or temporary-credential coverage

## Do NOT use

- As a posture-at-rest access-key inventory or age check; use [`cspm-aws-cis-benchmark`](../../evaluation/cspm-aws-cis-benchmark/)
- To infer console-password creation or login-profile changes; that is a separate follow-on detector
- To claim every AWS temporary-credential or IAM-user pivot path; this first slice is only `CreateAccessKey`

## Rule

A finding fires on every successful CloudTrail event from `ingest-cloudtrail-ocsf` where:

1. `api.operation` is `CreateAccessKey`
2. `status_id == 1`
3. request parameters resolve a target IAM username

## Filtering and failures

Unrelated API operations, failed `CreateAccessKey` calls, and events from an
explicitly different producer are nonmatches. Empty input is also valid.
These cases exit successfully without findings.

Malformed JSON, non-object rows, upstream `skill_error` envelopes, missing
producer identity, and invalid CloudTrail API Activity shapes reject the batch.
A successful `CreateAccessKey` record without a target username or usable event
time also rejects the batch: this detector cannot fully evaluate it. This does
not mean the underlying AWS call was invalid.

The CLI validates the complete batch before emitting findings. A rejected batch
exits 1 and emits only a payload-free `skill_error` envelope on stdout, with a
matching error on stderr; MCP reports `isError: true`. Python callers receive
`ContractError` and must finish iteration before publishing results. CLI batches
are buffered in memory; persistent callers should supply finite batches.

## OCSF output

OCSF 1.8 Detection Finding (class 2004), severity HIGH (`severity_id=4`), with:

- `finding_info.attacks[].tactic.uid = TA0003` (Persistence)
- `finding_info.attacks[].technique.uid = T1098` (Account Manipulation)
- `finding_info.attacks[].sub_technique.uid = T1098.001` (Additional Cloud Credentials)
- `observables[]` including `target.name`, `account.uid`, `region`, `actor.name`, and `api.operation`

The native projection (`--output-format native`) keeps the target IAM user and
actor/account context in a flatter shape.

### Source reference

When the input has a usable `metadata.uid`, `evidence.source_event` contains
its exact `uid`, `producer` (`ingest-cloudtrail-ocsf`), recipient `account_uid`,
and `region`. Native output carries the same object as `source_event`.
The SARIF converter preserves it as `result.properties.evidence.source_event`.
Use this reference with the finding time to locate the normalized input event;
retain the original log separately. No request body, response body, or actor
session credentials are copied into this reference.

The ingester uses CloudTrail `eventID` when available and a deterministic fallback
otherwise. A fallback UID identifies normalized input; it is not a CloudTrail
event ID or proof of global uniqueness. Neither kind proves source authenticity,
collection completeness, or malicious intent. Account and region may be empty
when absent upstream; they are not inferred from the actor's account.

Missing, null, empty, or space-only input UIDs omit the reference without suppressing a
finding. A supplied UID must be a printable string of at most 1,024 characters;
other values reject a matching record with a payload-free contract error and
the CLI rejects the complete batch. Source event UIDs are never truncated.

### Finding identity and migration

Finding UIDs now use `aakc-v2-` followed by 32 hexadecimal characters. They hash
an unambiguous JSON array containing the detector/version, AWS producer,
recipient account, region, source event UID, target username, actor name, and
event time. Otherwise identical events in different known accounts or regions
therefore receive different IDs. Replaying identical input retains its ID in
native, OCSF, and SARIF output. Matching rules, severity, and source references
are unchanged.

**Breaking identity change:** existing `aakc-<16 hex>` IDs are not preserved.
Consumers that deduplicate, suppress, or join by finding UID must handle the
new namespace before replaying old inputs. Reprocess retained input for an
explicit old-to-new mapping; do not join on the old UID alone, because distinct
scopes could share it. No automatic migration or legacy alias is emitted.
Missing account, region, or event IDs remain missing; scoped hashing cannot
recover absent evidence or distinguish identical incomplete inputs. An ID is
not proof of source authenticity or global uniqueness.

## Run

```bash
set -o pipefail

# CloudTrail -> ingest -> detect (default OCSF output)
python skills/ingestion/ingest-cloudtrail-ocsf/src/ingest.py raw.jsonl \
  | python skills/detection/detect-aws-access-key-creation/src/detect.py \
  > findings.ocsf.jsonl

# Native projection
python skills/detection/detect-aws-access-key-creation/src/detect.py findings-input.jsonl --output-format native
```

## See also

- [`ingest-cloudtrail-ocsf`](../../ingestion/ingest-cloudtrail-ocsf/) — upstream ingester
- [`detect-lateral-movement`](../detect-lateral-movement/) — AWS role-session pivot coverage
- [`cspm-aws-cis-benchmark`](../../evaluation/cspm-aws-cis-benchmark/) — posture-at-rest AWS credential hygiene
