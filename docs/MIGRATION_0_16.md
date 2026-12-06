# Upgrading to 0.16.0

This release changes managed-finding identity, GuardDuty mappings, and MCP
context validation. It does not migrate stored data automatically. Keep the
original source records and the previous release available until verification
is complete. Upgrades from before 0.15.0 also require the access-key finding-ID
migration documented in the [changelog](../CHANGELOG.md).

## Managed-finding IDs

`finding_info.uid` (OCSF) and `finding_uid` (native) now use 32 hexadecimal
characters of SHA-256 instead of eight. Replay of the same source identity is
stable; the old and new IDs are different even when both represent one finding.

| Source | New prefix | Identity inputs |
|---|---|---|
| GuardDuty | `det-gd-v2-` | Account ID, region, GuardDuty finding ID |
| Security Hub | `det-shub-v2-` | AWS account ID, product ARN, ASFF finding ID |
| GCP SCC | `det-scc-v2-` | Fully qualified SCC finding name |
| Azure Defender | `det-defender-v2-` | Subscription, region, alert ID (or name); without either ID, resource ID, title and normalized event time replace the alert ID |

Use the shipped ingester to compute the new IDs; do not extend an old digest
with zeroes or infer source identity from an old hash. GuardDuty, Security Hub
and Defender hash compact JSON arrays; SCC hashes its source name directly.
Provider IDs must be nonblank printable strings of at most 4,096 characters.
Malformed IDs are rejected. Defender retains its documented absent-ID fallback.

1. Inventory deduplication keys, suppressions, incident joins and dashboards
   that use the old finding UID. Preserve their existing records.
2. Reprocess a representative set of original source records with 0.16.0 into
   a separate staging destination. Do not trigger response actions from this replay.
3. Build and review an old-to-new UID crosswalk using the provider source ID
   **and its scope** from the table. Source IDs remain in `metadata.uid` and
   `evidence.raw_events[].uid` when present; Security Hub preserves product ARN
   in `evidence.raw_events[].product_arn`. Native output uses `event_uid`.
4. Handle collisions explicitly: one old 32-bit UID can refer to multiple source
   findings. Do not copy a suppression to every new UID without review. If the
   original source/scope is unavailable, mark the match unresolved.
5. Update consumers and crosswalk-backed joins, then replay a small batch twice.
   Confirm stable new IDs and expected dedupe before increasing the batch size.

Defender alerts without a source ID require the original resource, title, scope
and event time for reconciliation; their fallback `metadata.uid` changes too.
Keep schema/release provenance alongside records if old and new versions coexist.

## MITRE and downstream views

- GuardDuty normalization declares ATT&CK `v20.1`. Cloud-log impairment moves
  from T1562.008 / TA0005 to **T1685.002 / TA0112**. Corrected mappings associate
  credential access, discovery and cloud-object collection with their matching
  tactics. Public-access changes to S3 buckets no longer claim the compute
  infrastructure technique T1578.
- Unknown GuardDuty techniques are omitted from tactic-only entries. Consumers
  must tolerate an absent `technique`, rather than expecting an empty UID.
- Security Hub emits each unique provider technique annotation separately from
  tactic-only taxonomy entries. Do not assume the first attack has a technique,
  or that adjacent entries establish a technique/tactic relationship.
- Update technique/tactic/version filters, SARIF baselines and dashboards. Keep
  historical mapping versions intact; this is not a repository-wide v20.1 migration.

See the [pinned taxonomy contract](../skills/detection-engineering/frameworks/README.md)
for validation scope. These mapping corrections do not establish attack attribution.

## MCP and warm workers

Send arrays for `roles`, `allowed_skills`, `approver_ids`, and `approver_emails`;
use strings for singular identity and approval fields. For example:

```json
{"_caller_context":{"user_id":"analyst","roles":["security_engineer"],"allowed_skills":["ingest-cloudtrail-ocsf"]}}
```

String-valued roles or allowlists and array-valued singular IDs now fail
validation. Update custom clients; bundled adapters already use the schema.
Caller metadata is not authentication or proof of approval.

Restart long-lived MCP processes after installing the release. Opt-in warm
workers now enforce queue/execution deadlines, isolate each call's context,
and restart when inherited credentials or environment configuration changes.
Check timeout/error handling in your caller. Admission and rate limits remain
per process; replicas require operator-managed aggregate limits.

## Rollback

Restore the previous checkout and restart long-lived processes. Keep staged
0.16 records separate and retain the crosswalk; rollback does not convert new
UIDs or mappings back to the old format. Do not silently mix both versions
under one deduplication policy.
