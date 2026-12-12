# Upgrade to 0.17

This pre-1.0 minor release includes incompatible changes since 0.16.0. Preserve
raw events and existing findings before replay. Test a finite sample in separate
output storage before switching production consumers. Upgrades from 0.15.x also
need the [0.16 migration](MIGRATION_0_16.md).

## Finding identities and network decisions

Lateral-movement UIDs now begin `det-lm-v2-` and include provider/account scope.
Do not join old and new findings by UID or treat replay-generated UIDs as new
incidents automatically. Reconcile using source event references and explicit
account/provider context; migrate suppressions and deduplication rules before
replay. Keep the old IDs for audit history. See the
[detector contract](../skills/detection/detect-lateral-movement/SKILL.md).

AWS VPC, GCP VPC and Azure NSG flow ingestion now emits OCSF Network Activity
`activity_id: 6` (Traffic), including denied flows. Previously these were reported
as activities such as Listen (`7`). Update filters to use `action_id`: `1` allowed,
`2` denied, `3` observed without an explicit decision. Do not infer allow from a
missing GCP decision. Reprocess raw logs for corrected mappings; source event UIDs
remain stable, so account for deduplication when replacing normalized rows.

Lateral-movement detection excludes explicit denied flows and unsuccessful
identity pivots. Findings and counts can therefore change after replay. Missing
identity-operation status retains the documented compatibility behavior; it is
not proof that an operation succeeded. Malformed batches now fail instead of
silently producing partial detections with exit status zero.

## MCP, library and webhook callers

Standard newline-delimited JSON-RPC works over stdio. Legacy Content-Length
framing remains supported; do not mix framings within a connection. Use
`uv run python scripts/check_mcp_setup.py` to check local initialization and tool
discovery without executing cloud operations.

Wire JSON rejects duplicate members, non-finite/overflowed numbers and nesting
beyond 64 container levels. Correct custom encoders instead of retrying malformed
requests. Existing body limits still apply.

Warm-worker output is bounded before capture. Library and webhook subprocess
stdout/stderr default to 10 MiB **per stream**, and those two surfaces require
POSIX. Oversized output fails; it is not a complete result. Split batches or set
`SkillsClient.max_output_bytes` / `WEBHOOK_MAX_OUTPUT_BYTES` deliberately. MCP's
own transport and worker limits remain separate.

Webhook replay protection fails closed at capacity. Follow the receiver's retry
and capacity guidance; do not disable replay protection to recover throughput.
Per-process caches do not establish shared protection across replicas.

## Source adapters and exports

S3 Select `fetch_rows` is now an iterator. Python callers should consume it once
and close it if stopping early; use `list(...)` only for deliberately bounded
results. Each JSONL record is limited to 1 MiB excluding the newline. Source CLIs
can emit earlier rows before failure: enable shell `pipefail`, inspect exit
status, and stage output before marking a query complete.

Source errors no longer copy provider exception text into stderr. Structured
logging (`SKILL_LOG_FORMAT=json`) retains the exception type. Independently
emitted SDK logs are outside that adapter-level protection.

SARIF keeps the primary rule ID and one result per finding. All supplied mappings
and versions are retained in `result.properties.mitre_attacks`. ATLAS tags now use
`mitre/atlas` rather than `mitre/attack`; update tag-based filters for AML IDs.
Custom properties may not be shown by every SARIF consumer.

## Verify before switching

1. Verify the signed tag and release assets using [INSTALL.md](INSTALL.md).
2. Install the frozen dependency groups for your execution surface.
3. Run `uv run make demo` and the [offline demos](OFFLINE_DEMOS.md) in new output
   directories. Inspect findings and receipts; synthetic success is not production
   precision or capacity evidence.
4. Replay a representative bounded sample. Compare event decisions, source
   references, finding IDs, counts and exported mappings with analyst expectations.
5. Test malformed input, timeouts, output overflow and retry recovery in your
   deployment. Keep destructive remediation in dry-run until separately approved.

Rollback means selecting the previous tag and its lockfile, plus restoring
compatible consumer filters and deduplication state. Do not rewrite audit history
or assume 0.16 and 0.17 output identities are interchangeable.
