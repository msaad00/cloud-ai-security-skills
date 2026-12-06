# Architecture

This repository ships composable security skills, a local MCP access layer,
and reference runners. The per-skill `SKILL.md` is the execution contract;
this guide describes the shipped boundaries and the responsibilities that
remain with the operator. It does not describe a hosted, multi-tenant service.

## Design principles

- Keep deterministic transformations local. Ingest, detect and view process
  supplied evidence; discovery, evaluation and source adapters may read APIs.
- Declare side effects. Remediation and output sinks have explicit write
  contracts, dry-run behavior and approval requirements.
- Share bounded utilities through `skills/_shared/`. Compose skills through
  their documented wire formats rather than importing another entrypoint.
- Preserve evidence and stable finding identity. Execution timestamps and live
  provider observations may vary; never manufacture missing evidence.
- Fail closed on unsupported API shapes, unsafe destinations and unauthorized
  write paths. Never expand IAM grants to make a test pass.

## Layer model

The seven skill layers live under `skills/`. Query packs and runtimes sit
around them; they do not imply extra detection or persistence guarantees.

| Layer | Shipped purpose | Side-effect boundary |
| --- | --- | --- |
| Ingestion | 25 ingesters and four source adapters | Normalization is local; source adapters read external stores |
| Discovery | Five inventory and planning skills | Provider reads and documented exports |
| Detection | 71 shipped detectors (deterministic) | Read supplied evidence; emit findings |
| Evaluation | 12 posture / benchmark families | Provider reads; any remediation follows its explicit contract |
| View | Two converters | SARIF and Mermaid exports |
| Remediation | 12 controlled write bundles | Per-skill dry-run, approval, target and audit checks |
| Output | Three append-only sinks | Explicit writes to provisioned S3, Snowflake or ClickHouse destinations |

See the [catalog](SKILL_INDEX.md) and generated
[framework coverage](FRAMEWORK_COVERAGE.md) for individual bundles. Framework
mapping is declared coverage, not proof of operational detection accuracy.

### OCSF applicability by layer

OCSF 1.8 is the interoperability format for ingestion and detection, not a
universal format for every output. Detectors emit Detection Finding `2004`.
Evaluation defaults to native output, with Compliance Finding `2003` where
supported. Discovery may emit native, CycloneDX or bridge records. Remediation
emits native plans/actions/verification. Sinks emit native `sink_result`
receipts, not invented OCSF self-audit events. View converters emit their
selected downstream format.

Use [OCSF_CONTRACT.md](../skills/detection-engineering/OCSF_CONTRACT.md),
[CANONICAL_SCHEMA.md](CANONICAL_SCHEMA.md) and
[DATA_FLOW.md](DATA_FLOW.md) for exact schema and identity rules.

## Runtime boundaries

<picture>
  <source media="(max-width: 600px)" srcset="images/runtime-architecture-mobile.svg">
  <img src="images/runtime-architecture.svg" width="960" alt="Four execution paths with distinct controls: direct CLI and queues, MCP, webhook, and Python library.">
</picture>

| Surface | Actual execution path | Controls and limits |
| --- | --- | --- |
| CLI / CI | Calls a selected entrypoint directly | Skill-local validation; caller owns credentials, timeouts, retries and output handling |
| Event runners | Provider event → bounded reference pipeline | Provider-specific checkpoints, retries and failure handling; inspect the selected runner |
| MCP stdio / optional SSE | Registry → argument policy → guarded child process | Allowlist, safe-write gate, timeout, output cap, resource limits; optional sandbox and configured audit chain |
| Webhook | Authenticated allowlisted atomic ingester → optional sink fan-out | Request byte limit, admission budget, child output cap and timeout; separate request audit |
| `SkillsClient` | Registry command in a child process | Allowlist, safe-write gate, output cap, timeout, POSIX resource limits, optional sandbox, audit callback or stderr |

MCP and `SkillsClient` refuse write-capable apply calls even when approval
metadata is supplied. They do not delegate to the same execution function.
On POSIX, library and webhook children share MCP’s bounded pipe runner, with
separate 10 MiB stdout/stderr defaults. They do not inherit its chained audit
sink. Their byte runner fails closed on non-POSIX hosts. Capture limits bound
buffered bytes, not total application RSS or downstream response copies.
See [MCP_TRANSPORT.md](MCP_TRANSPORT.md),
[RUNTIME_ISOLATION.md](RUNTIME_ISOLATION.md) and the
[webhook README](../runners/webhook-receiver/README.md) for configuration.

`persistent` means a skill can run inside a long-lived orchestration loop. It
does not mean the skill installs a daemon or scheduler. The operator supplies
queue policy, credentials, retention, observability and deployment-wide quotas.

## Concurrency and scale

Most atomic ingesters synchronously parse records. HTTP surfaces use async
request handling and offload blocking subprocess work to threads. Threads keep
the event loop responsive; they do not make CPU-bound parsing parallel.

Scale CPU-heavy work with separate worker processes or provider queue consumers,
using bounded batches and explicit concurrency. Keep related events together
for windowed detectors; partitioning a principal's sequence can miss a burst.
Checkpoints and retries must preserve the selected detector's event-time and
ordering assumptions. Inspect individual implementations: JSONL input alone does
not prove constant memory, and some detectors retain a window or batch state.

Set admission budgets from measurements of the complete chain: payload bytes,
normalization, detector state, child output, sink latency and retry amplification.
Use p50/p95 latency, RSS, accepted/rejected requests and recovery observations.
Synthetic local benchmarks exercise bounded controls; production capacity needs
representative logs, real destination latency and deployment topology. Multi-worker
budgets multiply per-process limits. Avoid unlimited thread pools or unbounded
queues; backpressure should be visible to the producer.

## Shipped directory layout

```text
skills/
  ingestion/       # ingest-* and source-* bundles
  discovery/
  detection/
  evaluation/
  remediation/
  view/
  output/          # sink-s3-jsonl, sink-snowflake-jsonl, sink-clickhouse-jsonl
  _shared/         # common contracts and helpers
  detection-engineering/  # golden fixtures, schemas and scoring
mcp-server/        # registry, dispatch, transports and tests
runners/
  aws-s3-sqs-detect/
  gcp-gcs-pubsub-detect/
  azure-blob-eventgrid-detect/
  webhook-receiver/
  mcp-sse/
packs/             # destination-specific DDL and query packs
examples/          # compositions and agent examples
```

The three cloud runners are reference templates, not a universal streaming
engine. See [runners/README.md](../runners/README.md) and each runbook for exact
acknowledgement, dead-letter and audit behavior. No `sinks/` top-level directory
or generic S3-to-Snowflake runner is required by this architecture.

## Persistence and replay

A sink receives JSONL and writes to an explicitly provisioned destination.
Default to `--dry-run`; `--apply` is the explicit sink CLI write flag. Validate
destination identifiers before network calls, use parameterized SQL, preserve
native receipts and surface nonzero exits. Pipeline-level sink approval follows
[HITL_POLICY.md](HITL_POLICY.md).

Append-only does not imply exactly-once delivery. Stable finding UIDs enable
consumer deduplication; they do not automatically turn database inserts into
MERGE operations. A timeout may leave an unknown write outcome. Inspect receipts
and destination state before replay; account for partially successful fan-out.
The operator owns retention, encryption, tenant isolation and deduplication
unless the selected implementation explicitly supplies and tests them. See
[SINK_CONTRACT.md](SINK_CONTRACT.md) and [SIEM_INDEX_GUIDE.md](SIEM_INDEX_GUIDE.md).

## Investigation, approval and verification

<picture>
  <source media="(max-width: 600px)" srcset="images/closed-loop-flow-mobile.svg">
  <img src="images/closed-loop-flow.svg" width="960" alt="Review evidence, plan in dry-run, obtain approval, apply through an authorized path, retain audit evidence, and separately verify the result.">
</picture>

A detector match is a review input. Validate source evidence, scope, expected
administration and target identity before selecting a compatible response.
The [ARTEX-informed runbook](ARTEX_INVESTIGATION.md) demonstrates this routing
without attributing generic cloud behavior to a particular tool.

For remediation, preserve the per-skill approver count, incident or maintenance
window, protected-resource deny lists and grace periods. AWS IAM departures
must use S3 → EventBridge → Step Functions; never start the state machine directly
or manually insert worker audit rows. A successful action without its required
audit record is a failure requiring investigation.

Reverification is a separate scheduled action for supported response pairs.
`VERIFIED` means expected state at check time; `DRIFT` means mismatch;
`UNREACHABLE` leaves state unknown. Operators connect the workflow and retain the
specified evidence. The diagram does not install orchestration. See
[REMEDIATION_VERIFICATION.md](REMEDIATION_VERIFICATION.md).

## Extending the repo

Add a skill under its layer with `SKILL.md`, official `REFERENCES.md`, a supported
entrypoint, tests and synthetic fixtures. Read [SKILL_CONTRACT.md](SKILL_CONTRACT.md)
and neighboring bundles first. Validate metadata, wire schemas, guardrails and
optional MCP schemas; regenerate affected indexes using the repo scripts.

A new sink belongs in `skills/output/sink-<name>-jsonl/` and follows the native
receipt contract. A new runner belongs in `runners/` with documented source,
destination, acknowledgement, retry, cancellation, capacity and failure behavior.
Exercise real local entrypoints in dry-run and mocked failure paths before
separately qualifying live cloud behavior. Do not introduce telemetry or IAM
grants as incidental implementation changes.

MCP discovers only supported repo-owned entrypoint shapes. Verify `tools/list`
and `tools/call` behavior; adding a directory alone does not prove wrapper parity.
See [mcp-server/README.md](../mcp-server/README.md),
[SCHEMA_VERSIONING.md](SCHEMA_VERSIONING.md) and [ROADMAP.md](ROADMAP.md).

## Agent orchestration

Agents select tools; deterministic entrypoints own detection and normalization.
Host permissions own delegation and credentials. See [AGENT_DESIGN.md](AGENT_DESIGN.md)
for bounded subagent work, evidence handoffs and the remaining qualification gaps.
