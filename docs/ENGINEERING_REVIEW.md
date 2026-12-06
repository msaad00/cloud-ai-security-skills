# Engineering review

A short route through the system's design, evidence and tradeoffs. Start with
one working path rather than the skill count. This is a local tool repository
with optional reference runners, not a hosted SIEM or multi-tenant platform.

## Reproduce the behavior

From a clean checkout with Python 3.11+ and dependencies installed:

```bash
uv sync --frozen
# Choose a new output directory; existing evidence is never overwritten.
uv run python scripts/review_evidence.py --output /tmp/cloud-security-review
```

The command runs the actual CloudTrail ingester, access-key detector and SARIF
exporter on the shipped **synthetic** fixture. It verifies four normalized
events, one finding, source/account/region traceability, repeatable finding
bytes, unrelated-operation and denied-operation nonmatches, and rejection of
a malformed batch without partial event output. It makes no cloud calls and
passes no provider credentials to the children.

Inspect `receipt.json` and the saved stage stdout/stderr. The receipt records
the source commit, whether the checkout was dirty at run start, Python version,
entrypoint hashes, artifact hashes, stage exits and observations. A failed run
returns nonzero and records `status: failed`; never present it as a passing
review. Rerun dirty-checkout evidence from a clean revision before sharing.
Hashes identify bytes; this local receipt is not an independent attestation.

[Follow the analyst investigation](WALKTHROUGH.md) for the meaning of the
finding. An approved key rotation also matches; rule correctness and malicious
intent are different questions.

## Design choices worth reviewing

| Choice | Why it fits this project | Tradeoff / evidence to inspect |
|---|---|---|
| Small Python entrypoints joined by explicit formats | Rules remain inspectable and run without an agent or hosted service | Process startup and serialization cost; [pipeline boundary tests](../tests/integration/test_cloudtrail_failure_integrity.py) |
| OCSF for events/findings; native operational outputs | Interoperability without forcing plans and receipts into an unsuitable schema | Normalization loses source detail; preserve originals and [source references](WALKTHROUGH.md#follow-the-evidence) |
| Deterministic rules; optional agent orchestration | Model output cannot change the detection rule or authorize a write | Detection breadth and noise still need evaluation; [quality gate](../scripts/score_pr_detectors.sh) |
| Separate execution surfaces | Local CLI remains simple; MCP adds bounded execution and policy | Controls are not identical; [runtime boundary matrix](ARCHITECTURE.md#runtime-boundaries) |
| Dry-run response planning and separate verification | Reviewable intent before a controlled change | Approval, execution, audit and verification are separate responsibilities; [HITL policy](HITL_POLICY.md) |
| Append-only sinks with explicit receipts | Simple, inspectable persistence | Not universal exactly-once delivery; inspect partial writes before replay; [sink contract](SINK_CONTRACT.md) |

Detailed architecture and diagrams live in [ARCHITECTURE.md](ARCHITECTURE.md).
[AGENT_DESIGN.md](AGENT_DESIGN.md) explains why skills are tools rather than
subagents, and why caller-provided identity/approval fields are not authority.

## Scale and performance

Keep the local pipeline until measurements justify a runner. Use finite
batches. CPU-heavy normalization/detection scales through independent processes;
async HTTP and threads keep request handling responsive, not CPU parsing faster.
Windowed detection needs consistent correlation partitions. Multiple replicas
multiply per-process admission limits and can exceed downstream quotas.

Measure the existing implementation rather than add a benchmark framework:

```bash
# Real entrypoint, repeated synthetic fixture, 1,000 and 10,000 records.
uv run python scripts/benchmark_runtime_profiles.py \
  --case ingest-cloudtrail-ocsf --output /tmp/cloud-security-runtime.json
# Optional admission/recovery probe; requires the HTTP dependency groups.
uv sync --frozen --all-groups
uv run python scripts/benchmark_ingress_capacity.py \
  --output /tmp/cloud-security-admission.json
```

The first measures local subprocess wall time and peak RSS. Repeated fixtures
are not a representative production workload. The second uses in-process ASGI
requests and simulated worker/sink delays: it tests rejection and recovery,
not real parsing throughput or network capacity. Neither establishes a fleet
SLO. Keep machine, revision, payload distribution and workload scope with results.

For a first sizing estimate, let arrival rate be `λ` events/second, batch size
`B`, average attempt duration `S` seconds, and retry amplification `A` attempts
per batch. Required busy-worker demand is approximately `λ × S × A / B`.
Choose concurrency with headroom, then test bursts, p95 latency, memory, queue
age and destination quotas. Do not extrapolate linearly across a sink bottleneck.
A queue absorbs a finite burst; it does not fix sustained overload.

MCP bounds child output; library/webhook capture still needs equivalent limits.
Until that gap is fixed, use trusted bounded batches on those surfaces and do
not claim a memory bound from request size alone. See [performance controls](PERFORMANCE.md).

## Cost without invented pricing

The deterministic pipeline requires no paid model API. Optional model-based
triage is a separate workload and budget. There is no hosted-service price in
this repo. Estimate costs from measured volume and the operator's actual rates:

- **Compute:** batches × attempts per batch × execution seconds × price per
  second at the selected CPU/memory allocation; add idle capacity if always on.
- **Storage:** retained raw events + normalized events + findings + audit data,
  multiplied by retention and replication. Include requests and retrieval.
- **Data movement and queries:** transferred bytes and warehouse scan/compute
  usage. Running near the data can reduce transfer, not eliminate query cost.
- **Operations:** monitoring, key management, incident review and maintenance.
- **Optional model triage:** calls × input/output tokens × the selected model's
  rates; cap evidence size, retries and fan-out before enabling it.

Report cost per million **input** events alongside monthly cost and the finding
rate. Include failed/retried work and avoid treating a dry-run sink benchmark as
measured cloud cost. No vendor prices or customer savings are asserted here.

## Security and evidence limits

Review [THREAT_MODEL.md](THREAT_MODEL.md), the [MCP argument gate](../mcp-server/src/arg_policy.py),
[bounded process execution](../mcp-server/src/one_shot.py), and
[worker isolation tests](../mcp-server/tests/test_worker_pool.py). Controls depend
on the selected runtime and OS. Provider permissions and deployment identity
remain operator responsibilities; prompts and metadata cannot enforce them.

Before making stronger claims, distinguish these evidence levels:

| Available evidence | What it does not establish |
|---|---|
| Local reproducible fixture and negative tests | Real-world maliciousness, collection completeness or adoption |
| Golden schemas and declared MITRE mappings | Production precision/recall across all detectors |
| CI on an exact commit | Live cloud permissions, configuration or runtime health |
| Synthetic runtime and admission probes | Production scale, availability or tenant fairness |
| Release signatures and provenance | Correctness of every finding or absence of vulnerabilities |

The next useful work is output-bound parity, validated native skill exports,
and representative analyst-reviewed evaluations. Authenticated delegation is
needed if introducing a shared deployment; it is not a reason to build a hosted
control plane now. Use the existing [adoption pilot](ADOPTION_PILOT.md) to collect
real usefulness evidence. No customers, savings, independent review or individual
contribution history are implied by this guide; use actual commits, reviews and
run artifacts when discussing ownership and AI-assisted development.
