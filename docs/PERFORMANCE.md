# Performance — cold-start vs warm-pool

Most skills shipped here are short-lived CLIs. The MCP wrapper spawns one
fresh `python` process per `tools/call`, the skill imports its cloud SDK,
does its work, and exits. That model is the right default — it keeps the
trust envelope tight (RLIMIT, env scrub, optional sandbox wrap re-apply
to every call) and stateless.

Repeated invocations pay interpreter and SDK import costs. A warm worker can
amortize those costs, but it cannot remove provider API latency, pagination or
rate limits. Measure the selected skill and credential scope before enabling it.

## Opt-in persistent-worker pool

Operators who run the evaluation-layer benchmarks in a hot loop can opt
in to a process-local pool that keeps one interpreter warm per skill
name and pipes JSON-RPC `tools/call` messages over stdin/stdout per
invocation:

```bash
export CLOUD_SECURITY_MCP_WORKER_POOL=on
```

The pool is **off by default**. Operators who don't set the env var see
no behavioural change — the wrapper still spawns one fresh subprocess
per call.

### What's wired today

The pool currently warms five evaluation-layer skills:

- `cspm-aws-cis-benchmark`
- `cspm-gcp-cis-benchmark`
- `cspm-azure-cis-benchmark`
- `k8s-security-benchmark`
- `container-security`

These skills can benefit when invoked repeatedly; controls within a single
invocation already share that invocation’s imports. Other skills can opt in later
by adding a `worker_mode: true` line to their `SKILL.md` frontmatter
and the four-line `--worker` block to their entrypoint (see
`skills/_shared/worker_harness.py`).

### Measure before tuning

A first warm call still starts an interpreter; later calls may reuse imports.
The gain depends on the workload. Credential-free early failures do not measure
a complete cloud assessment, and this repo does not publish a credentialed
cold/warm speedup guarantee. Same-skill warm calls serialize within their deadline.

Use the reproducible [engineering review](ENGINEERING_REVIEW.md#scale-and-performance)
and [runtime profiles](RUNTIME_PROFILES_SKILLS.md) for local measurement, then
qualify provider API work separately. Record revision, environment, input scope,
wall time, peak RSS and error/retry rates with each comparison.

### Knobs

| Env var | Default | What |
|---|---|---|
| `CLOUD_SECURITY_MCP_WORKER_POOL` | unset (off) | Truthy values: `1`, `true`, `yes`, `on`. |
| `CLOUD_SECURITY_MCP_WORKER_IDLE_SECONDS` | 300 | A worker idle longer than this is killed on the next dispatch and re-spawned cold next call. |
| `CLOUD_SECURITY_MCP_WORKER_MAX_BYTES` | 10485760 (10 MB) | Single-call output cap. Warm workers share this UTF-8 byte budget across captured stdout and stderr; their serialized reply is also capped. One-shot children cap stdout and stderr separately. An overflowing child is killed. Either way the call returns exit 1 with a diagnostic. |

### What the pool does NOT change

- **Trust envelope.** RLIMIT_AS / FSIZE / NPROC / CPU still apply — the
  worker process is the one that hits them. Env scrubbing is applied at
  spawn time. Sandbox wrap (`bwrap` / `sandbox-exec`) composes by
  construction; the worker is launched inside the wrapper just like a
  one-shot call.
- **Audit envelope.** One `mcp_tool_call` audit event per resolved tool
  call, identical fields to the one-shot path. The new
  `worker_mode_used: bool` field marks calls that took the warm path.
- **Cross-call state.** The worker is reused as a latency optimisation,
  not a contract for cross-call state. Skills that mutate module-level
  state between calls do so at their own contract risk and should not
  opt in.

### Identity, credentials and admission

Warm workers receive fresh `SKILL_*` caller, approval and correlation context
for each call. The harness clears absent fields and restores its prior context
afterward. Credentials and other environment configuration are hashed for reuse
comparison; a change restarts the interpreter before the next call. No secret
values or environment digests are emitted to callers.

Same-skill calls serialize within their timeout budget. The parent enforces the
remaining deadline around pipe writes and reads; it kills a stalled worker and
allows the next call to start fresh. Reply headers are capped at 8 KiB before
allocation. Warm-worker stdout and stderr share a capture budget enforced before
retaining each write, including UTF-8 multibyte text. Overflow discards partial
output and kills the worker even if the skill catches the write exception.
Idle reaping skips workers with an active call.

SSE and webhook rate/concurrency limits apply **per server process**, not across
replicas. Keep aggregate admission within downstream quotas or add an
operator-managed shared gateway limit. HTTP retries honor `Retry-After` without
shortening it; waits beyond the synchronous budget return to the caller for
scheduling. See [runtime profiles](RUNTIME_PROFILES.md) for synthetic evidence.

### Failure modes

- **Output overflow.** A single call producing more than
  `CLOUD_SECURITY_MCP_WORKER_MAX_BYTES` across captured stdout and stderr,
  or in its serialized reply, kills the worker. The
  current call returns exit 1 with stderr explaining the cap; the next
  call re-spawns cold.
- **Deadline.** Queue wait and execution are bounded. A stalled worker is killed and the wrapper returns a timeout error; the next call can recover.
- **Worker crash.** A worker that exits between calls is detected on
  the next dispatch — the pool reaps the corpse, returns the call as
  exit 1, and the call after that re-spawns fresh.
- **Idle TTL.** Workers with no recent calls are killed on the next
  dispatch. Tune `CLOUD_SECURITY_MCP_WORKER_IDLE_SECONDS` for tighter
  or looser holds.
- **Process exit.** An `atexit` hook reaps every warm worker on normal
  interpreter shutdown so the wrapper does not leak warmed
  interpreters.

## Library and webhook output capture

`SkillsClient(max_output_bytes=10485760)` and `WEBHOOK_MAX_OUTPUT_BYTES`
(default `10485760`) cap each child's stdout and stderr separately, including
webhook sink subprocesses. Limits must be positive integers. The byte runner
supports POSIX (Linux/macOS); other platforms fail closed before execution.
MCP keeps its existing transport-specific setting and non-POSIX behavior.

The shared runner checks bytes before retaining them, enforces one I/O/wait
deadline, and cleans up the invocation's process group. Binary bytes and line
endings are preserved for library/webhook callers. MCP retains text decoding.
Overflow discards both partial streams and returns exit 1 with a fixed diagnostic.
A webhook ingest overflow returns HTTP 502 and does not invoke sinks. A sink
failure can follow a partial external write: inspect delivery before retrying.

These are per-child capture limits, not whole-process RSS guarantees. Parsing,
response serialization, concurrent requests and downstream clients add memory.
Keep request/batch and aggregate admission limits; raising a capture limit is
an operator sizing decision. No new thread pool or service is introduced.

## Lateral-movement candidate retention

The CLI feeds its JSONL iterator directly into the correlator, which discards
unrelated records during its single input pass;
it does not retain a normalized copy of the entire export. A deterministic
retention regression feeds 2,000 unrelated events and permits at most three
live raw events through both the CLI and direct detector entry points, alongside existing exhaustive-result and dense-scaling tests.

This reduces avoidable memory pressure on mixed audit streams without workers,
threads or dependencies. It does not bound candidate or finding counts and
is not an infinite-stream algorithm. Keep account/time-window partitioning.
Lower retained memory is not a measured cloud-bill reduction; queue, storage,
provider API and operator costs remain deployment-specific.
