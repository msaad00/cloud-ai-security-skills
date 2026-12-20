![Cloud AI Security Skills — 134 deterministic security skills. OCSF on the wire. MCP-ready. HITL-gated writes.](docs/images/hero-banner.svg)

<p align="center">
  <a href="https://github.com/koda-ai-studio/cloud-ai-security-skills/actions/workflows/ci.yml?query=branch%3Amain"><img alt="CI" src="https://github.com/koda-ai-studio/cloud-ai-security-skills/actions/workflows/ci.yml/badge.svg?branch=main"></a>
  <a href="CHANGELOG.md"><img alt="Version" src="https://img.shields.io/badge/version-0.18.0-0ea5e9"></a>
  <a href="LICENSE"><img alt="License" src="https://img.shields.io/badge/license-Apache_2.0-blue"></a>
  <a href="https://www.python.org/downloads/"><img alt="Python 3.11+" src="https://img.shields.io/badge/python-3.11+-blue"></a>
  <a href="https://schema.ocsf.io/1.8.0"><img alt="OCSF 1.8" src="https://img.shields.io/badge/OCSF-1.8-22d3ee"></a>
  <a href="docs/COVERAGE_SNAPSHOT.md"><img alt="Coverage gated" src="https://img.shields.io/badge/coverage-CI_gated-0f766e"></a>
</p>

<p align="center"><strong>Cloud and AI security, from investigation to response.</strong> 134 composable skills for ingestion, detection, posture checks, and controlled remediation. Run locally, in CI, or through MCP.</p>

[Quickstart](#quickstart) · [Skills](#skills-at-a-glance) · [Architecture](#architecture) · [Agent setup](#agent-and-mcp-integrations) · [Evidence and limits](#evidence-and-operating-limits)

This README describes `main`. Tagged releases may lag these changes; check the
[changelog and migration notes](CHANGELOG.md) before upgrading or replaying stored findings.

## Quickstart

No cloud credentials needed — the demo replays a synthetic CloudTrail fixture.

```bash
git clone https://github.com/koda-ai-studio/cloud-ai-security-skills.git
cd cloud-ai-security-skills
uv sync --frozen             # install uv first: https://docs.astral.sh/uv/
uv run make demo             # ingest -> detect -> SARIF, then prints the findings
```

**Expected result:** four input events produce one finding, `AWS IAM access key created`,
with SARIF rule `T1098`. The report is written to
`$TMPDIR/cloud-security-demo.sarif` (`/tmp` when `TMPDIR` is unset).

<picture>
  <source media="(max-width: 600px)" srcset="docs/images/access-key-walkthrough-mobile.svg">
  <img src="docs/images/access-key-walkthrough.svg" width="960" alt="Synthetic example: role session alice successfully calls CreateAccessKey for IAM user bob. A rule match does not establish malicious intent.">
</picture>

A legitimate key rotation also matches this rule; a finding alone does not
establish compromise. The [walkthrough](docs/WALKTHROUGH.md) explains this
annotated example, the pipeline and the investigation steps. Each stage reads
stdin and writes stdout. See [installation](docs/INSTALL.md) for cloud SDK groups.

Try [MCP prompt injection and cloud lateral-movement demos](docs/OFFLINE_DEMOS.md)
with just Python—no credentials or cloud SDKs. Each produces local findings,
SARIF, and a checked evidence receipt.

## Skills at a glance

<table width="100%">
<tr>
<td width="50%"><strong>Ingest: 25</strong><br>Normalize cloud and SaaS logs into OCSF 1.8.</td>
<td width="50%"><strong>Detect: 71</strong><br>Apply deterministic rules and emit OCSF findings.</td>
</tr>
<tr>
<td><strong>Discover: 5</strong><br>Inspect assets and identities without changing them.</td>
<td><strong>Evaluate: 12</strong><br>Assess posture against declared benchmark checks.</td>
</tr>
<tr>
<td><strong>Sources: 4</strong><br>Read warehouse data for analysis and replay.</td>
<td><strong>Remediate: 12</strong><br>Plan response and apply through approved workflows.</td>
</tr>
<tr>
<td><strong>Output: 3</strong><br>Send results to S3, Snowflake or ClickHouse.</td>
<td><strong>View: 2</strong><br>Export findings as SARIF or Mermaid diagrams.</td>
</tr>
</table>

Coverage by provider and framework: [`docs/COVERAGE_SNAPSHOT.md`](docs/COVERAGE_SNAPSHOT.md). Vendor ingest matrix: [`docs/INGEST_COVERAGE.md`](docs/INGEST_COVERAGE.md).

## Architecture

<picture>
  <source media="(max-width: 600px)" srcset="docs/images/runtime-architecture-mobile.svg">
  <img src="docs/images/runtime-architecture.svg" width="960" alt="Choose CLI, MCP, webhook or library execution with distinct controls and operator responsibilities.">
</picture>

The skill contract is shared; runtime protections are surface-specific. MCP
rejects write-capable `--apply` calls at its boundary, even with approval metadata.
The Python library also keeps writes in safe mode. The webhook accepts only
allowlisted atomic ingesters and can forward results to configured sinks.
Approved remediation uses the skill's documented CLI or provider workflow.
See the [runtime boundary table](docs/ARCHITECTURE.md#runtime-boundaries).

`persistent` means a skill can run inside a long-lived workflow. It does not
install a scheduler: the repo ships reference runners, and operators configure
queues, credentials, storage, monitoring, and re-verification.

For design tradeoffs, scale, cost and reproducible checks, start with the
[engineering review](docs/ENGINEERING_REVIEW.md). The
[architecture guide](docs/ARCHITECTURE.md) explains deployment boundaries.

## Evidence and operating limits

- **Mapping integrity:** [pinned ATT&CK and ATLAS catalogs](skills/detection-engineering/frameworks/README.md) check IDs, names, tactic relationships and retirement. OCSF fixtures are replayed through the wire-contract validator.
- **Detection evidence:** framework tags identify rule mappings, not full ATT&CK
  or ATLAS coverage. The [quality gate](skills/detection-engineering/golden/README.md)
  uses synthetic positives and negatives; it does not establish production precision.
- **Delivery:** cloud runners checkpoint only after broker acknowledgement.
  Retries and concurrent deliveries can produce duplicates; consumers must deduplicate
  by finding UID. Configure retention, retries and DLQs using the
  [runner contracts](runners/README.md).
- **Bounded execution:** MCP and webhook admission limits cap concurrent work and request bursts. Warm workers enforce deadlines, isolate per-call identity context, and restart when credentials or runtime configuration change. Limits apply per process; see [performance controls](docs/PERFORMANCE.md).
- **Capacity:** [runtime profiles](docs/RUNTIME_PROFILES.md) distinguish local tests
  from provider evidence. Validate throughput and failure recovery in your deployment.

## Agent and MCP integrations

[Try three local OpenClaw, Claude Code and Codex workflows](integrations/openclaw/README.md)
or [review MCP alerts alongside Agent-BOM and GRC Lake evidence](docs/KODA_WALKTHROUGH.md).
See the [v0.18 migration notes](CHANGELOG.md) for the updated vendor identifier.

Use the [agent quickstart](docs/AGENT_QUICKSTART.md) to connect Claude, Codex,
Cursor or another MCP client to the local server. Optional
[native skill adapters](docs/NATIVE_SKILLS.md) provide discovery instructions
backed by the same MCP tools.

For application integration, use the [Python client](skills/_shared/library.py)
or [agent examples](examples/agents/). For event-driven execution, start with
[reference runners](runners/) and their deployment requirements.

## Use it on your data

The [adoption pilot](docs/ADOPTION_PILOT.md) walks through choosing a source,
checking findings against analyst expectations, and testing failure recovery.
[ClickHouse](docs/CLICKHOUSE_DATA_LAKE.md) and
[Snowflake](docs/SNOWFLAKE_DATA_LAKE.md) guides cover storing and replaying
results in an operator-owned warehouse. Persistence is explicitly configured;
a detector invocation does not store its output automatically.

## Explore further

- [Skill catalog](docs/SKILL_INDEX.md) — choose a tool and read its contract.
- [Framework coverage](docs/FRAMEWORK_COVERAGE.md) — inspect ATT&CK, ATLAS and benchmark mappings.
- [SOC workflows](docs/HARNESS.md) — compose investigation and approved response.
- [Security policy](SECURITY.md) and [controls](SECURITY_BAR.md) — understand safeguards and reporting.
- [Documentation index](docs/README.md) — find installation, testing, supply-chain and operating guides.

## Roadmap · contributing

[Roadmap](docs/ROADMAP.md) · [Contributing](CONTRIBUTING.md) · [Apache 2.0](LICENSE)

Companion scanner: [agent-bom](https://github.com/koda-ai-studio/agent-bom).
