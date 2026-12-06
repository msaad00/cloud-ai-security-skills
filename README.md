![Cloud AI Security Skills — 134 deterministic security skills. OCSF on the wire. MCP-ready. HITL-gated writes.](docs/images/hero-banner.svg)

<p align="center">
  <a href="https://github.com/msaad00/cloud-ai-security-skills/actions/workflows/ci.yml?query=branch%3Amain"><img alt="CI" src="https://github.com/msaad00/cloud-ai-security-skills/actions/workflows/ci.yml/badge.svg?branch=main"></a>
  <a href="CHANGELOG.md"><img alt="Version" src="https://img.shields.io/badge/version-0.16.0-0ea5e9"></a>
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
git clone https://github.com/msaad00/cloud-ai-security-skills.git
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

This is an annotated example of the emitted finding, not an application screen.
A legitimate key rotation also matches this rule; the finding alone does not
establish compromise. **[Follow the investigation](docs/WALKTHROUGH.md)** to
inspect the input, reproduce the result, check nonmatches, and decide what to
investigate next.

The same pipeline, spelled out — each stage is a standalone skill joined by a Unix pipe:

```bash
# Run this pipeline in Bash; propagate errors from every stage.
set -o pipefail
uv run python skills/ingestion/ingest-cloudtrail-ocsf/src/ingest.py \
       skills/detection-engineering/golden/cloudtrail_raw_sample.jsonl \
  | uv run python skills/detection/detect-aws-access-key-creation/src/detect.py \
  | uv run python skills/view/convert-ocsf-to-sarif/src/convert.py \
  > findings.sarif
```

Drop the last stage to see the raw OCSF Detection Finding. More paths: [`docs/QUICKSTART.md`](docs/QUICKSTART.md) · cloud SDK groups: [Installation guide](docs/INSTALL.md).

| Need | Read |
|---|---|
| Review the engineering | [Design, scale, cost, security and reproducible evidence](docs/ENGINEERING_REVIEW.md) |
| Understand the demo | [Demo walkthrough](docs/WALKTHROUGH.md) |
| Evaluate on your logs | [Adoption pilot](docs/ADOPTION_PILOT.md) |
| Pick a skill | [Skill catalog](docs/SKILL_INDEX.md) |
| Wire an agent (MCP) | [Agent quickstart](docs/AGENT_QUICKSTART.md) |
| Investigate ARTEX-like activity | [Investigation guide](docs/ARTEX_INVESTIGATION.md) |
| Ship a SOC workflow | [SOC workflows](docs/HARNESS.md) |
| Map to frameworks | [Framework coverage](docs/FRAMEWORK_COVERAGE.md) |
| Browse every doc | [Documentation index](docs/README.md) |

## Why use it

- **From source evidence to an actionable finding.** Normalize provider logs, run explicit detection rules, and export findings to SARIF, Mermaid, or a configured data lake.
- **Inspectable security logic.** Every skill includes a contract, Python source, tests, and official references. Agents select and compose skills; the rules determine the result.
- **Portable workflows.** CLI, CI, MCP, the Python library, and reference runners reuse the same entrypoints. Start with the credential-free demo, then choose a deployment surface.

## How the loop closes

<picture>
  <source media="(max-width: 600px)" srcset="docs/images/closed-loop-flow-mobile.svg">
  <img src="docs/images/closed-loop-flow.svg" width="960" alt="Review evidence, authorize a dry-run plan, apply through a supported workflow, retain audit evidence and verify separately.">
</picture>

Details: [`docs/REMEDIATION_VERIFICATION.md`](docs/REMEDIATION_VERIFICATION.md) (VERIFIED / DRIFT / UNREACHABLE) · [MCP audit contract](docs/MCP_AUDIT_CONTRACT.md) (HMAC-chained MCP audit log) · [`docs/DATA_FLOW.md`](docs/DATA_FLOW.md).

## Skills at a glance

| Layer | Count | Output |
|---|---:|---|
| Ingest | 25 | OCSF 1.8 |
| Discover | 5 | native / bridge JSON |
| Detect | 71 | OCSF Detection Finding 2004 |
| Evaluate | 12 | compliance result |
| Remediate | 12 | audited action trail |
| View | 2 | SARIF · Mermaid |
| Output | 3 | S3 · Snowflake · ClickHouse |
| Sources | 4 | warehouse query adapters |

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

Deeper reads: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) · [`docs/SKILL_CONTRACT.md`](docs/SKILL_CONTRACT.md) · [`docs/diagrams/`](docs/diagrams/)

Deployment case study: [GCP event delivery and replay suppression](docs/GCP_RUNNER_CASE_STUDY.md).

Design rationale: [`docs/DESIGN_DECISIONS.md`](docs/DESIGN_DECISIONS.md) · [Security controls](SECURITY_BAR.md). Tests and CI gates: [`docs/CI_WORKFLOW.md`](docs/CI_WORKFLOW.md) · [`docs/TESTING.md`](docs/TESTING.md).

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

| Client | Doc |
|---|---|
| Claude Code | [Project MCP configuration](.mcp.json) |
| Claude Desktop · Cursor · Windsurf · Codex · Cortex · Zed | [Client setup guides](docs/integrations/) |
| Agent SDK · LangGraph harness | [Agent examples](examples/agents/) |
| Webhook receiver | [Webhook receiver](runners/webhook-receiver/) |
| Python library | [Python client](skills/_shared/library.py) |

Presets: [`presets/`](presets/) · workflows: [`examples/workflows/`](examples/workflows/)

<details>
<summary><b>Workflow frameworks (LangGraph / LangChain)</b> — compose, don't replace</summary>

LangGraph owns multi-step workflow state, checkpoints, and HITL interrupts; this repo owns the facts, mappings, approval gates, and audit. MCP is the tool surface between them. The reference harness ([`langgraph_security_graph.py`](examples/agents/langgraph_security_graph.py), [`harness_profiles/`](examples/agents/harness_profiles/)) runs ingest → enrich → triage → analyst review → dry-run remediate → audit → verify closure. LangChain is optional glue ([`langchain_mcp_security_agent.py`](examples/agents/langchain_mcp_security_agent.py), [`harness_adapters.py`](examples/agents/harness_adapters.py)); wrapping skills as LCEL tools is a documented anti-pattern ([`examples/agents/README.md`](examples/agents/README.md)). Full guide: [SOC workflows](docs/HARNESS.md).

![Agentic SOC orchestrator — LangGraph owns workflow; skills own trust rails.](docs/images/agentic-soc-orchestrator.svg)

</details>

## Data lakes

Closed-loop lake packs for operator-owned warehouses:

- **ClickHouse** — [`docs/CLICKHOUSE_DATA_LAKE.md`](docs/CLICKHOUSE_DATA_LAKE.md) · [`packs/clickhouse/`](packs/clickhouse/)
- **Snowflake** — [`docs/SNOWFLAKE_DATA_LAKE.md`](docs/SNOWFLAKE_DATA_LAKE.md) · [`packs/snowflake/`](packs/snowflake/)

Write with `sink-*-jsonl` and replay with `source-*-query`. Route audit records
through a configured sink when composing a closed loop; persistence is not
automatically enabled by invoking a detector.

## Trust · compliance · more

| Topic | Doc |
|---|---|
| Trust posture | [Security policy](SECURITY.md) · [Security controls](SECURITY_BAR.md) |
| Fixture provenance | [Synthetic scenarios](skills/detection-engineering/golden/README.md) · [Captured-traffic evidence status](skills/detection-engineering/captured/README.md) |
| Framework mappings | [Mapping methodology](docs/FRAMEWORK_MAPPINGS.md) |
| Security grades | [Security grades](docs/SECURITY_GRADES.md) |
| Install | [Installation guide](docs/INSTALL.md) |
| Supply chain | [Supply chain](docs/SUPPLY_CHAIN.md) |

<details>
<summary><b>Closed-loop coverage</b> — detections with paired remediation</summary>

![Closed-loop coverage summary](docs/images/coverage-matrix-summary.svg)

Full per-skill matrix: [Framework coverage](docs/FRAMEWORK_COVERAGE.md) · [`docs/images/coverage-matrix.svg`](docs/images/coverage-matrix.svg)

</details>



## Roadmap · contributing

Roadmap: [`docs/ROADMAP.md`](docs/ROADMAP.md) · issues [#253](../../issues/253) · [#254](../../issues/254) · [#255](../../issues/255). PRs: [`CONTRIBUTING.md`](CONTRIBUTING.md). Apache 2.0.

Companion scanner: [`agent-bom`](https://github.com/msaad00/agent-bom).
