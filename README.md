![Cloud AI Security Skills — 134 deterministic security skills. OCSF on the wire. MCP-ready. HITL-gated writes.](docs/images/hero-banner.svg)

<p align="center">
  <a href="https://github.com/koda-ai-studio/cloud-ai-security-skills/actions/workflows/ci.yml?query=branch%3Amain"><img alt="CI" src="https://github.com/koda-ai-studio/cloud-ai-security-skills/actions/workflows/ci.yml/badge.svg?branch=main"></a>
  <a href="CHANGELOG.md"><img alt="Version" src="https://img.shields.io/badge/version-0.18.1-0ea5e9"></a>
  <a href="LICENSE"><img alt="License" src="https://img.shields.io/badge/license-Apache_2.0-blue"></a>
  <a href="https://www.python.org/downloads/"><img alt="Python 3.11+" src="https://img.shields.io/badge/python-3.11+-blue"></a>
  <a href="https://schema.ocsf.io/1.8.0"><img alt="OCSF 1.8" src="https://img.shields.io/badge/OCSF-1.8-22d3ee"></a>
  <a href="docs/COVERAGE_SNAPSHOT.md"><img alt="Coverage gated" src="https://img.shields.io/badge/coverage-CI_gated-0f766e"></a>
</p>

Normalize cloud and AI logs, detect suspicious activity, and plan a response.
Run skills locally, in CI, or through MCP.

[Quickstart](#quickstart) · [Skills](#skills-at-a-glance) · [Architecture](#architecture) · [Agent setup](#agent-and-mcp-integrations) · [Operating limits](#evidence-and-operating-limits)

## Quickstart

Run the demo on four synthetic CloudTrail events with [uv](https://docs.astral.sh/uv/).
No AWS credentials are required.

```bash
git clone https://github.com/koda-ai-studio/cloud-ai-security-skills.git
cd cloud-ai-security-skills
uv sync --frozen
uv run make demo
```

```text
1 finding(s) emitted
  - T1098: AWS IAM access key created
```

The `Admin/alice` role session created a key for IAM user `bob`.
[Review the SARIF report](docs/WALKTHROUGH.md) and check whether the key creation was authorized.

[More offline demos](docs/OFFLINE_DEMOS.md) · [Install cloud SDKs](docs/INSTALL.md)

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

[Browse all 134 composable skills](docs/SKILL_INDEX.md) · [Supported log sources](docs/INGEST_COVERAGE.md) · [Provider coverage](docs/COVERAGE_SNAPSHOT.md) · [Framework mappings](docs/FRAMEWORK_COVERAGE.md)

## Architecture

Pipe OCSF events and findings between skills using stdin and stdout.
[Execution controls](docs/ARCHITECTURE.md#runtime-boundaries) depend on how you run them.

- **MCP and the Python client (`SkillsClient`)** reject `--apply` for write-capable skills, even with approval metadata.
- **Webhooks** run only allowlisted atomic ingesters and can forward results to configured sinks.
- **Remediation** starts with a dry run. Apply approved changes through the skill’s documented CLI or provider workflow.
- **Persistent workflows** require an operator-managed runner. You configure queues, credentials, storage and monitoring.

## Agent and MCP integrations

- [Connect an MCP client](docs/AGENT_QUICKSTART.md) or [enable native skill discovery](docs/NATIVE_SKILLS.md).
- [Try three local workflows](integrations/openclaw/README.md) in OpenClaw, Claude Code or Codex.
- [Investigate MCP alerts](docs/KODA_WALKTHROUGH.md) alongside [Agent-BOM](https://github.com/koda-ai-studio/agent-bom) and GRC Lake evidence.
- [Explore MCP agent examples](examples/agents/) or use the [Python client](skills/_shared/library.py) directly.

## Use it on your data

Start with [one log source](docs/ADOPTION_PILOT.md). Review the findings with an analyst
and test how the pipeline recovers from failures. To store and replay findings,
configure [ClickHouse](docs/CLICKHOUSE_DATA_LAKE.md) or [Snowflake](docs/SNOWFLAKE_DATA_LAKE.md).
Detectors do not save results automatically.

## Evidence and operating limits

- **Detection quality.** [Pinned ATT&CK and ATLAS catalogs](skills/detection-engineering/frameworks/README.md)
  validate rule mappings. [Synthetic tests](skills/detection-engineering/golden/README.md)
  check expected matches and misses. Measure precision on your own data.
- **Delivery.** [Cloud runners](runners/README.md) checkpoint after broker acknowledgement.
  Retries and concurrent deliveries can produce duplicates. Deduplicate by finding UID.
- **Capacity.** MCP and webhook [request limits](docs/PERFORMANCE.md) apply per process.
  Check which [runtime measurements](docs/RUNTIME_PROFILES.md) used live providers
  before estimating throughput.

## Explore further

This README tracks `main`. Check the [migration notes](CHANGELOG.md) before upgrading or replaying stored findings.

[Documentation](docs/README.md) · [SOC workflows](docs/HARNESS.md) · [Engineering review](docs/ENGINEERING_REVIEW.md) · [Security policy](SECURITY.md) · [Security controls](SECURITY_BAR.md)

[Roadmap](docs/ROADMAP.md) · [Contributing](CONTRIBUTING.md) · [Apache 2.0](LICENSE)
