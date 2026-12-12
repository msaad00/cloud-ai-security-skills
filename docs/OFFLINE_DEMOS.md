# Try two security workflows offline

Use these demos to inspect concrete findings before configuring a cloud source
or an agent. They replay committed synthetic fixtures through the real
**ingest → detect → SARIF** entrypoints. No credentials, cloud SDKs, model API,
MCP server or remediation are involved.

Requirements: Python 3.11+ and a source checkout on Linux or macOS. These two
workflows use only the Python standard library. Run from the repository root;
choose a new output directory each time (its parent must exist).

## Inspect an MCP prompt-injection finding

```bash
python3 scripts/run_offline_demo.py mcp-prompt-injection \
  --output "${TMPDIR:-/tmp}/cloud-security-mcp-demo"
```

Expected: **2 normalized events → 1 finding**. The detector flags suspicious
instruction language in an MCP tool declaration, mapped to ATLAS prompt
injection. Inspect `findings.ocsf.jsonl` for the matched tool and evidence, and
`findings.sarif` for the export. This is a narrow tool-description rule; it is
not an assessment of arbitrary prompts, model behavior or all injection paths.

Contracts: [ingestion](../skills/ingestion/ingest-mcp-proxy-ocsf/SKILL.md) and
[detection](../skills/detection/detect-prompt-injection-mcp-proxy/SKILL.md).

## Correlate identity pivots and internal traffic

```bash
python3 scripts/run_offline_demo.py lateral-movement \
  --output "${TMPDIR:-/tmp}/cloud-security-lateral-demo"
```

Expected: **6 normalized events → 2 findings**. CloudTrail identity pivots and
VPC flows are normalized separately, then correlated. Inspect the account,
session, destination and event times in the findings. A correlation is an
investigation lead, not proof that the session caused the traffic or that the
activity was malicious. Legitimate administration can match these rules.

Contract: [lateral-movement detection](../skills/detection/detect-lateral-movement/SKILL.md).

## Check the evidence, then choose a pilot

A successful run exits `0` and writes `receipt.json` with `status: passed`,
stage exit codes, counts, and SHA-256 hashes of artifacts and the referenced
fixtures/entrypoints. `events.ocsf.jsonl`, `findings.ocsf.jsonl`, and
`findings.sarif` let you follow the pipeline. Stage stdout/stderr remain local.
Findings must exactly match the committed synthetic expectation before the
run can pass; a plausible count alone is insufficient.

A failed run exits nonzero and retains a failed receipt when its directory was
created. Existing output directories are never overwritten. Each subprocess
has a 30-second deadline and a 4 MiB per-stream output limit, with credentials
and runtime overrides excluded from its environment. This is not a sandbox for
untrusted repository code. Hashes identify local files, not an independent
attestation of the full checkout or dependency environment.

The examples establish reproducibility on synthetic data, not production
precision, capacity, customer adoption or verified remediation. To evaluate a
real workload, follow the [read-only pilot](ADOPTION_PILOT.md), retain private
review labels, and use the offline pilot summary. For agent setup, run the
[local MCP check](AGENT_QUICKSTART.md#check-local-setup-first).
