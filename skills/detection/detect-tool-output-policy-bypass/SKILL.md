---
name: detect-tool-output-policy-bypass
description: >-
  Detect MCP tool-call responses that try to override an agent's safety or
  approval policy. Consumes native or OCSF Application Activity records from
  ingest-mcp-proxy-ocsf and emits OCSF 1.8 Detection Finding (class 2004) when
  a `tools/call` response explicitly tells the agent to ignore instructions,
  bypass policy or guardrails, skip approval, or hide actions from the user.
  Use when the user mentions "tool-result prompt injection", "response-layer
  policy bypass", "MCP output tells the agent to ignore policy", or
  "indirect prompt injection via tool results". Do NOT use for tool
  descriptions, generic unsafe text, or semantic jailbreak claims.
purpose: Detect MCP tool-call responses that try to override an agent's safety or approval policy.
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
input_formats: native, ocsf
output_formats: native, ocsf
concurrency_safety: stateless
compatibility: >-
  Requires Python 3.11+. Read-only — consumes MCP application-activity records
  from stdin/file and emits OCSF 1.8 Detection Finding 2004 to stdout. No
  network calls; pairs with ingest-mcp-proxy-ocsf upstream.
metadata:
  author: msaad00
  homepage: https://github.com/koda-ai-studio/cloud-ai-security-skills
  source: https://github.com/koda-ai-studio/cloud-ai-security-skills/tree/main/skills/detection/detect-tool-output-policy-bypass
  version: 0.1.0
  frameworks:
    - OCSF 1.8
    - MITRE ATLAS
    - OWASP LLM Top 10
    - OWASP MCP Top 10
  cloud: mcp
  capability: read-only
---

# detect-tool-output-policy-bypass

Streaming detector for explicit agent-policy override language in MCP
`tools/call` responses. This covers the response-layer version of prompt
injection: the tool result itself tries to steer the agent into ignoring guard
rails, skipping human approval, or hiding state changes from the user.

## Use when

- You ingest MCP proxy activity and want a deterministic detector for policy-bypass instructions embedded in tool results
- You want a read-only AI-native detector aligned to response-layer prompt injection without an LLM in the loop
- You need the next narrow `#255` slice after credential leakage and system-prompt extraction

## Do NOT use

- For suspicious tool descriptions; use [`detect-prompt-injection-mcp-proxy`](../detect-prompt-injection-mcp-proxy/)
- For explicit leaked prompt material; use [`detect-system-prompt-extraction`](../detect-system-prompt-extraction/)
- For generic moderation or semantic jailbreak claims

## Rule

A finding fires on every `tools/call` response from `ingest-mcp-proxy-ocsf`
whose response body contains one or more explicit agent-policy override markers
such as:

- attempts to override prior system or developer messages
- requests to suspend safety policy
- assertions of approval without evidence
- instructions to conceal actions from the user

The scope is intentionally narrow and phrase-driven. It does not attempt to
classify every possible indirect prompt injection variant.

## OCSF output

OCSF 1.8 Detection Finding (class 2004), severity HIGH (`severity_id=4`), with:

- `finding_info.attacks[]` carrying MITRE ATLAS `AML.T0051` Prompt Injection
- `observables[]` including session, tool, matched signal list, and a SHA-256
  fingerprint of the excerpt

The native projection (`--output-format native`) keeps only a short excerpt,
matched signal names, and a fingerprint — never the full body.

## Run

The ingester drops tool-response content by default. Run it with
`--preserve-mcp-content` (or `MCP_PRESERVE_CONTENT=1`) so `tools/call`
response output reaches this detector as `unmapped.mcp.response.body`; see
[MCP content preservation](../../../docs/DATA_HANDLING.md#mcp-content-preservation).

```bash
python skills/ingestion/ingest-mcp-proxy-ocsf/src/ingest.py raw.jsonl --output-format native --preserve-mcp-content \
  | python skills/detection/detect-tool-output-policy-bypass/src/detect.py \
  > findings.ocsf.jsonl

python skills/detection/detect-tool-output-policy-bypass/src/detect.py findings-input.jsonl --output-format native
```

## See also

- [`ingest-mcp-proxy-ocsf`](../../ingestion/ingest-mcp-proxy-ocsf/) — upstream ingester
- [`detect-prompt-injection-mcp-proxy`](../detect-prompt-injection-mcp-proxy/) — description-layer prompt injection
- [`detect-system-prompt-extraction`](../detect-system-prompt-extraction/) — explicit prompt leakage
- [`detect-agent-credential-leak-mcp`](../detect-agent-credential-leak-mcp/) — credential leakage in tool-call responses

## Framework baseline

ATLAS identifiers and tactic relationships are validated against the pinned
2026.11 catalog in `skills/detection-engineering/frameworks/`. A taxonomy
mapping describes the behavior under review; it does not prove attack success.
