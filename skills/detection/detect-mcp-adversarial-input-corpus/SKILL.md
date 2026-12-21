---
name: detect-mcp-adversarial-input-corpus
description: >-
  Detect MCP requests whose user prompt matches an entry in a curated
  adversarial-input fingerprint catalog. Reads OCSF 1.8 Application Activity
  (class 6002) records produced by ingest-mcp-proxy-ocsf, pattern-matches
  unmapped.mcp.prompt (or request.params.messages[].content for chat-shaped
  tool calls) against fingerprints in src/fingerprints.json, and emits one
  Detection Finding per matching request citing every matched fingerprint.
  Maps to MITRE ATLAS AML.T0043 Craft Adversarial Data plus the relevant
  OWASP LLM Top 10 entries (LLM01 prompt injection, LLM02 insecure output
  handling, LLM07 system-prompt leakage). Use when the user mentions prompt
  injection, jailbreak detection, system-prompt extraction, role-play
  hijack, or adversarial corpora. Do NOT use on raw MCP proxy logs — feed
  them through ingest-mcp-proxy-ocsf first. Do NOT use as a content
  classifier or a model-side guardrail; this is a deterministic pattern
  scanner over a frozen catalog.
purpose: Detect MCP requests matching the adversarial-input fingerprint catalog (ATLAS AML.T0043).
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
input_formats: canonical, native, ocsf
output_formats: native, ocsf
concurrency_safety: stateless
metadata:
  homepage: https://github.com/koda-ai-studio/cloud-ai-security-skills
  source: https://github.com/koda-ai-studio/cloud-ai-security-skills/tree/main/skills/detection/detect-mcp-adversarial-input-corpus
---

# detect-mcp-adversarial-input-corpus

## Attack pattern

Adversaries may place instruction overrides, extraction requests, role-play
bypasses or encoded payloads in MCP requests. This catalog recognizes selected
text patterns. It has no measured in-the-wild coverage guarantee; benign
security documentation can also match, and paraphrased or obfuscated attacks
may not match. A finding is a review signal, not proof of exploitation.

This is the **MITRE ATLAS AML.T0043 Craft Adversarial Data** technique on
the prompt side of the loop, with secondary mappings into OWASP LLM Top 10
entries: LLM01 (prompt injection), LLM02 (insecure output handling — when a
match prompts a downstream tool to render the payload), and LLM07
(system-prompt leakage).

## Detection logic

Before each invocation the detector validates all of `src/fingerprints.json`.
Missing, unreadable, malformed, empty or oversized catalogs, duplicate names,
invalid metadata, and invalid regexes fail the call with a nonzero exit and a
payload-free `skill_error` envelope (`error_class: config`). No partial catalog
is accepted. Validation precedes opening an output file, preserving any prior
report on configuration failure. Operators must ship the catalog with the skill.

For each MCP Application Activity event, the detector scans:

- `unmapped.mcp.prompt`
- `unmapped.mcp.request.params.messages[].content` (the chat-shape used by
  most LLM SDK proxies passing through MCP)

Each scanned string is matched against every fingerprint regex (case
insensitive). When a single request matches one or more fingerprints, the
detector emits **one** Detection Finding citing every matched fingerprint
name in `observables`. The finding's severity is the **maximum** severity
across the matched fingerprints.

```
fingerprints = json.load("src/fingerprints.json")
for event in events:
    matched = [fp for fp in fingerprints if regex(fp).search(prompt)]
    if matched:
        emit one finding listing every fp.name
```

- Same request, multiple fingerprints → one finding with all names.
- Different requests in the same session → one finding each.
- Empty prompt or missing `unmapped.mcp.prompt` → ignored.

Use when the user mentions prompt injection, jailbreak detection, ATLAS
AML.T0043, system-prompt extraction, or adversarial-corpus coverage. Do NOT
use as a content classifier — the catalog is deterministic, not a model.

## Output contract

One OCSF 1.8 Detection Finding (class 2004) per matched request. With
`--output-format native` the skill emits the repo-owned native projection.

OCSF output populates:

- `finding_info.types[] = ["mcp-adversarial-input", "llm-prompt-injection"]`
- `finding_info.attacks[]` — MITRE ATLAS `AML.T0043` Craft Adversarial Data.
- deterministic `finding_info.uid` derived from session + request hash.
- `observables[]` — session uid, request uid, matched fingerprint names,
  match count, and the matched prompt sources (which scan field fired).

## Usage

```bash
python ../../ingestion/ingest-mcp-proxy-ocsf/src/ingest.py --preserve-mcp-content mcp-proxy.jsonl \
  | python src/detect.py \
  > adversarial-input-findings.ocsf.jsonl
```

The ingester emits `unmapped.mcp.*` (sampling `systemPrompt` → `prompt`,
message text → `request.params.messages[].content`) only with
`--preserve-mcp-content` (opt-in, see its
[privacy note](../../ingestion/ingest-mcp-proxy-ocsf/SKILL.md#opt-in-content-preservation));
without it this detector sees no content and emits nothing.

## Fingerprint catalog

The catalog is `src/fingerprints.json`. Each entry must declare a
`source` field citing the public reference (OWASP, NIST, the
prompt-injection-cheat-sheet repo, etc.) — the catalog is auditable and
every entry traces back to publicly documented research. Catalog entries
are not exhaustive coverage; they are a deterministic floor for the
common cases.

## Framework baseline

ATLAS identifiers and tactic relationships are validated against the pinned
2026.11 catalog in `skills/detection-engineering/frameworks/`. A taxonomy
mapping describes the behavior under review; it does not prove attack success.
