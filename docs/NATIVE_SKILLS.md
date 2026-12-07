# Local native skill adapters

Use this when a host discovers native `SKILL.md` folders but executes these
tools through the configured local MCP server. The exporter creates small
adapters; it does not copy runtimes, install skills, configure a client, or
grant permissions. Existing MCP-only use needs no export.

## Export selected skills

Run from the checkout the MCP server will use. Choose a new directory in an
existing parent; the command refuses to overwrite previous exports.

```bash
uv sync --frozen --group mcp
uv run python scripts/export_native_skills.py \
  --skill ingest-cloudtrail-ocsf \
  --skill detect-aws-access-key-creation \
  --output /tmp/cloud-security-native
uv run python scripts/export_native_skills.py --check /tmp/cloud-security-native
```

Omit `--skill` to export all supported tools. Inspect the generated folders,
then select/import the ones you need using your host's native skill mechanism.
No files are written to active client configuration or skill directories by
default. Configure MCP separately using the [agent quickstart](AGENT_QUICKSTART.md).

## What is preserved

Each adapter has a complete short introductory sentence for discovery, the
full original routing description and exclusions in its body, and a link to
the authoritative source contract. It instructs the agent to read that contract
and repo rules before calling the tool. Extended metadata, provider references,
code and safeguards remain in the source checkout; no field is silently removed
from the original bundle.

Exported frontmatter uses a small [Agent Skills format](https://agentskills.io/specification)
subset: valid name, description of at most 1,024 characters, license, and
string-valued metadata. The metadata records the source contract path and hash.
The exporter fails if it cannot produce valid metadata; it does not truncate
instructions to meet a length limit. No `allowed-tools` grants are generated.

Write-capable adapters are **dry-run planning only**. Approval metadata does
not enable MCP apply calls. If the configured tool or source files are missing,
the adapter tells the agent to stop, not substitute a server or bypass MCP
through direct CLI execution.

## Keep source and adapter together

Adapters contain absolute, machine-local source paths. Keep the checkout
available and use the MCP server from that same checkout. Re-export on a new
machine, after moving the checkout, or after changing contracts. `--check`
compares each exported adapter with what the current checkout would generate
and rejects modifications, stale contracts, symlinks inside adapter folders,
and additional files. It does not authenticate a publisher or inspect runtime
code for vulnerabilities. The export is not a standalone distributable bundle.

## Validation boundary

CI exports every supported tool, validates metadata, checks unchanged source
contracts, exercises stale/modified-export rejection and routes an exported
ingester name through the actual MCP dispatcher. The initial complete export
also passed the bundled Codex skill-authoring validator. These establish format
and local routing evidence, not universal compatibility with every client UI,
discovery mechanism, model or permission configuration. Run a read-only fixture
in your chosen host before enabling broader workflows.
