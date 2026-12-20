# Investigate an MCP alert alongside a software inventory

A tool description changes during an MCP session. What changed, and what
software evidence is available for review? These two synthetic exercises
demonstrate distinct checks. They use independent fixtures. Never join them
as one incident without a verified common asset, tenant and time window.

## Review the session

From the Cloud AI Security Skills root, replay proxy events locally.

```sh
python3 -I scripts/local_triage.py tool-drift --demo
python3 scripts/run_offline_demo.py mcp-prompt-injection --output ./review-mcp
```

The first fixture produced one change across seven events. The second produced
one prompt injection finding from two events. Inspect the second run's
`review-mcp/receipt.json`, OCSF findings and SARIF locally. Treat event content as
untrusted data. Ask the server owner whether the observed update was authorized.

## Check the inventory evidence

Use a sibling [GRC Lake checkout](https://github.com/koda-ai-studio/grc-lake/tree/8ad68863f1ebf7e16c0477b86f16a86834e55160)
with its CLI installed. Its [fixture generator](https://github.com/koda-ai-studio/grc-lake/blob/8ad68863f1ebf7e16c0477b86f16a86834e55160/tests/fixtures/agent_bom/generate.py)
uses the Agent-BOM report serializer. This import expects that report format,
not OCSF or SARIF.

```sh
grc-lake ingestion import-agent-bom --synthetic \
  --report ../grc-lake/tests/fixtures/agent_bom/report.json \
  --out ./review-mcp/inventory.jsonl --tenant-id example-company \
  --asset-id repo:example-service
grc-lake validate --raw ./review-mcp/inventory.jsonl
```

The replay validated three evidence records, one receipt and two observations.
No control was bound. A live investigation still needs an authorized inventory
from [Agent-BOM](https://github.com/koda-ai-studio/agent-bom), evidence tying it
to the affected service, and a human decision on any response.
