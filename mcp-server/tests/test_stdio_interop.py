"""Default entrypoint accepts standard newline-delimited MCP client messages."""

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def test_standard_stdio_pipeline():
    payload = (ROOT / "skills/detection-engineering/golden/cloudtrail_raw_sample.jsonl").read_text()
    for name, count in [
        ("ingest-cloudtrail-ocsf", 4),
        ("detect-aws-access-key-creation", 1),
        ("convert-ocsf-to-sarif", 1),
    ]:
        requests = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": name, "arguments": {"input": payload}},
            },
        ]
        process = subprocess.run(
            [sys.executable, str(ROOT / "mcp-server/src/server.py")],
            input="".join(json.dumps(r) + "\n" for r in requests),
            text=True,
            capture_output=True,
            timeout=15,
        )
        assert process.returncode == 0, process.stderr
        responses = [json.loads(line) for line in process.stdout.splitlines()]
        assert [r["id"] for r in responses] == [1, 2, 3]
        assert name in {tool["name"] for tool in responses[1]["result"]["tools"]}
        result = responses[2]["result"]
        assert not result["isError"]
        payload = "".join(block["text"] for block in result["content"] if block["type"] == "text")
        if name != "convert-ocsf-to-sarif":
            assert len(payload.splitlines()) == count
    result = json.loads(payload)["runs"][0]["results"][0]
    assert result["ruleId"] == "T1098"
    assert result["properties"]["evidence"]["source_event"]["uid"] == "e1-create-key"
