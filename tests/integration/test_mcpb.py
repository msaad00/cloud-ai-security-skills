"""Exercise the distributed MCP subset without site packages or credentials."""

import hashlib
import json
import os
import subprocess
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def test_bundle(tmp_path):
    subprocess.run([sys.executable, str(ROOT / "scripts/build_mcpb.py")], cwd=tmp_path, check=True)
    bundle = tmp_path / "cloud-ai-security-skills.mcpb"
    metadata = json.loads((tmp_path / "server.json").read_text())
    assert metadata["packages"][0]["fileSha256"] == hashlib.sha256(bundle.read_bytes()).hexdigest()
    with zipfile.ZipFile(bundle) as archive:
        assert not any("remediation/" in path or "output/" in path for path in archive.namelist())
        archive.extractall(tmp_path)
    manifest = json.loads((tmp_path / "manifest.json").read_text())
    args = manifest["server"]["mcp_config"]["args"]

    def rpc(method, **params):
        request = dict(jsonrpc="2.0", id=1, method=method, params=params)
        proc = subprocess.run(
            [sys.executable, *(arg.replace("${__dirname}", str(tmp_path)) for arg in args)],
            cwd=tmp_path,
            input=json.dumps(request) + "\n",
            text=True,
            timeout=45,
            capture_output=True,
            check=True,
            env={"PATH": os.defpath, "PYTHONNOUSERSITE": "1"},
        )
        response = json.loads(proc.stdout)
        assert "error" not in response
        result = response["result"]
        assert not result.get("isError")
        return result

    tools = rpc("tools/list")["tools"]
    assert len(tools) == 5 and all(tool["annotations"]["readOnlyHint"] for tool in tools)
    for source, rule, fixture in [
        ("mcp-proxy", "mcp-tool-drift", "mcp_proxy_raw_sample.jsonl"),
        ("mcp-proxy", "prompt-injection-mcp-proxy", "mcp_prompt_injection_raw.jsonl"),
        ("cloudtrail", "aws-access-key-creation", "cloudtrail_raw_sample.jsonl"),
    ]:
        raw = (ROOT / "skills/detection-engineering/golden" / fixture).read_text()
        events = rpc("tools/call", name=f"ingest-{source}-ocsf", arguments={"input": raw})
        findings = rpc(
            "tools/call", name=f"detect-{rule}", arguments={"input": events["content"][0]["text"]}
        )
        assert json.loads(findings["content"][0]["text"])["class_uid"] == 2004
