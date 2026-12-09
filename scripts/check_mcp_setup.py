"""Check this interpreter's local MCP handshake and tool discovery (no skill calls)."""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
import tomllib
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "mcp-server/src"))
from one_shot import run_bytes  # noqa: E402

REQUIRED_TOOLS = {
    "ingest-cloudtrail-ocsf",
    "detect-aws-access-key-creation",
    "convert-ocsf-to-sarif",
}
INSTALL = "uv sync --frozen --no-dev --group mcp"


def check_setup() -> dict[str, Any]:
    report: dict[str, Any] = {
        "schema_version": 1,
        "status": "failed",
        "scope": "isolated local stdio handshake and discovery; no skill or cloud calls",
        "command": [sys.executable, str(ROOT / "mcp-server/src/server.py")],
        "checks": [],
    }
    if os.name != "posix":
        report.update(error="unsupported_platform", next_step="Run this check in Linux or macOS.")
        return report
    if importlib.util.find_spec("yaml") is None:
        report.update(error="missing_mcp_dependency", next_step=INSTALL)
        return report
    requests = [
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "local-setup-check", "version": "1"},
            },
        },
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
    ]
    # Do not inherit credentials, audit sinks, custom skill paths or operator
    # policies. This checks the shipped server, not a deployed configuration.
    env = {key: os.environ[key] for key in ("PATH", "SYSTEMROOT") if key in os.environ}
    env["PYTHONUTF8"] = "1"
    try:
        result = run_bytes(
            report["command"],
            input=b"".join(json.dumps(request).encode() + b"\n" for request in requests),
            cwd=ROOT,
            env=env,
            timeout=30,
            max_bytes=4 * 1024 * 1024,
        )
        if result.returncode:
            raise ValueError("server exit")
        responses = [json.loads(line) for line in result.stdout.splitlines() if line.strip()]
        if len(responses) != 2 or any(not isinstance(row, dict) for row in responses):
            raise ValueError("response count")
        init, listing = responses
        version = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["version"]
        if (
            init.get("id") != 1
            or init.get("jsonrpc") != "2.0"
            or init.get("result", {}).get("serverInfo")
            != {"name": "cloud-ai-security-skills", "version": version}
            or init.get("result", {}).get("protocolVersion") != "2025-06-18"
        ):
            raise ValueError("initialize response")
        report["checks"].append("initialize")
        if listing.get("id") != 2 or listing.get("jsonrpc") != "2.0":
            raise ValueError("tools/list response")
        tool_list = listing["result"]["tools"]
        names = [tool["name"] for tool in tool_list]
        if len(set(names)) != len(names) or not REQUIRED_TOOLS.issubset(names):
            raise ValueError("missing or duplicate tools")
        report["checks"].append("tools/list")
        report.update(status="passed", tool_count=len(names))
    except subprocess.TimeoutExpired:
        report.update(
            error="server_timeout",
            next_step="Check local process startup; the deadline is 30 seconds.",
        )
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RuntimeError):
        # Never copy child stderr or exception text into a shareable diagnosis.
        report.update(
            error="server_or_protocol_failure",
            next_step=f"Run {INSTALL}, then retry with that environment's Python.",
        )
    return report


def main() -> int:
    report = check_setup()
    print(json.dumps(report, indent=2))
    return 0 if report["status"] == "passed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
