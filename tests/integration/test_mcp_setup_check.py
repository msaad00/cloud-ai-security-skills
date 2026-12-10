"""Exercise the setup diagnostic against the real server and fail-closed paths."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from tests.integration.pipe_harness import load_module

ROOT = Path(__file__).resolve().parents[2]
CHECK = load_module("_mcp_setup_check", ROOT / "scripts/check_mcp_setup.py")


@pytest.mark.skipif(os.name != "posix", reason="bounded subprocess helper requires POSIX")
def test_real_setup_from_outside_repo_and_without_credentials(tmp_path):
    env = {key: os.environ[key] for key in ("PATH", "SYSTEMROOT") if key in os.environ}
    env.update(
        AWS_SECRET_ACCESS_KEY="not-a-real-secret", CLOUD_SECURITY_MCP_ALLOWED_SKILLS="not-a-tool"
    )
    result = subprocess.run(
        [sys.executable, str(ROOT / "scripts/check_mcp_setup.py")],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        timeout=40,
    )
    assert result.returncode == 0, result.stdout
    report = json.loads(result.stdout)
    assert report["status"] == "passed"
    assert report["checks"] == ["initialize", "tools/list"]
    assert report["tool_count"] >= 3
    assert "not-a-real-secret" not in result.stdout + result.stderr


def test_missing_dependency_has_actionable_install_step(monkeypatch):
    monkeypatch.setattr(CHECK.importlib.util, "find_spec", lambda _: None)
    report = CHECK.check_setup()
    assert report["error"] == "missing_mcp_dependency"
    assert report["next_step"] == CHECK.INSTALL


@pytest.mark.parametrize("payload", [b"not-json", b"[]\n", b'{"id":1,"result":null}\n{}\n'])
def test_bad_server_response_is_failure_without_stderr_leak(monkeypatch, payload):
    monkeypatch.setattr(
        CHECK,
        "run_bytes",
        lambda *a, **kw: subprocess.CompletedProcess([], 0, payload, b"private-token"),
    )
    report = CHECK.check_setup()
    assert report["error"] == "server_or_protocol_failure"
    assert "private-token" not in json.dumps(report)


def test_timeout_is_distinct_and_environment_is_minimal(monkeypatch):
    def timeout(*args, **kwargs):
        assert set(kwargs["env"]) <= {"PATH", "SYSTEMROOT", "PYTHONUTF8"}
        assert kwargs["max_bytes"] == 4 * 1024 * 1024
        assert b"tools/call" not in kwargs["input"]
        raise subprocess.TimeoutExpired("private-command", 30)

    monkeypatch.setattr(CHECK, "run_bytes", timeout)
    assert CHECK.check_setup()["error"] == "server_timeout"
