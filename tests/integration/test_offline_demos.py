"""Public demos execute real entrypoints and retain honest local evidence."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from tests.integration.pipe_harness import load_module

ROOT = Path(__file__).resolve().parents[2]
DEMO = load_module("_offline_demo", ROOT / "scripts/run_offline_demo.py")


@pytest.mark.parametrize(
    "scenario,events,findings", [("mcp-prompt-injection", 2, 1), ("lateral-movement", 6, 2)]
)
def test_real_demo_receipts_and_artifacts(tmp_path, scenario, events, findings, monkeypatch):
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "not-a-real-secret")
    monkeypatch.setenv("DETECT_LATERAL_MOVEMENT_MIN_BYTES", "999999999")
    output = tmp_path / scenario
    receipt = DEMO.run_demo(scenario, output)
    assert receipt["status"] == "passed"
    assert receipt["normalized_events"] == events and receipt["findings"] == findings
    for name, metadata in receipt["artifacts"].items():
        payload = (output / name).read_bytes()
        assert metadata == {"bytes": len(payload), "sha256": hashlib.sha256(payload).hexdigest()}
        assert b"not-a-real-secret" not in payload
    assert json.loads((output / "receipt.json").read_text()) == receipt
    assert os.stat(output).st_mode & 0o777 == 0o700
    assert (
        len(json.loads((output / "findings.sarif").read_bytes())["runs"][0]["results"]) == findings
    )
    with pytest.raises(FileExistsError):
        DEMO.run_demo(scenario, output)
    assert json.loads((output / "receipt.json").read_text()) == receipt


@pytest.mark.parametrize("failure", ["exit", "wrong-findings", "timeout"])
def test_partial_runs_never_receive_success_receipt(tmp_path, monkeypatch, failure):
    original = DEMO.run_bytes

    def broken(command, **kwargs):
        assert set(kwargs["env"]) <= {"PATH", "SYSTEMROOT", "PYTHONUTF8"}
        assert kwargs["timeout"] == 30 and kwargs["max_bytes"] == 4 * 1024 * 1024
        if "detect.py" in command[-1]:
            if failure == "timeout":
                raise subprocess.TimeoutExpired(command, 30)
            return subprocess.CompletedProcess(
                command, 5 if failure == "exit" else 0, b"", b"synthetic error"
            )
        return original(command, **kwargs)

    monkeypatch.setattr(DEMO, "run_bytes", broken)
    output = tmp_path / "failed"
    with pytest.raises((ValueError, subprocess.TimeoutExpired)):
        DEMO.run_demo("mcp-prompt-injection", output)
    receipt = json.loads((output / "receipt.json").read_text())
    assert receipt["status"] == "failed"
    assert not (output / "findings.sarif").exists()


def test_cli_from_outside_checkout(tmp_path):
    output = tmp_path / "cli-demo"
    result = subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts/run_offline_demo.py"),
            "mcp-prompt-injection",
            "--output",
            str(output),
        ],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=40,
    )
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout)["findings"] == 1


def test_unknown_scenario_does_not_create_artifacts(tmp_path):
    output = tmp_path / "unknown"
    with pytest.raises(ValueError, match="unknown scenario"):
        DEMO.run_demo("some-cloud-writer", output)
    assert not output.exists()
