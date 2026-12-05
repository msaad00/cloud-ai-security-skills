"""Unavailable scan evidence must never become an empty clean scan."""

import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]


def report(results):
    return {
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "scanner"}}, "results": results}],
    }


@pytest.mark.parametrize(
    "payload",
    [
        None,
        "invalid",
        "[]",
        json.dumps({"runs": []}),
        json.dumps(report(None)),
        json.dumps({"version": "2.1.0", "runs": []}),
        json.dumps({"version": "2.1.0", "runs": [{"results": []}]}),
        json.dumps(
            {
                "version": "2.1.0",
                "runs": [
                    {**report([])["runs"][0], "invocations": [{"executionSuccessful": False}]}
                ],
            }
        ),
    ],
)
def test_rejects_unavailable_evidence_without_rewriting(tmp_path, payload):
    path = tmp_path / "scan.sarif"
    if payload is not None:
        path.write_text(payload)
    result = subprocess.run(
        [sys.executable, str(ROOT / "scripts/validate_scan_sarif.py"), str(path)],
        capture_output=True,
    )
    assert result.returncode == 1
    assert path.read_text() == payload if payload is not None else not path.exists()


@pytest.mark.parametrize("results", [[], [{"ruleId": "test", "message": {"text": "finding"}}]])
def test_preserves_real_results(tmp_path, results):
    path = tmp_path / "scan.sarif"
    payload = json.dumps(report(results))
    path.write_text(payload)
    result = subprocess.run(
        [sys.executable, str(ROOT / "scripts/validate_scan_sarif.py"), str(path)],
        capture_output=True,
    )
    assert result.returncode == 0
    assert path.read_text() == payload


def test_ci_upload_requires_successful_scan_and_validation():
    import yaml

    workflow = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text())
    steps = workflow["jobs"]["agent-bom"]["steps"]
    scan = next(s for s in steps if s.get("id") == "iac-sarif")
    validation = next(s for s in steps if s.get("id") == "validate-sarif")
    upload = next(s for s in steps if s.get("name") == "Upload IaC SARIF to GitHub code scanning")
    assert "|| true" not in scan["run"]
    assert "steps.iac-sarif.outcome == 'success'" in validation["if"]
    assert "steps.validate-sarif.outcome == 'success'" in upload["if"]
    assert "scripts/validate_scan_sarif.py" in validation["run"]
