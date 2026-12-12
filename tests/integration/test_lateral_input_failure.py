"""Malformed telemetry must not turn a partial correlation batch into success."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "skills/detection/detect-lateral-movement/src/detect.py"
VALID = (
    ROOT / "skills/detection-engineering/golden/lateral_movement_input.ocsf.jsonl"
).read_bytes()


@pytest.mark.parametrize(
    "bad",
    [
        b'{"private-token":',
        b"[]",
        b"null",
        b'"private-token"',
        b'{"time":NaN}',
        b"[" * 2000 + b"]" * 2000,
        b'"' + b"x" * (1024 * 1024) + b'"',
        b"\xff",
    ],
)
def test_malformed_batch_exits_nonzero_without_partial_findings(bad):
    result = subprocess.run(
        [sys.executable, str(SCRIPT)],
        input=VALID + b"\n" + bad + b"\n",
        capture_output=True,
        timeout=15,
    )
    assert result.returncode == 1
    rows = [json.loads(line) for line in result.stdout.splitlines()]
    assert len(rows) == 1 and rows[0]["error_class"] == "contract"
    assert "finding_info" not in rows[0]
    assert b"private-token" not in result.stdout + result.stderr


def test_failed_batch_preserves_existing_report(tmp_path):
    output = tmp_path / "findings.jsonl"
    output.write_text("previous-report")
    result = subprocess.run(
        [sys.executable, str(SCRIPT), "--output", str(output)],
        input=VALID + b"\n{broken",
        capture_output=True,
        timeout=15,
    )
    assert result.returncode == 1
    assert output.read_text() == "previous-report"


def test_same_input_output_path_is_consumed_before_replacement(tmp_path):
    path = tmp_path / "events.jsonl"
    path.write_bytes(VALID)
    result = subprocess.run(
        [sys.executable, str(SCRIPT), str(path), "--output", str(path)],
        capture_output=True,
        timeout=15,
    )
    assert result.returncode == 0
    rows = [json.loads(line) for line in path.read_text().splitlines()]
    assert len(rows) == 2 and all(row["class_uid"] == 2004 for row in rows)
