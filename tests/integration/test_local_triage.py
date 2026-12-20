"""The local agent receives only bounded counts, never event text."""

import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
CLI = [sys.executable, str(ROOT / "scripts/local_triage.py")]


@pytest.mark.parametrize(
    "rule,events", [("tool-drift", 7), ("prompt-injection", 2), ("access-key", 4)]
)
def test_demo(rule, events):
    result = subprocess.run([*CLI, rule, "--demo"], check=True, capture_output=True, timeout=60)
    assert json.loads(result.stdout) == dict(
        rule=rule, synthetic=True, normalized_events=events, matches=1
    )
    assert not result.stderr


@pytest.mark.parametrize("payload", [b"", b"private-canary", b"x" * (4 * 1024 * 1024 + 1)])
def test_invalid_input(payload):
    result = subprocess.run([*CLI, "tool-drift"], input=payload, capture_output=True, timeout=60)
    assert result.returncode and not result.stdout
    assert b"private-canary" not in result.stderr


def test_local_input():
    payload = (
        ROOT / "skills/detection-engineering/golden/cloudtrail_raw_sample.jsonl"
    ).read_bytes()
    result = subprocess.run(
        [*CLI, "access-key"], input=payload, check=True, capture_output=True, timeout=60
    )
    assert json.loads(result.stdout) == dict(
        rule="access-key", synthetic=False, normalized_events=4, matches=1
    )
