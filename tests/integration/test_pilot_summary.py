"""Pilot metrics keep missing labels, unknown effort and private identifiers explicit."""

from __future__ import annotations

import io
import json
import math
import subprocess
import sys
from pathlib import Path

import pytest

from tests.integration.pipe_harness import load_module

ROOT = Path(__file__).resolve().parents[2]
PILOT = load_module("_pilot_summary", ROOT / "scripts/summarize_pilot.py")


def summarize(rows, rate=None):
    return PILOT.summarize(
        io.BytesIO(b"".join(json.dumps(row).encode() + b"\n" for row in rows)), rate
    )


def test_reviewed_sample_metrics_and_cost():
    with (ROOT / "docs/examples/pilot-review.synthetic.jsonl").open("rb") as stream:
        report = PILOT.summarize(stream, 60)
    assert report["counts"] == {
        "rows": 5,
        "predicted_positive": 3,
        "tp": 2,
        "fp": 1,
        "fn": 1,
        "tn": 1,
        "unlabelled": 0,
    }
    assert report["precision"] == pytest.approx(2 / 3)
    assert report["recall"] == pytest.approx(2 / 3)
    assert report["usefulness"]["expected-approved"] == 1
    assert report["effort"]["recorded_review_cost"] == 15
    assert "synthetic-1" not in json.dumps(report)


def test_incomplete_labels_do_not_claim_precision_or_recall():
    report = summarize(
        [
            {"event_id": "private-1", "expected": None, "predicted": True},
            {"event_id": "private-2", "expected": True, "predicted": True},
        ]
    )
    assert report["precision"] is None and report["recall"] is None
    assert report["effort"]["recorded_review_cost"] is None
    assert report["effort"]["rows_without_review_time"] == 2
    assert report["traceability"]["traceability_unknown"] == 2
    assert report["counts"]["unlabelled"] == 1


def test_zero_denominators_are_undefined():
    report = summarize([{"event_id": "tn", "expected": False, "predicted": False}])
    assert report["precision"] is None and report["recall"] is None


@pytest.mark.parametrize(
    "patch",
    [
        {"predicted": 1},
        {"expected": "true"},
        {"expected": 0},
        {"review_minutes": -1},
        {"review_minutes": True},
        {"review_minutes": math.nan},
        {"review_minutes": math.inf},
        {"event_id": ""},
        {"event_id": "x" * 257},
        {"traceable": 1},
        {"extra": "private data"},
    ],
)
def test_invalid_review_rows_fail_closed(patch):
    with pytest.raises(ValueError, match="invalid or duplicate review row"):
        summarize([dict({"event_id": "private-id", "expected": True, "predicted": True}, **patch)])


def test_duplicate_ids_and_nonfinding_dispositions_fail():
    row = {"event_id": "private-id", "expected": True, "predicted": True}
    with pytest.raises(ValueError):
        summarize([row, row])
    with pytest.raises(ValueError):
        summarize([dict(row, predicted=False, disposition="actionable")])


def test_limits_and_empty_sample(monkeypatch):
    with pytest.raises(ValueError, match="no review rows"):
        summarize([])
    with pytest.raises(ValueError, match="64 KiB"):
        PILOT.summarize(io.BytesIO(b"x" * (PILOT.MAX_LINE_BYTES + 1)))
    monkeypatch.setattr(PILOT, "MAX_ROWS", 1)
    with pytest.raises(ValueError, match="100000 rows"):
        summarize([{"event_id": str(i), "expected": True, "predicted": True} for i in range(2)])


@pytest.mark.parametrize("rate", [-1, math.inf, math.nan, True, 1_000_001])
def test_bad_hourly_rate(rate):
    with pytest.raises(ValueError, match="hourly rate"):
        summarize([], rate)


def test_cli_never_prints_partial_summary_or_private_input(tmp_path):
    path = tmp_path / "private-review.jsonl"
    path.write_text(
        '{"event_id":"private-token","expected":true,"predicted":true}\n{private-secret'
    )
    result = subprocess.run(
        [sys.executable, str(ROOT / "scripts/summarize_pilot.py"), str(path)],
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert result.returncode == 1 and result.stdout == ""
    assert "private-token" not in result.stderr and "private-secret" not in result.stderr
    assert json.loads(result.stderr)["status"] == "failed"


@pytest.mark.parametrize(
    "payload",
    [
        b'{"event_id":"private","expected":true,"expected":false,"predicted":true}',
        b"[" * 2000 + b"0" + b"]" * 2000,
    ],
)
def test_ambiguous_or_deeply_nested_json_fails_without_payload(payload):
    with pytest.raises(ValueError, match="invalid or duplicate review row") as error:
        PILOT.summarize(io.BytesIO(payload))
    assert "private" not in str(error.value)
