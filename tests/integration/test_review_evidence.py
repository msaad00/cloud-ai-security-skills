"""The review bundle must exercise real entrypoints and fail honestly."""

import importlib.util
import json
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location(
    "review_evidence", ROOT / "scripts/review_evidence.py"
)
assert SPEC and SPEC.loader
EVIDENCE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(EVIDENCE)


def test_review_bundle_replays_real_pipeline_and_hashes_artifacts(tmp_path):
    output = tmp_path / "proof"
    receipt = EVIDENCE.build_evidence(output)
    assert receipt["status"] == "passed"
    assert len(receipt["checks"]) == 8
    assert receipt["observations"]["source_reference"]["uid"] == "e1-create-key"
    for name, metadata in receipt["artifacts"].items():
        payload = (output / name).read_bytes()
        assert metadata == {"sha256": EVIDENCE.sha256(payload), "bytes": len(payload)}
    assert json.loads((output / "receipt.json").read_text()) == receipt
    with pytest.raises(FileExistsError):
        EVIDENCE.build_evidence(output)
    assert json.loads((output / "receipt.json").read_text()) == receipt


@pytest.mark.parametrize("failure", ["exit", "partial", "provenance"])
def test_failed_review_never_gets_success_receipt(tmp_path, monkeypatch, failure):
    real_run = EVIDENCE.run_stage

    def broken(stage, payload):
        result = real_run(stage, payload)
        if stage == "ingest" and failure == "exit":
            return subprocess.CompletedProcess([], 42, b"", b"synthetic failure")
        if stage == "ingest" and failure == "partial" and b"{invalid" in payload:
            result.stdout = b'{"class_uid": 6003}\n' + result.stdout
        if stage == "detect" and failure == "provenance" and result.stdout:
            finding = json.loads(result.stdout)
            finding["evidence"]["source_event"]["uid"] = "wrong-source"
            result.stdout = json.dumps(finding).encode()
        return result

    monkeypatch.setattr(EVIDENCE, "run_stage", broken)
    output = tmp_path / "failed"
    with pytest.raises(ValueError):
        EVIDENCE.build_evidence(output)
    receipt = json.loads((output / "receipt.json").read_text())
    assert receipt["status"] == "failed"
    assert receipt["failure_type"] == "ValueError"
