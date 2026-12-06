"""Produce local, synthetic engineering evidence; never accepts customer input."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import subprocess
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "skills/detection-engineering/golden/cloudtrail_raw_sample.jsonl"
STAGES = {
    "ingest": "skills/ingestion/ingest-cloudtrail-ocsf/src/ingest.py",
    "detect": "skills/detection/detect-aws-access-key-creation/src/detect.py",
    "export": "skills/view/convert-ocsf-to-sarif/src/convert.py",
}


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def run_stage(stage: str, payload: bytes) -> subprocess.CompletedProcess[bytes]:
    # Fixed local entrypoints and synthetic input only. Do not inherit provider
    # credentials, caller identity or runtime overrides from the reviewer's shell.
    env = {key: os.environ[key] for key in ("PATH", "SYSTEMROOT") if key in os.environ}
    env.update({"PYTHONPATH": str(ROOT), "PYTHONUTF8": "1"})
    return subprocess.run(
        [sys.executable, str(ROOT / STAGES[stage])],
        input=payload,
        capture_output=True,
        timeout=30,
        cwd=ROOT,
        env=env,
        check=False,
    )


def rows(payload: bytes) -> list[dict[str, Any]]:
    result = [json.loads(line) for line in payload.splitlines() if line.strip()]
    if any(not isinstance(row, dict) for row in result):
        raise ValueError("stage output contains a non-object")
    return result


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def build_evidence(output: Path) -> dict[str, Any]:
    # An exclusive directory avoids overwriting earlier evidence or following
    # attacker-planted artifact symlinks. A failed run retains a failed receipt.
    output.mkdir(mode=0o700, parents=False, exist_ok=False)
    receipt: dict[str, Any] = {
        "schema_version": 1,
        "status": "failed",
        "scope": "synthetic local CloudTrail -> OCSF -> SARIF; no cloud calls",
        "python": platform.python_version(),
        "checks": [],
        "artifacts": {},
        "not_established": [
            "malicious intent",
            "production precision or recall",
            "production capacity",
            "customer adoption",
            "cloud remediation",
            "independent attestation",
        ],
    }

    def save(name: str, payload: bytes) -> None:
        (output / name).write_bytes(payload)
        receipt["artifacts"][name] = {"sha256": sha256(payload), "bytes": len(payload)}

    def invoke(stage: str, payload: bytes, label: str, expected: int = 0) -> bytes:
        result = run_stage(stage, payload)
        save(f"{label}.stdout", result.stdout)
        save(f"{label}.stderr", result.stderr)
        receipt["checks"].append(
            {"name": label, "exit_code": result.returncode, "expected_exit_code": expected}
        )
        require(result.returncode == expected, f"{label}: unexpected exit code")
        return result.stdout

    try:
        revision = subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=ROOT, timeout=10, text=True
        ).strip()
        dirty = subprocess.check_output(
            ["git", "status", "--porcelain", "--untracked-files=normal"],
            cwd=ROOT,
            timeout=10,
            text=True,
        )
        receipt["revision"] = revision
        receipt["worktree_dirty"] = bool(dirty.strip())
        # Do not publish workstation paths or unrelated filenames from git status.
        receipt["entrypoint_sha256"] = {
            path: sha256((ROOT / path).read_bytes()) for path in STAGES.values()
        }
        raw = FIXTURE.read_bytes()
        save("input.synthetic.jsonl", raw)
        normalized = invoke("ingest", raw, "normalize")
        events = rows(normalized)
        require(len(events) == 4, "expected four normalized events")
        detected = invoke("detect", normalized, "detect")
        findings = rows(detected)
        require(len(findings) == 1, "expected one finding")
        exported = invoke("export", detected, "export")
        results = json.loads(exported)["runs"][0]["results"]
        require(len(results) == 1 and results[0]["ruleId"] == "T1098", "SARIF result mismatch")
        source = rows(raw)[0]
        reference = {
            "uid": source["eventID"],
            "producer": "ingest-cloudtrail-ocsf",
            "account_uid": source["recipientAccountId"],
            "region": source["awsRegion"],
        }
        require(findings[0]["evidence"]["source_event"] == reference, "finding provenance mismatch")
        require(
            results[0]["properties"]["evidence"]["source_event"] == reference,
            "SARIF provenance mismatch",
        )
        require(invoke("detect", normalized, "repeat") == detected, "replay changed finding bytes")
        nonmatches = b"\n".join(json.dumps(event).encode() for event in events[1:])
        require(
            not rows(invoke("detect", nonmatches, "unrelated_nonmatches")),
            "unrelated events produced findings",
        )
        failed = dict(source, errorCode="AccessDenied", errorMessage="synthetic denied request")
        failed_events = invoke("ingest", json.dumps(failed).encode(), "denied_normalize")
        require(
            not rows(invoke("detect", failed_events, "denied_nonmatch")),
            "denied key creation produced a finding",
        )
        rejected = invoke("ingest", raw + b"\n{invalid", "malformed_rejected", expected=1)
        errors = rows(rejected)
        require(
            len(errors) == 1 and errors[0].get("error_class") == "contract",
            "rejected batch leaked partial event rows",
        )
        receipt["observations"] = {
            "input_events": 4,
            "normalized_events": 4,
            "findings": 1,
            "sarif_results": 1,
            "source_reference": reference,
        }
        receipt["status"] = "passed"
    except Exception as exc:
        # Diagnostics are fixed stage labels or exception types, not arbitrary
        # child output. Artifacts retain the synthetic-only stage diagnostics.
        receipt["failure_type"] = type(exc).__name__
        raise
    finally:
        (output / "receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")
    return receipt


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output", required=True, type=Path, help="New directory in an existing parent"
    )
    args = parser.parse_args()
    try:
        receipt = build_evidence(args.output)
    except Exception as exc:
        print(f"Evidence run failed ({type(exc).__name__}); no success claim.", file=sys.stderr)
        return 1
    print(
        f"Passed {len(receipt['checks'])} synthetic stage checks; receipt: {args.output / 'receipt.json'}"
    )
    if receipt["worktree_dirty"]:
        print("Worktree is dirty: rerun from a clean revision before sharing as commit evidence.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
