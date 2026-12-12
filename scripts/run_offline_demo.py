"""Replay fixed synthetic security workflows locally, with inspectable evidence."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
GOLDEN = ROOT / "skills/detection-engineering/golden"
sys.path.insert(0, str(ROOT / "mcp-server/src"))
from one_shot import run_bytes  # noqa: E402

SCENARIOS = {
    "mcp-prompt-injection": {
        "inputs": [("ingest-mcp-proxy-ocsf", "mcp_prompt_injection_raw.jsonl")],
        "detector": "detect-prompt-injection-mcp-proxy",
        "expected": "mcp_prompt_injection_pipe_findings.ocsf.jsonl",
        "events": 2,
    },
    "lateral-movement": {
        "inputs": [
            ("ingest-cloudtrail-ocsf", "aws_lateral_movement_raw_cloudtrail.json"),
            ("ingest-vpc-flow-logs-ocsf", "aws_lateral_movement_raw_vpcflow.log"),
        ],
        "detector": "detect-lateral-movement",
        "expected": "lateral_movement_pipe_findings.ocsf.jsonl",
        "events": 6,
    },
}


def _rows(payload: bytes) -> list[dict[str, Any]]:
    rows = [json.loads(line) for line in payload.splitlines() if line.strip()]
    if any(not isinstance(row, dict) for row in rows):
        raise ValueError("stage emitted a non-object row")
    return rows


def run_demo(scenario: str, output: Path) -> dict[str, Any]:
    if scenario not in SCENARIOS:
        raise ValueError("unknown scenario")
    if os.name != "posix":
        raise ValueError("offline demos require Linux or macOS")
    config: dict[str, Any] = SCENARIOS[scenario]
    output.mkdir(mode=0o700, exist_ok=False)
    receipt: dict[str, Any] = {
        "schema_version": 1,
        "scenario": scenario,
        "status": "failed",
        "scope": "fixed synthetic fixtures; no cloud, model or remediation calls",
        "artifacts": {},
        "source_sha256": {},
        "stages": [],
    }
    env = {key: os.environ[key] for key in ("PATH", "SYSTEMROOT") if key in os.environ}
    env["PYTHONUTF8"] = "1"

    def source(path: Path) -> bytes:
        payload = path.read_bytes()
        receipt["source_sha256"][str(path.relative_to(ROOT))] = hashlib.sha256(payload).hexdigest()
        return payload

    def save(name: str, payload: bytes) -> None:
        with (output / name).open("xb") as stream:
            stream.write(payload)
        receipt["artifacts"][name] = {
            "sha256": hashlib.sha256(payload).hexdigest(),
            "bytes": len(payload),
        }

    def stage(label: str, entrypoint: Path, payload: bytes) -> bytes:
        source(entrypoint)
        result = run_bytes(
            [sys.executable, str(entrypoint)],
            input=payload,
            cwd=ROOT,
            env=env,
            timeout=30,
            max_bytes=4 * 1024 * 1024,
        )
        receipt["stages"].append({"stage": label, "exit_code": result.returncode})
        save(label + ".stdout", result.stdout)
        save(label + ".stderr", result.stderr)
        if result.returncode:
            raise ValueError(f"{label} failed; see local stage evidence")
        return result.stdout

    try:
        streams = []
        for index, (skill, fixture) in enumerate(config["inputs"]):
            streams.append(
                stage(
                    f"ingest-{index + 1}",
                    ROOT / "skills/ingestion" / skill / "src/ingest.py",
                    source(GOLDEN / fixture),
                )
            )
        events = b"\n".join(streams)
        if len(_rows(events)) != config["events"]:
            raise ValueError("unexpected normalized event count")
        save("events.ocsf.jsonl", events)
        findings = stage(
            "detect", ROOT / "skills/detection" / config["detector"] / "src/detect.py", events
        )
        expected = _rows(source(GOLDEN / config["expected"]))
        if _rows(findings) != expected:
            raise ValueError("findings differ from the committed synthetic expectation")
        save("findings.ocsf.jsonl", findings)
        sarif = stage("export", ROOT / "skills/view/convert-ocsf-to-sarif/src/convert.py", findings)
        if len(json.loads(sarif)["runs"][0]["results"]) != len(expected):
            raise ValueError("SARIF finding count mismatch")
        save("findings.sarif", sarif)
        receipt.update(status="passed", normalized_events=config["events"], findings=len(expected))
    except Exception as error:
        receipt["failure_type"] = type(error).__name__
        raise
    finally:
        # Always retain failure evidence, but never mark a partial run passed.
        with (output / "receipt.json").open("x", encoding="utf-8") as stream:
            json.dump(receipt, stream, indent=2)
    return receipt


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("scenario", choices=tuple(SCENARIOS))
    parser.add_argument(
        "--output",
        type=Path,
        required=True,
        help="New directory for local demo evidence; never overwritten.",
    )
    args = parser.parse_args()
    try:
        receipt = run_demo(args.scenario, args.output)
    except Exception as error:
        # Keep raw child output and exception details out of the public summary.
        print(
            json.dumps(
                {
                    "status": "failed",
                    "error_type": type(error).__name__,
                    "next_step": "Use a new output directory; inspect receipt.json and stage stderr if created.",
                }
            ),
            file=sys.stderr,
        )
        return 1
    print(json.dumps(receipt, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
