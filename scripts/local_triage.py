"""Count local rule matches without disclosing event content to an agent."""

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "mcp-server/src"))
from one_shot import run_bytes  # noqa: E402

LIMIT = 4 * 1024 * 1024
ROUTES = {
    "tool-drift": ("mcp-proxy", "mcp-tool-drift", "mcp_proxy_raw_sample.jsonl"),
    "prompt-injection": (
        "mcp-proxy",
        "prompt-injection-mcp-proxy",
        "mcp_prompt_injection_raw.jsonl",
    ),
    "access-key": ("cloudtrail", "aws-access-key-creation", "cloudtrail_raw_sample.jsonl"),
}


def stage(path: Path, payload: bytes) -> bytes:
    result = run_bytes(
        [sys.executable, str(path)],
        cwd=ROOT,
        input=payload,
        env={"PATH": os.defpath, "PYTHONUTF8": "1"},
        timeout=30,
        max_bytes=LIMIT,
    )
    if result.returncode:
        raise ValueError("stage failed")
    return result.stdout


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rule", choices=ROUTES)
    parser.add_argument(
        "--demo", action="store_true", help="use a synthetic fixture instead of stdin"
    )
    args = parser.parse_args()
    ingest, detector, fixture = ROUTES[args.rule]
    try:
        if os.name != "posix":
            raise ValueError("requires POSIX")
        if args.demo:
            payload = (ROOT / "skills/detection-engineering/golden" / fixture).read_bytes()
        else:
            payload = sys.stdin.buffer.read(LIMIT + 1)
        if not payload.strip() or len(payload) > LIMIT:
            raise ValueError("invalid size")
        events = stage(ROOT / f"skills/ingestion/ingest-{ingest}-ocsf/src/ingest.py", payload)
        if not events.strip():
            raise ValueError("no supported events")
        findings = stage(ROOT / f"skills/detection/detect-{detector}/src/detect.py", events)
        rows = [json.loads(line) for line in findings.splitlines() if line.strip()]
        if any(not isinstance(row, dict) or row.get("class_uid") != 2004 for row in rows):
            raise ValueError("invalid finding")
    except (OSError, ValueError, subprocess.SubprocessError, RecursionError):
        print("Triage incomplete. Check input format, size and runtime locally.", file=sys.stderr)
        return 1
    print(
        json.dumps(
            {
                "rule": args.rule,
                "synthetic": args.demo,
                "normalized_events": len(events.splitlines()),
                "matches": len(rows),
            }
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
