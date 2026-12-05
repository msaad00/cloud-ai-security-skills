"""Check scanner SARIF before publishing; never synthesize a clean result."""

from __future__ import annotations

import json
import sys
from pathlib import Path


def validate(path: Path) -> None:
    """Validate the publication envelope, not the complete SARIF schema."""
    doc = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(doc, dict) or doc.get("version") != "2.1.0":
        raise ValueError("expected SARIF 2.1.0")
    runs = doc.get("runs")
    if not isinstance(runs, list) or not runs:
        raise ValueError("expected at least one scanner run")
    for run in runs:
        if not isinstance(run, dict):
            raise ValueError("invalid scanner run")
        tool = run.get("tool")
        driver = tool.get("driver") if isinstance(tool, dict) else None
        if (
            not isinstance(driver, dict)
            or not isinstance(driver.get("name"), str)
            or not driver["name"].strip()
        ):
            raise ValueError("missing scanner identity")
        results = run.get("results")
        if not isinstance(results, list) or not all(isinstance(r, dict) for r in results):
            raise ValueError("missing or invalid results")
        invocations = run.get("invocations", [])
        if not isinstance(invocations, list) or any(
            not isinstance(i, dict) or i.get("executionSuccessful") is False for i in invocations
        ):
            raise ValueError("scanner reported an unsuccessful invocation")


def main() -> int:
    try:
        validate(Path(sys.argv[1]))
    except (IndexError, OSError, ValueError) as exc:
        print(f"SARIF publication rejected: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
