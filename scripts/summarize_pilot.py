"""Summarize a privately reviewed sample; no telemetry or automatic accuracy labels."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import sys
from collections import Counter
from pathlib import Path
from typing import Any, BinaryIO

MAX_ROWS = 100_000
MAX_LINE_BYTES = 64 * 1024


def _number(value: Any) -> bool:
    return type(value) in (int, float) and 0 <= value <= 1_000_000 and math.isfinite(value)


def _unique_fields(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    row = dict(pairs)
    if len(row) != len(pairs):
        raise ValueError("duplicate JSON field")
    return row


def summarize(stream: BinaryIO, hourly_rate: float | None = None) -> dict[str, Any]:
    if hourly_rate is not None and not _number(hourly_rate):
        raise ValueError("hourly rate must be finite and between 0 and 1000000")
    counts: Counter[str] = Counter()
    ids: set[str] = set()
    digest = hashlib.sha256()
    minutes = 0.0
    line_number = 0
    while line := stream.readline(MAX_LINE_BYTES + 1):
        line_number += 1
        digest.update(line)
        if len(line) > MAX_LINE_BYTES:
            raise ValueError(f"line {line_number}: exceeds 64 KiB")
        if not line.strip():
            continue
        if len(ids) >= MAX_ROWS:
            raise ValueError("sample exceeds 100000 rows")
        try:
            row = json.loads(line, object_pairs_hook=_unique_fields)
            if not isinstance(row, dict):
                raise ValueError
            allowed = {
                "event_id",
                "expected",
                "predicted",
                "disposition",
                "traceable",
                "review_minutes",
            }
            if set(row) - allowed or not {"event_id", "expected", "predicted"} <= set(row):
                raise ValueError
            uid = row["event_id"]
            if not isinstance(uid, str) or not uid.strip() or len(uid) > 256 or uid in ids:
                raise ValueError
            expected, predicted = row["expected"], row["predicted"]
            if type(predicted) is not bool or (expected is not None and type(expected) is not bool):
                raise ValueError
            disposition = row.get("disposition")
            traceable = row.get("traceable")
            if disposition not in (None, "actionable", "expected-approved", "unresolved"):
                raise ValueError
            if traceable is not None and type(traceable) is not bool:
                raise ValueError
            if not predicted and (disposition is not None or traceable is not None):
                raise ValueError
            review_minutes = row.get("review_minutes")
            if review_minutes is not None and not _number(review_minutes):
                raise ValueError
        except (ValueError, TypeError, UnicodeError, OverflowError, RecursionError):
            raise ValueError(f"line {line_number}: invalid or duplicate review row") from None
        ids.add(uid)
        counts["rows"] += 1
        counts["predicted_positive"] += int(predicted)
        if expected is None:
            counts["unlabelled"] += 1
        else:
            counts[
                {
                    (True, True): "tp",
                    (False, True): "fp",
                    (True, False): "fn",
                    (False, False): "tn",
                }[expected, predicted]
            ] += 1
        if predicted:
            counts[disposition or "disposition_unknown"] += 1
            counts[
                "traceable"
                if traceable is True
                else "untraceable"
                if traceable is False
                else "traceability_unknown"
            ] += 1
        if review_minutes is None:
            counts["review_time_unknown"] += 1
        else:
            minutes += review_minutes
    if not ids:
        raise ValueError("sample contains no review rows")
    precision_denom = counts["tp"] + counts["fp"]
    recall_denom = counts["tp"] + counts["fn"]
    complete = counts["unlabelled"] == 0
    return {
        "schema_version": 1,
        "scope": "caller-labelled input sample only; not production qualification or adoption evidence",
        "input_sha256": digest.hexdigest(),
        "counts": {
            key: counts[key]
            for key in ("rows", "predicted_positive", "tp", "fp", "fn", "tn", "unlabelled")
        },
        "precision": counts["tp"] / precision_denom if complete and precision_denom else None,
        "recall": counts["tp"] / recall_denom if complete and recall_denom else None,
        "metric_limit": "Null means incomplete labels or zero denominator. Recall requires an independently reviewed sample including nonmatches.",
        "usefulness": {
            key: counts[key]
            for key in ("actionable", "expected-approved", "unresolved", "disposition_unknown")
        },
        "traceability": {
            key: counts[key] for key in ("traceable", "untraceable", "traceability_unknown")
        },
        "effort": {
            "recorded_review_minutes": minutes,
            "rows_without_review_time": counts["review_time_unknown"],
            "hourly_rate": hourly_rate,
            "recorded_review_cost": minutes / 60 * hourly_rate if hourly_rate is not None else None,
            "cost_limit": "Caller-supplied currency and rate; excludes unrecorded review, setup, infrastructure and provider costs.",
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "input",
        type=Path,
        help="Private JSONL sample with expected/predicted boolean labels (expected may be null).",
    )
    parser.add_argument(
        "--hourly-rate",
        type=float,
        help="Optional caller-supplied analyst cost per hour; no market rate is assumed.",
    )
    args = parser.parse_args()
    try:
        with args.input.open("rb") as stream:
            report = summarize(stream, args.hourly_rate)
    except (OSError, ValueError) as error:
        message = str(error) if isinstance(error, ValueError) else "could not read review input"
        print(json.dumps({"status": "failed", "error": message}), file=sys.stderr)
        return 1
    print(json.dumps(report, indent=2, allow_nan=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
