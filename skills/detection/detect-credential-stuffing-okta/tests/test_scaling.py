"""Dense-input parity and scaling tests for detect-credential-stuffing-okta.

The parity digest was captured from the detector before the deque/counter
rewrite, so any change in findings or their serialized bytes fails here.
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import sys
import time
from pathlib import Path

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from detect import detect  # type: ignore[import-not-found]  # noqa: E402

GOLDEN = Path(__file__).resolve().parents[3] / "detection-engineering" / "golden"
TEMPLATES = [
    json.loads(line)
    for line in (GOLDEN / "okta_credential_stuffing_input.ocsf.jsonl").read_text().splitlines()
    if line.strip()
]
FAILURE = next(e for e in TEMPLATES if e["status_id"] == 2)
SUCCESS = next(e for e in TEMPLATES if e["status_id"] == 1)
BASE_MS = 1775797200000
PARITY_EVENTS = 3000
PARITY_FINDINGS = 40
PARITY_SHA256 = "d438b4c3b58f420ad7a96ab18a89bac72f2fe42da1b0b73607744d1c975a471d"


def dense_events(
    n: int, *, users: int, step_ms: int, success_every: int, gap_every: int = 0
) -> list[dict]:
    events = []
    for i in range(n):
        template = SUCCESS if i % success_every == success_every - 1 else FAILURE
        event = copy.deepcopy(template)
        user = f"00u-dense-{i % users}"
        event["user"] = {"uid": user, "email_addr": f"{user}@example.com"}
        event["src_endpoint"] = {"ip": f"203.0.113.{(i // 7) % 6}"}
        event["session"] = {"uid": f"sess-{i % 17}"}
        # Every 101st event replays the previous uid to exercise de-duplication.
        event["metadata"]["uid"] = f"e-{i - 1 if i % 101 == 100 else i}"
        # Periodic gaps longer than the window force buffer eviction.
        gaps = i // gap_every if gap_every else 0
        event["time"] = BASE_MS + i * step_ms + gaps * 10 * 60 * 1000
        events.append(event)
    return events


def _serialize(findings) -> list[str]:
    return [json.dumps(f, separators=(",", ":")) for f in findings]


def _best_time(n: int) -> float:
    events = dense_events(n, users=1, step_ms=1, success_every=1000)
    best = float("inf")
    for _ in range(2):
        start = time.perf_counter()
        list(detect(events))
        best = min(best, time.perf_counter() - start)
    return best


def test_dense_output_matches_pre_rewrite_digest():
    events = dense_events(PARITY_EVENTS, users=40, step_ms=20, success_every=13, gap_every=900)
    lines = _serialize(detect(events))
    # Preserve the historical behavioral digest across the v0.18 vendor rename.
    lines = [
        line.replace(
            '"koda-ai-studio/cloud-ai-security-skills"', '"msaad00/cloud-ai-security-skills"'
        )
        for line in lines
    ]
    digest = hashlib.sha256("\n".join(lines).encode("utf-8")).hexdigest()
    assert (len(lines), digest) == (PARITY_FINDINGS, PARITY_SHA256)


def test_single_user_dense_window_scales_near_linearly():
    # Retry the whole measurement: a load spike on a shared runner can skew one
    # attempt, but a quadratic regression exceeds the bound on every attempt.
    _best_time(1000)  # warm-up
    ratios = []
    for _ in range(3):
        small = _best_time(5000)
        large = _best_time(20000)
        ratios.append(large / small)
        if ratios[-1] <= 8:
            break
    # 4x the events; quadratic behaviour shows up as ~16x. Bound is generous for CI noise.
    assert min(ratios) <= 8, f"5k->20k ratios across attempts: {ratios}"
