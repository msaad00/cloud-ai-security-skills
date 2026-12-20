"""Dense-input parity and scaling tests for detect-lateral-movement.

The scoped-identity digest pins serialized output; a simple exhaustive
reference also verifies that the optimized scan does not suppress accounts.
"""

from __future__ import annotations

import copy
import hashlib
import io
import json
import os
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from detect import detect, main  # type: ignore[import-not-found]  # noqa: E402

GOLDEN = Path(__file__).resolve().parents[3] / "detection-engineering" / "golden"
TEMPLATES = [
    json.loads(line)
    for line in (GOLDEN / "lateral_movement_input.ocsf.jsonl").read_text().splitlines()
    if line.strip()
]
ANCHOR, FLOW = TEMPLATES[0], TEMPLATES[1]
BASE_MS = ANCHOR["time"]
PARITY_EVENTS = 3000
PARITY_FINDINGS = 1923
PARITY_SHA256 = "7576819cd2a8a4ae10e12367b73c5b2b6272272a04644433d88095b1b5449bf0"


def _anchor(i: int, time_ms: int, session: str, account: str | None) -> dict:
    event = copy.deepcopy(ANCHOR)
    event["time"] = time_ms
    event["metadata"]["uid"] = f"a-{i}"
    event["actor"]["session"]["uid"] = session
    if account is not None:
        event["cloud"]["account"]["uid"] = account
        event["actor"]["user"]["account"]["uid"] = account
    return event


def _flow(j: int, time_ms: int, ip: str, port: int, account: str | None) -> dict:
    event = copy.deepcopy(FLOW)
    event["time"] = time_ms
    event["metadata"]["uid"] = f"f-{j}"
    event["dst_endpoint"]["ip"] = ip
    event["dst_endpoint"]["port"] = port
    if account is None:
        del event["cloud"]["account"]
    else:
        event["cloud"]["account"]["uid"] = account
    return event


def mixed_events(n: int) -> list[dict]:
    """Several sessions and accounts, flows inside and outside the window."""
    events = []
    for i in range(n // 2):
        account = "222233334444" if i % 3 == 2 else "111122223333"
        events.append(_anchor(i, BASE_MS + i * 7000, f"S{i % 4}", account))
    for j in range(n - n // 2):
        account = None if j % 11 == 10 else ("222233334444" if j % 5 == 4 else "111122223333")
        ip = f"10.0.{j % 30}.{j % 7}"
        events.append(_flow(j, BASE_MS + j * 3000 + 500, ip, (22, 3389, 5432)[j % 3], account))
    return events


def dense_events(n: int) -> list[dict]:
    """One session's anchors followed by n/2 distinct internal destinations."""
    half = n // 2
    events = [_anchor(i, BASE_MS + i * 10, "S0", None) for i in range(half)]
    for j in range(half):
        ip = f"10.{(j >> 16) & 255}.{(j >> 8) & 255}.{j & 255}"
        events.append(_flow(j, BASE_MS + half * 10 + j, ip, 22, "111122223333"))
    return events


def _serialize(findings) -> list[str]:
    return [json.dumps(f, separators=(",", ":")) for f in findings]


def _best_time(n: int) -> float:
    events = dense_events(n)
    best = float("inf")
    for _ in range(2):
        start = time.perf_counter()
        list(detect(events))
        best = min(best, time.perf_counter() - start)
    return best


def test_mixed_output_matches_scoped_identity_digest():
    lines = _serialize(detect(mixed_events(PARITY_EVENTS)))
    # Preserve the historical behavioral digest across the v0.18 vendor rename.
    lines = [
        line.replace(
            '"koda-ai-studio/cloud-ai-security-skills"', '"msaad00/cloud-ai-security-skills"'
        )
        for line in lines
    ]
    digest = hashlib.sha256("\n".join(lines).encode("utf-8")).hexdigest()
    assert (len(lines), digest) == (PARITY_FINDINGS, PARITY_SHA256)


def test_dense_session_scales_near_linearly():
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
    # 4x the events; anchors x destinations shows up as ~16x. Bound is generous for CI noise.
    assert min(ratios) <= 8, f"5k->20k ratios across attempts: {ratios}"


def test_optimized_scan_matches_exhaustive_scoped_reference():
    import detect as module

    events = [module._normalize_event(event) for event in mixed_events(PARITY_EVENTS)]
    anchors = sorted(
        (e for e in events if module.is_identity_pivot_anchor(e)), key=lambda e: e["time_ms"]
    )
    flows = sorted((e for e in events if module._is_candidate_flow(e)), key=lambda e: e["time_ms"])
    expected = {}
    for anchor in anchors:
        for flow in flows:
            if not 0 <= flow["time_ms"] - anchor["time_ms"] <= module.CORRELATION_WINDOW_MS:
                continue
            if anchor["provider"] and anchor["provider"] != flow["provider"]:
                continue
            if (
                anchor["account_uid"]
                and flow["account_uid"]
                and anchor["account_uid"] != flow["account_uid"]
            ):
                continue
            key = (
                anchor["provider"],
                anchor["account_uid"],
                flow["provider"],
                flow["account_uid"],
                anchor["session_uid"],
                flow["dst_ip"],
                flow["dst_port"],
            )
            if key not in expected:
                expected[key] = module._build_native_finding(anchor_event=anchor, flow_event=flow)
    actual = list(detect(mixed_events(PARITY_EVENTS), output_format="native"))
    assert sorted(actual, key=lambda f: f["finding_uid"]) == sorted(
        expected.values(), key=lambda f: f["finding_uid"]
    )


@pytest.mark.parametrize("use_cli", [False, True])
def test_irrelevant_input_is_released_before_next_batch(use_cli, monkeypatch):
    """Retention must depend on candidates, not the size of an unrelated export."""
    import weakref

    live = weakref.WeakValueDictionary()
    peak = 0

    class Event(dict):
        pass

    def unrelated_events():
        nonlocal peak
        for index in range(2000):
            event = Event(
                class_uid=6003,
                time=BASE_MS,
                api={"operation": "ListBuckets"},
                cloud={"provider": "AWS"},
            )
            live[index] = event
            peak = max(peak, len(live))
            yield event

    if use_cli:
        monkeypatch.setitem(main.__globals__, "load_jsonl", lambda _: unrelated_events())
        monkeypatch.setattr(sys, "stdin", io.StringIO(""))
        output = io.StringIO()
        monkeypatch.setattr(sys, "stdout", output)
        assert main([]) == 0
        assert output.getvalue() == ""
    else:
        assert list(detect(unrelated_events())) == []
    assert peak <= 3, f"retained {peak} irrelevant raw events"
    assert len(live) == 0
