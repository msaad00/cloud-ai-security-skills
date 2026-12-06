"""Synthetic ASGI admission/latency probe. No sockets, cloud calls or sink writes."""

from __future__ import annotations

import argparse
import asyncio
import importlib.util
import json
import math
import os
import platform
import resource
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]


def load(name: str, path: Path) -> Any:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


async def probe(surface: str, requests: int, worker_ms: int, sink_ms: int) -> dict[str, Any]:
    import httpx

    active = 0
    peak = 0
    lock = threading.Lock()

    def work(*args: Any, **kwargs: Any) -> Any:
        nonlocal active, peak
        with lock:
            active += 1
            peak = max(peak, active)
        try:
            time.sleep(worker_ms / 1000)
            if surface == "sse":
                return {"jsonrpc": "2.0", "id": 1, "result": {}}
            return subprocess.CompletedProcess([], 0, b"{}\n", b"")
        finally:
            with lock:
                active -= 1

    if surface == "sse":
        module = load("capacity_sse", ROOT / "mcp-server/src/transports/sse.py")
        module.dispatch.handle_request = work
        app = module.create_app(
            env={
                "MCP_SSE_BEARER_KEYS": "capacity-test",
                "MCP_SSE_MAX_INFLIGHT": "4",
                "MCP_SSE_REQUEST_BURST": "1000",
                "MCP_SSE_REQUESTS_PER_SECOND": "1000",
            }
        )
        endpoint, body = "/rpc", {"jsonrpc": "2.0", "id": 1, "method": "ping"}
    else:
        os.environ.update(
            {
                "WEBHOOK_ALLOWED_SKILLS": "ingest-cloudtrail-ocsf",
                "WEBHOOK_BEARER_TOKEN": "capacity-test",
                "WEBHOOK_SINK_TARGETS": "",
                "WEBHOOK_MAX_INFLIGHT": "4",
                "WEBHOOK_REQUEST_BURST": "1000",
                "WEBHOOK_REQUESTS_PER_SECOND": "1000",
            }
        )
        os.environ.pop("WEBHOOK_HMAC_SECRETS", None)
        os.environ.pop("WEBHOOK_SINK_CONFIG", None)
        module = load("capacity_webhook", ROOT / "runners/webhook-receiver/src/server.py")
        module.subprocess.run = work

        def sink(*args: Any) -> list[Any]:
            time.sleep(sink_ms / 1000)
            return []

        module.fan_out = sink
        app = module.app
        endpoint, body = "/webhook/ingest-cloudtrail-ocsf", {}
    timings: list[float] = []
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://capacity",
        headers={"Authorization": "Bearer capacity-test"},
    ) as client:

        async def request() -> int:
            started = time.perf_counter()
            response = await client.post(endpoint, json=body)
            timings.append((time.perf_counter() - started) * 1000)
            return response.status_code

        started = time.perf_counter()
        tasks = [asyncio.create_task(request()) for _ in range(requests)]
        # Let request coroutines reach their worker wait before probing health.
        await asyncio.sleep(0.01)
        health_start = time.perf_counter()
        health = await client.get("/healthz")
        health_ms = (time.perf_counter() - health_start) * 1000
        statuses = await asyncio.gather(*tasks)
        elapsed = time.perf_counter() - started
        recovered = await request()
    accepted = sum(s in (200, 202, 204) for s in statuses)
    rejected = statuses.count(429)
    assert health.status_code == 200 and recovered in (200, 202, 204)
    assert accepted + rejected == requests and peak <= 4
    assert accepted > 0
    if requests > 4:
        assert rejected > 0, "burst did not exercise overload rejection"
    ordered = sorted(timings[:-1])
    return {
        "surface": surface,
        "backend": "in_process_asgi_synthetic_worker",
        "requests": requests,
        "accepted": accepted,
        "rejected_429": rejected,
        "peak_active_workers": peak,
        "configured_inflight": 4,
        "worker_delay_ms": worker_ms,
        "sink_delay_ms": sink_ms if surface == "webhook" else 0,
        "elapsed_ms": round(elapsed * 1000, 2),
        "accepted_per_second": round(accepted / elapsed, 2),
        "p50_ms": round(statistics.median(ordered), 2),
        "p95_ms": round(ordered[max(0, math.ceil(len(ordered) * 0.95) - 1)], 2),
        "health_ms": round(health_ms, 2),
        "recovered": True,
        "peak_process_rss_mib": round(
            resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
            / (1024 * 1024 if sys.platform == "darwin" else 1024),
            2,
        ),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=Path("ingress-capacity-results.json"))
    parser.add_argument("--surface", choices=["sse", "webhook"])
    parser.add_argument("--requests", type=int, default=16)
    parser.add_argument("--worker-ms", type=int, default=100)
    parser.add_argument("--sink-ms", type=int, default=100)
    args = parser.parse_args()
    if (
        not 1 <= args.requests <= 1000
        or not 20 <= args.worker_ms <= 5000
        or not 0 <= args.sink_ms <= 5000
    ):
        parser.error("bounded probe requires requests 1..1000, worker-ms 20..5000, sink-ms 0..5000")
    if args.surface:
        result = asyncio.run(probe(args.surface, args.requests, args.worker_ms, args.sink_ms))
        args.output.write_text(json.dumps(result, indent=2) + "\n")
        return 0
    rows = []
    # Each case owns fresh process state and a separate RSS measurement.
    with tempfile.TemporaryDirectory(prefix="ingress-capacity-") as tmp:
        for surface in ["sse", "webhook"]:
            for count in [1, 4, args.requests]:
                output = Path(tmp) / f"{surface}-{count}.json"
                subprocess.run(
                    [
                        sys.executable,
                        __file__,
                        "--surface",
                        surface,
                        "--requests",
                        str(count),
                        "--worker-ms",
                        str(args.worker_ms),
                        "--sink-ms",
                        str(args.sink_ms),
                        "--output",
                        str(output),
                    ],
                    check=True,
                    timeout=60,
                )
                rows.append(json.loads(output.read_text()))
    report = {
        "evidence": "synthetic_control_validation_not_production_capacity",
        "python": platform.python_version(),
        "platform": platform.platform(),
        "cases": rows,
    }
    args.output.write_text(json.dumps(report, indent=2) + "\n")
    print(f"Validated {len(rows)} synthetic admission cases; results: {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
