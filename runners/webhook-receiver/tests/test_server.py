"""End-to-end tests for the FastAPI receiver. Skipped when fastapi /
httpx are not available — they are an opt-in extra."""

from __future__ import annotations

import hashlib
import hmac
import importlib.util
import json
import sys
import time
from pathlib import Path

import pytest

fastapi = pytest.importorskip("fastapi")
httpx = pytest.importorskip("httpx")

from fastapi.testclient import TestClient  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[3]
SERVER_PATH = REPO_ROOT / "runners" / "webhook-receiver" / "src" / "server.py"
spec = importlib.util.spec_from_file_location("webhook_server_test", SERVER_PATH)
assert spec and spec.loader


def _load_server(monkeypatch):
    """Reload the server module so test env vars take effect."""
    if "webhook_server_test" in sys.modules:
        del sys.modules["webhook_server_test"]
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _hex_hmac(secret: str, body: bytes) -> str:
    return hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()


def _signed(secret: str, body: bytes, ts: int | None = None) -> dict[str, str]:
    stamp = str(int(time.time()) if ts is None else ts)
    sig = _hex_hmac(secret, stamp.encode() + b"." + body)
    return {"X-Hub-Signature-256": f"sha256={sig}", "X-Webhook-Timestamp": stamp}


class _Done:
    returncode = 0
    stdout = b""
    stderr = b""


def _capture_audit(monkeypatch, server) -> list[dict]:
    events: list[dict] = []
    monkeypatch.setattr(server, "_emit_audit", events.append)
    return events


def test_replay_cache_full_rejects_new_work_without_forgetting_duplicates(monkeypatch):
    monkeypatch.setenv("WEBHOOK_ALLOWED_SKILLS", "ingest-cloudtrail-ocsf")
    monkeypatch.setenv("WEBHOOK_HMAC_SECRETS", json.dumps({"ingest-cloudtrail-ocsf": "secret"}))
    monkeypatch.delenv("WEBHOOK_BEARER_TOKEN", raising=False)
    server = _load_server(monkeypatch)
    monkeypatch.setattr(server, "REPLAY_CACHE", server.ReplayCache(max_entries=1))
    events = _capture_audit(monkeypatch, server)
    calls = []
    monkeypatch.setattr(server, "run_bytes", lambda *a, **k: calls.append("ingest") or _Done())
    monkeypatch.setattr(server, "fan_out", lambda *a: [])
    client = TestClient(server.app)
    first_headers = _signed("secret", b"{}")
    first = client.post("/webhook/ingest-cloudtrail-ocsf", content=b"{}", headers=first_headers)
    assert first.status_code == 200
    full = client.post(
        "/webhook/ingest-cloudtrail-ocsf",
        content=b'{"new":1}',
        headers=_signed("secret", b'{"new":1}'),
    )
    assert full.status_code == 503
    assert full.headers["retry-after"] == "1"
    assert events[-1]["error_type"] == "replay_capacity_exceeded"
    replay = client.post("/webhook/ingest-cloudtrail-ocsf", content=b"{}", headers=first_headers)
    assert replay.status_code == 401
    assert calls == ["ingest"]
    assert server.ADMISSION._active == 0
    assert len(server.REPLAY_CACHE) == 1


def test_healthz_returns_ok(monkeypatch):
    server = _load_server(monkeypatch)
    client = TestClient(server.app)
    resp = client.get("/healthz")
    assert resp.status_code == 200
    assert resp.json() == {"status": "ok", "service": "webhook-receiver"}


UNAUTH_ROUTES = [
    "this-skill-does-not-exist",
    "ingest-cloudtrail-ocsf",
    "ingest-okta-system-log-ocsf",
    "remediate-mcp-tool-quarantine",
]


@pytest.mark.parametrize(
    "auth_env",
    [
        {},
        {"WEBHOOK_BEARER_TOKEN": "real"},
        {"WEBHOOK_HMAC_SECRETS": json.dumps({"ingest-cloudtrail-ocsf": "secret"})},
    ],
    ids=["no-auth-configured", "bearer-configured", "hmac-configured"],
)
def test_unauthenticated_requests_get_uniform_401_on_every_route(monkeypatch, auth_env):
    """Before auth, an unknown skill, a non-allowlisted skill, a wrong-category
    skill, and an allowlisted skill must be indistinguishable."""
    monkeypatch.setenv("WEBHOOK_ALLOWED_SKILLS", "ingest-cloudtrail-ocsf")
    monkeypatch.delenv("WEBHOOK_BEARER_TOKEN", raising=False)
    monkeypatch.delenv("WEBHOOK_HMAC_SECRETS", raising=False)
    for key, value in auth_env.items():
        monkeypatch.setenv(key, value)
    server = _load_server(monkeypatch)
    client = TestClient(server.app)
    responses = [client.post(f"/webhook/{route}", content=b"{}") for route in UNAUTH_ROUTES]
    assert {r.status_code for r in responses} == {401}
    assert {r.text for r in responses} == {'{"detail":"unauthorized"}'}


def test_unknown_skill_returns_404_after_auth(monkeypatch):
    monkeypatch.setenv("WEBHOOK_ALLOWED_SKILLS", "")
    monkeypatch.setenv("WEBHOOK_BEARER_TOKEN", "real")
    server = _load_server(monkeypatch)
    client = TestClient(server.app)
    resp = client.post(
        "/webhook/this-skill-does-not-exist",
        content=b"{}",
        headers={"Authorization": "Bearer real"},
    )
    assert resp.status_code == 404


def test_known_skill_outside_allowlist_returns_403_after_auth(monkeypatch):
    """Default-deny — the skill ships but the operator has not opted it in."""
    monkeypatch.setenv("WEBHOOK_ALLOWED_SKILLS", "")
    monkeypatch.setenv("WEBHOOK_BEARER_TOKEN", "real")
    server = _load_server(monkeypatch)
    client = TestClient(server.app)
    resp = client.post(
        "/webhook/ingest-cloudtrail-ocsf",
        content=b"{}",
        headers={"Authorization": "Bearer real"},
    )
    assert resp.status_code == 403


def test_remediation_skill_is_refused_even_if_allowlisted(monkeypatch):
    """Receiver refuses non-ingestion categories regardless of allowlist."""
    monkeypatch.setenv("WEBHOOK_ALLOWED_SKILLS", "remediate-mcp-tool-quarantine")
    monkeypatch.setenv("WEBHOOK_BEARER_TOKEN", "real")
    server = _load_server(monkeypatch)
    client = TestClient(server.app)
    resp = client.post(
        "/webhook/remediate-mcp-tool-quarantine",
        content=b"{}",
        headers={"Authorization": "Bearer real"},
    )
    assert resp.status_code == 403
    assert "ingestion" in resp.json()["detail"]


def test_hmac_secret_on_non_allowlisted_skill_returns_403_after_auth(monkeypatch):
    monkeypatch.setenv("WEBHOOK_ALLOWED_SKILLS", "")
    monkeypatch.delenv("WEBHOOK_BEARER_TOKEN", raising=False)
    monkeypatch.setenv("WEBHOOK_HMAC_SECRETS", json.dumps({"ingest-cloudtrail-ocsf": "secret"}))
    server = _load_server(monkeypatch)
    client = TestClient(server.app)
    resp = client.post(
        "/webhook/ingest-cloudtrail-ocsf", content=b"{}", headers=_signed("secret", b"{}")
    )
    assert resp.status_code == 403


def _hmac_server(monkeypatch, **extra_env):
    monkeypatch.setenv("WEBHOOK_ALLOWED_SKILLS", "ingest-cloudtrail-ocsf")
    monkeypatch.delenv("WEBHOOK_BEARER_TOKEN", raising=False)
    monkeypatch.delenv("WEBHOOK_ALLOW_LEGACY_HMAC", raising=False)
    monkeypatch.setenv("WEBHOOK_HMAC_SECRETS", json.dumps({"ingest-cloudtrail-ocsf": "secret"}))
    monkeypatch.setenv("WEBHOOK_SINK_TARGETS", "")
    for key, value in extra_env.items():
        monkeypatch.setenv(key, value)
    server = _load_server(monkeypatch)
    monkeypatch.setattr(server, "run_bytes", lambda *a, **k: _Done())
    return server


@pytest.mark.parametrize(
    ("headers", "reason"),
    [
        ({}, "missing_signature"),
        (
            {"X-Hub-Signature-256": "sha256=" + "0" * 64, "X-Webhook-Timestamp": "1"},
            "signature_invalid",
        ),
        ({"X-Hub-Signature-256": "sha256=" + _hex_hmac("secret", b"{}")}, "missing_timestamp"),
    ],
)
def test_hmac_failures_return_uniform_401_with_reason_in_audit(monkeypatch, headers, reason):
    server = _hmac_server(monkeypatch)
    events = _capture_audit(monkeypatch, server)
    client = TestClient(server.app)
    resp = client.post("/webhook/ingest-cloudtrail-ocsf", content=b"{}", headers=headers)
    assert resp.status_code == 401
    assert resp.json()["detail"] == "unauthorized"
    assert events[-1]["error_type"] == reason


def test_stale_timestamp_returns_401(monkeypatch):
    server = _hmac_server(monkeypatch)
    events = _capture_audit(monkeypatch, server)
    client = TestClient(server.app)
    stale = int(time.time()) - 301
    resp = client.post(
        "/webhook/ingest-cloudtrail-ocsf", content=b"{}", headers=_signed("secret", b"{}", stale)
    )
    assert resp.status_code == 401
    assert events[-1]["error_type"] == "timestamp_out_of_window"


def test_replayed_signed_request_is_rejected(monkeypatch):
    server = _hmac_server(monkeypatch)
    events = _capture_audit(monkeypatch, server)
    client = TestClient(server.app)
    ts = int(time.time())
    headers = _signed("secret", b"{}", ts)
    first = client.post("/webhook/ingest-cloudtrail-ocsf", content=b"{}", headers=headers)
    second = client.post("/webhook/ingest-cloudtrail-ocsf", content=b"{}", headers=headers)
    assert first.status_code == 200, first.text
    assert second.status_code == 401
    assert events[-1]["error_type"] == "replayed_request"
    # A fresh signature for the same body is a new delivery and is accepted.
    third = client.post(
        "/webhook/ingest-cloudtrail-ocsf",
        content=b"{}",
        headers=_signed("secret", b"{}", ts - 1),
    )
    assert third.status_code == 200, third.text


def test_legacy_body_only_hmac_requires_opt_in(monkeypatch):
    legacy = {"X-Hub-Signature-256": "sha256=" + _hex_hmac("secret", b"{}")}
    server = _hmac_server(monkeypatch)
    client = TestClient(server.app)
    assert (
        client.post("/webhook/ingest-cloudtrail-ocsf", content=b"{}", headers=legacy).status_code
        == 401
    )

    server = _hmac_server(monkeypatch, WEBHOOK_ALLOW_LEGACY_HMAC="1")
    events = _capture_audit(monkeypatch, server)
    client = TestClient(server.app)
    first = client.post("/webhook/ingest-cloudtrail-ocsf", content=b"{}", headers=legacy)
    assert first.status_code == 200, first.text
    assert events[-1]["hmac_scheme"] == "legacy_body_only"
    replay = client.post("/webhook/ingest-cloudtrail-ocsf", content=b"{}", headers=legacy)
    assert replay.status_code == 401


def test_bearer_required_when_configured(monkeypatch):
    monkeypatch.setenv("WEBHOOK_ALLOWED_SKILLS", "ingest-cloudtrail-ocsf")
    monkeypatch.setenv("WEBHOOK_BEARER_TOKEN", "real")
    server = _load_server(monkeypatch)
    events = _capture_audit(monkeypatch, server)
    client = TestClient(server.app)
    resp = client.post("/webhook/ingest-cloudtrail-ocsf", content=b"{}")
    assert resp.status_code == 401
    assert resp.json()["detail"] == "unauthorized"
    assert events[-1]["error_type"] == "missing_bearer"


def test_invalid_tolerance_refuses_to_start(monkeypatch):
    monkeypatch.setenv("WEBHOOK_TIMESTAMP_TOLERANCE_SECONDS", "0")
    with pytest.raises(ValueError, match="WEBHOOK_TIMESTAMP_TOLERANCE_SECONDS"):
        _load_server(monkeypatch)


def test_valid_signature_routes_to_skill(monkeypatch, tmp_path):
    """Smoke test the happy path: POST a CloudTrail-shape payload, confirm
    the receiver invokes the skill, captures stdout, and returns a 200
    with the skill_exit_code surfaced."""
    monkeypatch.setenv("WEBHOOK_ALLOWED_SKILLS", "ingest-cloudtrail-ocsf")
    monkeypatch.setenv(
        "WEBHOOK_HMAC_SECRETS",
        json.dumps({"ingest-cloudtrail-ocsf": "secret"}),
    )
    monkeypatch.setenv("WEBHOOK_SINK_TARGETS", "")
    server = _load_server(monkeypatch)
    client = TestClient(server.app)

    body = (
        REPO_ROOT / "skills" / "detection-engineering" / "golden" / "cloudtrail_raw_sample.jsonl"
    ).read_bytes()
    resp = client.post(
        "/webhook/ingest-cloudtrail-ocsf",
        content=body,
        headers={**_signed("secret", body), "Content-Type": "application/json"},
    )
    assert resp.status_code == 200, resp.text
    payload = resp.json()
    assert payload["skill"] == "ingest-cloudtrail-ocsf"
    assert payload["skill_exit_code"] == 0
    assert payload["stdout_length"] > 0
    assert payload["sink_results"] == []  # no sinks configured


def _cloudtrail_body() -> bytes:
    return (
        REPO_ROOT / "skills" / "detection-engineering" / "golden" / "cloudtrail_raw_sample.jsonl"
    ).read_bytes()


def test_no_auth_configured_fails_closed(monkeypatch):
    monkeypatch.setenv("WEBHOOK_ALLOWED_SKILLS", "ingest-cloudtrail-ocsf")
    monkeypatch.delenv("WEBHOOK_HMAC_SECRETS", raising=False)
    monkeypatch.delenv("WEBHOOK_BEARER_TOKEN", raising=False)
    server = _load_server(monkeypatch)

    def _boom(*args, **kwargs):
        raise AssertionError("skill must not run without auth")

    monkeypatch.setattr(server, "run_bytes", _boom)
    events = _capture_audit(monkeypatch, server)
    client = TestClient(server.app)
    resp = client.post("/webhook/ingest-cloudtrail-ocsf", content=_cloudtrail_body())
    assert resp.status_code == 401
    assert resp.json()["detail"] == "unauthorized"
    assert events[-1]["error_type"] == "auth_not_configured"


def test_malformed_hmac_secrets_refuse_to_start(monkeypatch):
    monkeypatch.setenv("WEBHOOK_HMAC_SECRETS", "{not json")
    with pytest.raises(ValueError, match="WEBHOOK_HMAC_SECRETS"):
        _load_server(monkeypatch)


def test_invalid_max_body_refuses_to_start(monkeypatch):
    monkeypatch.setenv("WEBHOOK_MAX_BODY_BYTES", "-5")
    with pytest.raises(ValueError, match="WEBHOOK_MAX_BODY_BYTES"):
        _load_server(monkeypatch)


def test_oversized_body_returns_413(monkeypatch):
    monkeypatch.setenv("WEBHOOK_ALLOWED_SKILLS", "ingest-cloudtrail-ocsf")
    monkeypatch.setenv("WEBHOOK_BEARER_TOKEN", "real")
    monkeypatch.setenv("WEBHOOK_MAX_BODY_BYTES", "64")
    server = _load_server(monkeypatch)
    client = TestClient(server.app)
    resp = client.post(
        "/webhook/ingest-cloudtrail-ocsf",
        content=b"x" * 65,
        headers={"Authorization": "Bearer real"},
    )
    assert resp.status_code == 413

    def _chunks():
        yield b"x" * 40
        yield b"x" * 40

    resp = client.post(
        "/webhook/ingest-cloudtrail-ocsf",
        content=_chunks(),
        headers={"Authorization": "Bearer real"},
    )
    assert resp.status_code == 413


def test_default_body_cap_is_one_mib(monkeypatch):
    monkeypatch.delenv("WEBHOOK_MAX_BODY_BYTES", raising=False)
    server = _load_server(monkeypatch)
    assert server.MAX_BODY_BYTES == 1024 * 1024


def test_skill_env_excludes_wrapper_secrets(monkeypatch):
    monkeypatch.setenv("WEBHOOK_ALLOWED_SKILLS", "ingest-cloudtrail-ocsf")
    monkeypatch.setenv("WEBHOOK_BEARER_TOKEN", "real")
    monkeypatch.setenv("WEBHOOK_SINK_TARGETS", "")
    monkeypatch.setenv("CLOUD_SECURITY_AUDIT_HMAC_KEY", "k" * 40)
    monkeypatch.setenv("CLOUD_SECURITY_MCP_AUDIT_LOG", "/dev/null")
    monkeypatch.setenv("CLOUD_SECURITY_HTTP_MAX_ATTEMPTS", "3")
    server = _load_server(monkeypatch)
    captured: dict[str, dict[str, str]] = {}

    class _Done:
        returncode = 0
        stdout = b""
        stderr = b""

    def _fake_run(*args, **kwargs):
        captured["env"] = kwargs["env"]
        return _Done()

    monkeypatch.setattr(server, "run_bytes", _fake_run)
    client = TestClient(server.app)
    resp = client.post(
        "/webhook/ingest-cloudtrail-ocsf",
        content=_cloudtrail_body(),
        headers={"Authorization": "Bearer real"},
    )
    assert resp.status_code == 200, resp.text
    env = captured["env"]
    assert "CLOUD_SECURITY_AUDIT_HMAC_KEY" not in env
    assert "CLOUD_SECURITY_MCP_AUDIT_LOG" not in env
    assert env["CLOUD_SECURITY_HTTP_MAX_ATTEMPTS"] == "3"


def test_admission_refill_and_inflight_are_independent(monkeypatch):
    server = _load_server(monkeypatch)
    now = [0.0]
    gate = server.Admission(
        {
            "WEBHOOK_MAX_INFLIGHT": "1",
            "WEBHOOK_REQUESTS_PER_SECOND": "1",
            "WEBHOOK_REQUEST_BURST": "1",
        },
        clock=lambda: now[0],
    )
    assert gate.acquire() == 0
    now[0] = 2
    assert gate.acquire() == 1  # elapsed time does not free running work
    gate.release()
    assert gate.acquire() == 0
    gate.release()
    assert gate.acquire() == 1  # release does not replenish rate tokens
    now[0] = 3
    assert gate.acquire() == 0
    gate.release()


@pytest.mark.parametrize(
    "name", ["WEBHOOK_MAX_INFLIGHT", "WEBHOOK_REQUESTS_PER_SECOND", "WEBHOOK_REQUEST_BURST"]
)
@pytest.mark.parametrize("value", ["0", "-1", "invalid"])
def test_invalid_admission_configuration_fails_startup(monkeypatch, name, value):
    monkeypatch.setenv(name, value)
    with pytest.raises(ValueError):
        _load_server(monkeypatch)


def test_overload_does_not_consume_signed_replay_key(monkeypatch):
    server = _hmac_server(monkeypatch, WEBHOOK_MAX_INFLIGHT="1")
    body = b"{}"
    headers = _signed("secret", body)
    assert server.ADMISSION.acquire() == 0
    client = TestClient(server.app)
    rejected = client.post("/webhook/ingest-cloudtrail-ocsf", content=body, headers=headers)
    assert rejected.status_code == 429
    assert rejected.headers["retry-after"] == "1"
    server.ADMISSION.release()
    assert (
        client.post("/webhook/ingest-cloudtrail-ocsf", content=body, headers=headers).status_code
        == 200
    )


def test_slow_ingestion_keeps_health_responsive_and_slot_after_cancel(monkeypatch):
    import asyncio
    import threading

    server = _hmac_server(monkeypatch, WEBHOOK_MAX_INFLIGHT="1")
    started = threading.Event()
    finish = threading.Event()

    def slow_run(*args, **kwargs):
        started.set()
        assert finish.wait(5), "test did not release worker"
        return _Done()

    monkeypatch.setattr(server, "run_bytes", slow_run)

    async def scenario():
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=server.app), base_url="http://test"
        ) as client:
            pending = asyncio.create_task(
                client.post(
                    "/webhook/ingest-cloudtrail-ocsf",
                    content=b"{}",
                    headers=_signed("secret", b"{}"),
                )
            )
            try:
                assert await asyncio.to_thread(started.wait, 2)
                health = await asyncio.wait_for(client.get("/healthz"), 1)
                assert health.status_code == 200
                assert (await client.post("/webhook/anything", content=b"{}")).status_code == 429
                pending.cancel()
                with pytest.raises(asyncio.CancelledError):
                    await pending
                assert server.ADMISSION.acquire() == 1
            finally:
                finish.set()
            for _ in range(100):
                await asyncio.sleep(0.01)
                if server.ADMISSION.acquire() == 0:
                    server.ADMISSION.release()
                    break
            else:
                pytest.fail("worker slot leaked after cancellation")

    asyncio.run(scenario())


def test_delivery_failure_has_distinct_http_and_audit_status(monkeypatch):
    server = _hmac_server(monkeypatch)
    events = _capture_audit(monkeypatch, server)
    monkeypatch.setattr(
        server, "fan_out", lambda *a: [server.SinkResult("s3", False, 2, "test", "failed")]
    )
    response = TestClient(server.app).post(
        "/webhook/ingest-cloudtrail-ocsf", content=b"{}", headers=_signed("secret", b"{}")
    )
    assert response.status_code == 502
    assert response.json()["delivery_status"] == "failed"
    assert events[-1]["result"] == "delivery_failed"


def test_http_real_ingest_and_sink_dry_run(monkeypatch):
    monkeypatch.setenv("WEBHOOK_ALLOWED_SKILLS", "ingest-cloudtrail-ocsf")
    monkeypatch.setenv("WEBHOOK_BEARER_TOKEN", "test-token")
    monkeypatch.delenv("WEBHOOK_HMAC_SECRETS", raising=False)
    monkeypatch.setenv("WEBHOOK_SINK_TARGETS", "s3")
    monkeypatch.setenv(
        "WEBHOOK_SINK_CONFIG",
        json.dumps({"s3": {"bucket": "test-security-lake", "prefix": "findings"}}),
    )
    server = _load_server(monkeypatch)
    body = (
        REPO_ROOT / "skills/detection-engineering/golden/cloudtrail_raw_sample.jsonl"
    ).read_bytes()
    response = TestClient(server.app).post(
        "/webhook/ingest-cloudtrail-ocsf",
        content=body,
        headers={"Authorization": "Bearer test-token"},
    )
    assert response.status_code == 200, response.text
    assert response.json()["delivery_status"] == "dry_run"
    assert response.json()["sink_results"][0]["receipt"]["input_records"] == 4


@pytest.mark.parametrize("failure", ["skill", "sink", "timeout"])
def test_signed_request_can_retry_after_failed_delivery(monkeypatch, failure):
    monkeypatch.setenv("WEBHOOK_ALLOWED_SKILLS", "ingest-cloudtrail-ocsf")
    monkeypatch.setenv("WEBHOOK_HMAC_SECRETS", json.dumps({"ingest-cloudtrail-ocsf": "secret"}))
    monkeypatch.delenv("WEBHOOK_BEARER_TOKEN", raising=False)
    server = _load_server(monkeypatch)
    _capture_audit(monkeypatch, server)
    healthy = False

    def run(*args, **kwargs):
        if not healthy and failure == "timeout":
            raise server.subprocess.TimeoutExpired("ingest", 120)
        done = _Done()
        if not healthy and failure == "skill":
            done.returncode = 1
        return done

    def sinks(*args):
        from sinks import SinkResult

        ok = healthy or failure != "sink"
        return [
            SinkResult("s3", ok, 0 if ok else 1, "test", status="delivered" if ok else "failed")
        ]

    monkeypatch.setattr(server, "run_bytes", run)
    monkeypatch.setattr(server, "fan_out", sinks)
    client = TestClient(server.app)
    headers = _signed("secret", b"{}")
    first = client.post("/webhook/ingest-cloudtrail-ocsf", content=b"{}", headers=headers)
    assert first.status_code == (504 if failure == "timeout" else 502)
    healthy = True
    assert (
        client.post("/webhook/ingest-cloudtrail-ocsf", content=b"{}", headers=headers).status_code
        == 200
    )
    assert (
        client.post("/webhook/ingest-cloudtrail-ocsf", content=b"{}", headers=headers).status_code
        == 401
    )


def test_inflight_replay_cannot_release_another_requests_claim(monkeypatch):
    import asyncio
    import threading

    server = _hmac_server(monkeypatch, WEBHOOK_MAX_INFLIGHT="3")
    started, finish = threading.Event(), threading.Event()
    calls = 0

    def run(*args, **kwargs):
        nonlocal calls
        calls += 1
        if calls == 1:
            started.set()
            assert finish.wait(5)
            done = _Done()
            done.returncode = 1
            return done
        return _Done()

    monkeypatch.setattr(server, "run_bytes", run)
    monkeypatch.setattr(server, "fan_out", lambda *args: [])
    headers = _signed("secret", b"{}")

    async def scenario():
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=server.app), base_url="http://test"
        ) as client:

            async def post():
                return await client.post(
                    "/webhook/ingest-cloudtrail-ocsf", content=b"{}", headers=headers
                )

            pending = asyncio.create_task(post())
            try:
                assert await asyncio.to_thread(started.wait, 2)
                assert (await post()).status_code == 401
                assert (await post()).status_code == 401
                assert calls == 1
            finally:
                finish.set()
            assert (await pending).status_code == 502
            assert (await post()).status_code == 200
            assert (await post()).status_code == 401

    asyncio.run(scenario())


@pytest.mark.parametrize("stream", ["stdout", "stderr"])
def test_real_child_output_overflow_blocks_sink_and_recovers(monkeypatch, tmp_path, stream):
    from dataclasses import replace

    monkeypatch.setenv("WEBHOOK_ALLOWED_SKILLS", "ingest-cloudtrail-ocsf")
    monkeypatch.setenv("WEBHOOK_BEARER_TOKEN", "real")
    monkeypatch.setenv("WEBHOOK_MAX_OUTPUT_BYTES", "1024")
    server = _load_server(monkeypatch)
    real_resolve = server.resolve
    resolution = real_resolve("ingest-cloudtrail-ocsf")
    script = tmp_path / "flood.py"
    script.write_text(f"import sys; sys.{stream}.buffer.write(b'x' * 2048)")
    monkeypatch.setattr(
        server,
        "resolve",
        lambda name: replace(resolution, skill=replace(resolution.skill, entrypoint=script)),
    )
    sinks = []
    monkeypatch.setattr(server, "fan_out", lambda *args: sinks.append(args) or [])
    audit = _capture_audit(monkeypatch, server)
    with TestClient(server.app) as client:
        failed = client.post(
            "/webhook/ingest-cloudtrail-ocsf",
            content=b"{}",
            headers={"Authorization": "Bearer real"},
        )
        assert failed.status_code == 502
        assert "output capture limit" in failed.text
        assert "xxxx" not in failed.text
        assert sinks == []
        assert audit[-1]["stdout_length"] == 0
        monkeypatch.setattr(server, "resolve", real_resolve)
        recovered = client.post(
            "/webhook/ingest-cloudtrail-ocsf", content=b"", headers={"Authorization": "Bearer real"}
        )
        assert recovered.status_code == 200
        assert len(sinks) == 1


@pytest.mark.parametrize("value", ["0", "-1", "invalid"])
def test_body_timeout_config_fails_closed(monkeypatch, value):
    monkeypatch.setenv("WEBHOOK_BODY_TIMEOUT_SECONDS", value)
    with pytest.raises(ValueError, match="WEBHOOK_BODY_TIMEOUT_SECONDS"):
        _load_server(monkeypatch)


def test_slow_unauthenticated_upload_expires_and_releases_capacity(monkeypatch):
    import asyncio

    server = _load_server(monkeypatch)
    monkeypatch.setattr(server, "BODY_TIMEOUT_SECONDS", 0.02)
    events = _capture_audit(monkeypatch, server)

    class SlowRequest:
        headers = {}

        async def stream(self):
            await asyncio.Event().wait()
            yield b""

    async def scenario():
        with pytest.raises(server.HTTPException) as error:
            await asyncio.wait_for(server.webhook("ingest-cloudtrail-ocsf", SlowRequest()), 1)
        assert error.value.status_code == 408
        assert server.ADMISSION._active == 0
        assert len(server.REPLAY_CACHE) == 0
        assert events[-1]["error_type"] == "body_timeout"
        assert server.ADMISSION.acquire() == 0
        server.ADMISSION.release()

    asyncio.run(scenario())
