"""Sink subprocess environment scrubbing."""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[3]
SINKS_PATH = REPO_ROOT / "runners" / "webhook-receiver" / "src" / "sinks.py"


def _load_sinks():
    spec = importlib.util.spec_from_file_location("webhook_sinks_test", SINKS_PATH)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def test_sink_child_env_drops_wrapper_only_secrets():
    sinks = _load_sinks()
    src = {
        "PATH": "/usr/bin",
        "CLOUD_SECURITY_AUDIT_HMAC_KEY": "canary-hmac",
        "CLOUD_SECURITY_SSE_BEARER_KEYS": "canary-bearer",
        "CLOUD_SECURITY_MCP_AUDIT_LOG": "/x",
        "CLOUD_SECURITY_MCP_TIMEOUT_SECONDS": "5",
        "CLOUD_SECURITY_WEBHOOK_HMAC_SECRET": "canary-wh",
        "WEBHOOK_BEARER_TOKEN": "canary-whb",
        "CLOUD_SECURITY_SNOWFLAKE_ACCOUNT": "acct",
        "CLOUD_SECURITY_S3_BUCKET": "bucket",
    }
    env = sinks._build_child_env(src, "cid-1")

    for leaked in (
        "CLOUD_SECURITY_AUDIT_HMAC_KEY",
        "CLOUD_SECURITY_SSE_BEARER_KEYS",
        "CLOUD_SECURITY_MCP_AUDIT_LOG",
        "CLOUD_SECURITY_MCP_TIMEOUT_SECONDS",
        "CLOUD_SECURITY_WEBHOOK_HMAC_SECRET",
        "WEBHOOK_BEARER_TOKEN",
    ):
        assert leaked not in env, leaked
    assert env["CLOUD_SECURITY_SNOWFLAKE_ACCOUNT"] == "acct"
    assert env["CLOUD_SECURITY_S3_BUCKET"] == "bucket"
    assert env["PATH"] == "/usr/bin"
    assert env["SKILL_CORRELATION_ID"] == "cid-1"


def test_sinks_uses_shared_wrapper_only_rule():
    sinks = _load_sinks()
    import arg_policy

    assert sinks.is_wrapper_only_env is arg_policy.is_wrapper_only_env


@pytest.mark.parametrize(
    "target,options",
    [
        ("s3", {"bucket": "example-security-lake", "prefix": "findings"}),
        ("snowflake", {"table": "security.events"}),
        ("clickhouse", {"table": "security.events"}),
    ],
)
def test_real_entrypoint_dry_run_receipt(target, options):
    sinks = _load_sinks()
    result = sinks.fan_out(
        b'{"id":1}\n',
        "test",
        env={"WEBHOOK_SINK_TARGETS": target, "WEBHOOK_SINK_CONFIG": json.dumps({target: options})},
    )[0]
    assert result.ok, result.error
    assert result.status == "dry_run"
    assert result.receipt["dry_run"] is True
    assert result.receipt["input_records"] == 1


@pytest.mark.parametrize(
    "config",
    [
        {},
        {"s3": {"bucket": "x"}},
        {"s3": {"bucket": "x", "prefix": "p", "args": ["--apply"]}},
        {"s3": {"bucket": "x", "prefix": "p", "mode": "apply"}},
        {
            "s3": {
                "bucket": "x",
                "prefix": "p",
                "mode": "apply",
                "approval": {"approver": "alice", "role": "viewer", "reference": "change-1"},
            }
        },
    ],
)
def test_invalid_configuration_never_launches(config, monkeypatch):
    sinks = _load_sinks()

    def forbidden(*a, **k):
        pytest.fail("invalid configuration launched a child")

    monkeypatch.setattr(sinks, "run_bytes", forbidden)
    with pytest.raises(ValueError):
        sinks.fan_out(
            b"{}",
            "test",
            env={"WEBHOOK_SINK_TARGETS": "s3", "WEBHOOK_SINK_CONFIG": json.dumps(config)},
        )


def test_apply_requires_receipt_and_scoped_credentials(monkeypatch):
    sinks = _load_sinks()
    calls = []

    def fake(command, **kwargs):
        calls.append((command, kwargs))
        return subprocess.CompletedProcess(
            command,
            0,
            b'{"record_type":"sink_result","sink":"s3","dry_run":false,"input_records":1,"written_records":1}',
            b"",
        )

    monkeypatch.setattr(sinks, "run_bytes", fake)
    approval = {"approver": "alice", "role": "security_lead", "reference": "change-1"}
    config = {
        "s3": {
            "bucket": "example-security-lake",
            "prefix": "findings",
            "mode": "apply",
            "approval": approval,
        }
    }
    result = sinks.fan_out(
        b"{}\n",
        "test",
        env={
            "WEBHOOK_SINK_TARGETS": "s3",
            "WEBHOOK_SINK_CONFIG": json.dumps(config),
            "AWS_SESSION_TOKEN": "test-token",
            "SNOWFLAKE_PASSWORD": "other-secret",
            "WEBHOOK_BEARER_TOKEN": "wrapper-secret",
        },
    )[0]
    assert result.status == "delivered"
    assert result.receipt["approval"] == approval
    command, kwargs = calls[0]
    assert command[-1] == "--apply"
    assert kwargs["env"]["AWS_SESSION_TOKEN"] == "test-token"
    assert "SNOWFLAKE_PASSWORD" not in kwargs["env"]
    assert "WEBHOOK_BEARER_TOKEN" not in kwargs["env"]


@pytest.mark.parametrize(
    "stdout",
    [
        b"",
        b"{}",
        b'{"record_type":"sink_result","sink":"s3","dry_run":true,"input_records":1,"written_records":1}',
    ],
)
def test_zero_exit_without_valid_receipt_is_failure(stdout, monkeypatch):
    sinks = _load_sinks()
    monkeypatch.setattr(
        sinks, "run_bytes", lambda *a, **k: subprocess.CompletedProcess([], 0, stdout, b"")
    )
    result = sinks.fan_out(
        b"{}",
        "test",
        env={
            "WEBHOOK_SINK_TARGETS": "s3",
            "WEBHOOK_SINK_CONFIG": json.dumps({"s3": {"bucket": "example", "prefix": "p"}}),
        },
    )[0]
    assert not result.ok
    assert result.status == "failed"


@pytest.mark.parametrize("stream", ["stdout", "stderr"])
def test_sink_output_overflow_is_failed_delivery(monkeypatch, tmp_path, stream):
    sinks = _load_sinks()
    script = tmp_path / "flood.py"
    script.write_text(f"import sys; sys.{stream}.buffer.write(b'x' * 2048)")
    monkeypatch.setattr(sinks, "_sink_entrypoint", lambda name: script)
    results = sinks.fan_out(
        b"{}\n",
        "test",
        env={
            "WEBHOOK_SINK_TARGETS": "s3",
            "WEBHOOK_MAX_OUTPUT_BYTES": "1024",
            "WEBHOOK_SINK_CONFIG": json.dumps(
                {"s3": {"bucket": "example-bucket", "prefix": "test"}}
            ),
        },
    )
    assert len(results) == 1
    assert not results[0].ok
    assert results[0].exit_code == 1
    assert "partial" in results[0].error
    assert results[0].receipt == {}


@pytest.mark.parametrize("value", ["0", "-1", "bad"])
def test_invalid_capture_limit(value):
    with pytest.raises(ValueError):
        _load_sinks().output_capture_limit({"WEBHOOK_MAX_OUTPUT_BYTES": value})
