"""Source failures must not copy provider diagnostics into pipeline logs."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from tests.integration.pipe_harness import load_module

ROOT = Path(__file__).resolve().parents[2]
SOURCES = [
    "source-clickhouse-query",
    "source-snowflake-query",
    "source-databricks-query",
    "source-s3-select",
]


@pytest.mark.parametrize("source", SOURCES)
@pytest.mark.parametrize("log_format", ["text", "json"])
@pytest.mark.parametrize("partial", [False, True])
def test_provider_exception_is_not_echoed(source, log_format, partial, monkeypatch, capsys):
    module = load_module("_privacy_" + source, ROOT / "skills/ingestion" / source / "src/ingest.py")
    monkeypatch.setenv("SKILL_LOG_FORMAT", log_format)
    monkeypatch.delenv("AGENT_TELEMETRY", raising=False)
    monkeypatch.delenv("SKILL_CORRELATION_ID", raising=False)
    secret = "synthetic-token-123 SELECT private_value https://private.example/query"

    def fail(*args, **kwargs):
        if partial:
            yield {"event": "safe-row"}
        raise RuntimeError(secret)

    monkeypatch.setattr(module, "fetch_rows", fail)
    args = (
        ["--bucket", "b", "--key", "k", "--expression", "SELECT * FROM S3Object"]
        if source == "source-s3-select"
        else ["--query", "SELECT * FROM events"]
    )
    assert module.main(args) == 1
    captured = capsys.readouterr()
    assert secret not in captured.out + captured.err
    assert captured.out == ('{"event":"safe-row"}\n' if partial else "")
    assert "Source query failed" in captured.err
    if log_format == "json":
        event = json.loads(captured.err)
        assert event["event"] == "source_query_failed"
        assert event["error_type"] == "RuntimeError"
        assert event["level"] == "error"
