"""Documented source CLIs work without Python path injection or provider access."""

from __future__ import annotations

import os
import subprocess
import sys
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
@pytest.mark.parametrize("outside", [False, True])
def test_source_help_without_pythonpath_or_credentials(source, outside, tmp_path):
    env = {key: os.environ[key] for key in ("PATH", "SYSTEMROOT") if key in os.environ}
    script = ROOT / "skills/ingestion" / source / "src/ingest.py"
    result = subprocess.run(
        [sys.executable, str(script), "--help"],
        cwd=tmp_path if outside else ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert result.returncode == 0, result.stderr
    assert "usage:" in result.stdout


@pytest.mark.parametrize("source", SOURCES)
@pytest.mark.parametrize(
    "query", ["DELETE FROM events", "SELECTED FROM events", "SELECT 'unfinished", "SELECT (1"]
)
def test_invalid_query_rejected_before_client_creation(source, query, monkeypatch):
    module = load_module(
        "_preflight_" + source, ROOT / "skills/ingestion" / source / "src/ingest.py"
    )

    def unexpected_connection():
        pytest.fail("invalid SQL must not initialize a provider client")

    monkeypatch.setattr(
        module, "_client" if source == "source-s3-select" else "_connect", unexpected_connection
    )
    with pytest.raises(ValueError):
        if source == "source-s3-select":
            list(
                module.fetch_rows(
                    bucket="b",
                    key="k",
                    expression=query,
                    input_serialization="lines",
                    compression_type="none",
                )
            )
        else:
            list(module.fetch_rows(query))
