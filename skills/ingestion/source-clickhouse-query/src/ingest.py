"""Run a read-only ClickHouse query and emit raw JSONL rows."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any, Iterable, Iterator

REPO_ROOT = Path(__file__).resolve().parents[4]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from skills._shared.read_only_sql import normalize_read_only_query  # noqa: E402

SKILL_NAME = "source-clickhouse-query"


def _read_query(cli_query: str | None, stdin: Iterable[str]) -> str:
    if cli_query and cli_query.strip():
        return cli_query.strip()
    stdin_text = "".join(stdin).strip()
    if stdin_text:
        return stdin_text
    raise ValueError("provide a read-only SQL query via --query or stdin")


def _normalize_query(query: str) -> str:
    return normalize_read_only_query(query)


def _connect() -> Any:
    import clickhouse_connect

    kwargs: dict[str, Any] = {
        "host": os.environ["CLICKHOUSE_HOST"],
        "username": os.environ.get("CLICKHOUSE_USER", "default"),
        "password": os.environ.get("CLICKHOUSE_PASSWORD", ""),
    }
    if port := os.environ.get("CLICKHOUSE_PORT"):
        kwargs["port"] = int(port)
    if database := os.environ.get("CLICKHOUSE_DATABASE"):
        kwargs["database"] = database
    if secure := os.environ.get("CLICKHOUSE_SECURE"):
        kwargs["secure"] = secure.lower() not in {"0", "false", "no"}
    return clickhouse_connect.get_client(**kwargs)


def fetch_rows(query: str) -> Iterator[dict[str, Any]]:
    query = _normalize_query(query)
    client = _connect()
    try:
        with client.query_rows_stream(query) as stream:
            column_names = list(stream.source.column_names)
            for row in stream:
                yield {column_names[i]: value for i, value in enumerate(row)}
    finally:
        client.close()


def main(argv: list[str] | None = None) -> int:
    from skills._shared.runtime_telemetry import emit_stderr_event

    parser = argparse.ArgumentParser(
        description="Run a read-only ClickHouse query and emit raw JSONL rows."
    )
    parser.add_argument(
        "--query", help="Read-only SQL query to run. If omitted, the query is read from stdin."
    )
    parser.add_argument(
        "--output-format",
        choices=("raw",),
        default="raw",
        help="Declared output rendering mode for this source adapter.",
    )
    args = parser.parse_args(argv)

    try:
        query = _read_query(args.query, sys.stdin)
        for row in fetch_rows(query):
            sys.stdout.write(json.dumps(row, default=str, separators=(",", ":")) + "\n")
    except Exception as exc:
        emit_stderr_event(
            SKILL_NAME,
            level="error",
            event="source_query_failed",
            message="Source query failed; check read-only SQL, credentials, and provider configuration.",
            error_type=type(exc).__name__,
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
