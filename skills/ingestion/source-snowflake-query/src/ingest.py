"""Run a read-only Snowflake query and emit raw JSONL rows."""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
from pathlib import Path
from typing import Any, Iterable, Iterator

REPO_ROOT = Path(__file__).resolve().parents[4]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from skills._shared.read_only_sql import normalize_read_only_query  # noqa: E402

SKILL_NAME = "source-snowflake-query"
FETCH_BATCH_SIZE = 1000


def _configure_snowflake_logging() -> None:
    logging.getLogger("snowflake.connector").setLevel(logging.WARNING)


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
    import snowflake.connector

    _configure_snowflake_logging()
    kwargs: dict[str, str] = {
        "account": os.environ["SNOWFLAKE_ACCOUNT"],
        "user": os.environ["SNOWFLAKE_USER"],
        "password": os.environ["SNOWFLAKE_PASSWORD"],
    }
    for env_name, key in (
        ("SNOWFLAKE_WAREHOUSE", "warehouse"),
        ("SNOWFLAKE_DATABASE", "database"),
        ("SNOWFLAKE_SCHEMA", "schema"),
        ("SNOWFLAKE_ROLE", "role"),
    ):
        value = os.environ.get(env_name)
        if value:
            kwargs[key] = value
    return snowflake.connector.connect(**kwargs)


def _dict_cursor_class() -> Any:
    import snowflake.connector

    return snowflake.connector.DictCursor


def fetch_rows(query: str, batch_size: int = FETCH_BATCH_SIZE) -> Iterator[dict[str, Any]]:
    query = _normalize_query(query)
    conn = _connect()
    try:
        cursor = conn.cursor(_dict_cursor_class())
        try:
            cursor.execute(query)
            while rows := cursor.fetchmany(batch_size):
                for row in rows:
                    yield dict(row) if isinstance(row, dict) else {"value": row}
        finally:
            cursor.close()
    finally:
        conn.close()


def main(argv: list[str] | None = None) -> int:
    from skills._shared.runtime_telemetry import emit_stderr_event

    parser = argparse.ArgumentParser(
        description="Run a read-only Snowflake query and emit raw JSONL rows."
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
