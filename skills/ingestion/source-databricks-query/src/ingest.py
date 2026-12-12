"""Run a read-only Databricks SQL query and emit raw JSONL rows."""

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

SKILL_NAME = "source-databricks-query"
FETCH_BATCH_SIZE = 1000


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
    from databricks import sql

    kwargs: dict[str, str] = {
        "server_hostname": os.environ["DATABRICKS_SERVER_HOSTNAME"],
        "http_path": os.environ["DATABRICKS_HTTP_PATH"],
        "access_token": os.environ["DATABRICKS_TOKEN"],
    }
    catalog = os.environ.get("DATABRICKS_CATALOG")
    schema = os.environ.get("DATABRICKS_SCHEMA")
    if catalog:
        kwargs["catalog"] = catalog
    if schema:
        kwargs["schema"] = schema
    return sql.connect(**kwargs)


def _normalize_row(row: Any, column_names: list[str]) -> dict[str, Any]:
    if isinstance(row, dict):
        return dict(row)
    if column_names:
        return {name: value for name, value in zip(column_names, row, strict=False)}
    return {"value": row}


def fetch_rows(query: str, batch_size: int = FETCH_BATCH_SIZE) -> Iterator[dict[str, Any]]:
    query = _normalize_query(query)
    conn = _connect()
    try:
        cursor = conn.cursor()
        try:
            cursor.execute(query)
            column_names = [column[0] for column in (cursor.description or [])]
            while rows := cursor.fetchmany(batch_size):
                for row in rows:
                    yield _normalize_row(row, column_names)
        finally:
            cursor.close()
    finally:
        conn.close()


def main(argv: list[str] | None = None) -> int:
    from skills._shared.runtime_telemetry import emit_stderr_event

    parser = argparse.ArgumentParser(
        description="Run a read-only Databricks SQL query and emit raw JSONL rows."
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
