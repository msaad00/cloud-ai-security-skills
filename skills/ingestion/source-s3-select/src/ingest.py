"""Run a read-only S3 Select query and emit raw JSONL rows."""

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

from skills._shared import aws, read_only_sql  # noqa: E402

SKILL_NAME = "source-s3-select"
MAX_RECORD_BYTES = 1024 * 1024


def _read_expression(cli_expression: str | None, stdin: Iterable[str]) -> str:
    if cli_expression and cli_expression.strip():
        return cli_expression.strip()
    stdin_text = "".join(stdin).strip()
    if stdin_text:
        return stdin_text
    raise ValueError("provide a read-only S3 Select expression via --expression or stdin")


def _normalize_expression(expression: str) -> str:
    cleaned = expression.strip()
    if not cleaned:
        raise ValueError("expression must not be empty")
    while cleaned.endswith(";"):
        cleaned = cleaned[:-1].rstrip()
    if ";" in cleaned:
        raise ValueError("multiple SQL statements are not allowed")

    if read_only_sql.leading_keyword(cleaned) != "SELECT":
        raise ValueError("only SELECT statements are allowed")
    read_only_sql.validate_balanced_parentheses(read_only_sql.strip_quoted_sql(cleaned))
    return cleaned


def _input_serialization(kind: str, compression_type: str) -> dict[str, Any]:
    json_kind = "LINES" if kind == "lines" else "DOCUMENT"
    serialization: dict[str, Any] = {"JSON": {"Type": json_kind}}
    if compression_type != "none":
        serialization["CompressionType"] = compression_type.upper()
    return serialization


def _client() -> Any:
    region_name = os.environ.get("AWS_REGION") or os.environ.get("AWS_DEFAULT_REGION")
    kwargs: dict[str, str] = {}
    if region_name:
        kwargs["region_name"] = region_name
    return aws.client("s3", **kwargs)


def _iter_record_payloads(payload: Iterable[dict[str, Any]]) -> Iterable[str]:
    # A Records frame can split a UTF-8 character or contain many JSONL records.
    buffer = bytearray()
    for event in payload:
        if "Records" not in event:
            continue
        chunk = event["Records"].get("Payload", b"")
        start = 0
        while start < len(chunk):
            end = chunk.find(b"\n", start)
            stop = len(chunk) if end < 0 else end
            if len(buffer) + stop - start > MAX_RECORD_BYTES:
                raise ValueError("S3 Select record exceeds byte limit")
            buffer.extend(chunk[start:stop])
            if end < 0:
                break
            line = buffer.decode("utf-8").strip()
            buffer.clear()
            if line:
                yield line
            start = end + 1
    if buffer:
        line = buffer.decode("utf-8").strip()
        if line:
            yield line


def fetch_rows(
    *,
    bucket: str,
    key: str,
    expression: str,
    input_serialization: str,
    compression_type: str,
) -> Iterator[dict[str, Any]]:
    expression = _normalize_expression(expression)
    response = _client().select_object_content(
        Bucket=bucket,
        Key=key,
        ExpressionType="SQL",
        Expression=expression,
        InputSerialization=_input_serialization(input_serialization, compression_type),
        OutputSerialization={"JSON": {"RecordDelimiter": "\n"}},
    )

    payload = response["Payload"]
    try:
        for line in _iter_record_payloads(payload):
            value = json.loads(line)
            yield value if isinstance(value, dict) else {"value": value}
    finally:
        close = getattr(payload, "close", None)
        if callable(close):
            close()


def main(argv: list[str] | None = None) -> int:
    from skills._shared.runtime_telemetry import emit_stderr_event

    parser = argparse.ArgumentParser(
        description="Run a read-only S3 Select query and emit raw JSONL rows."
    )
    parser.add_argument("--bucket", required=True, help="S3 bucket containing the object to query.")
    parser.add_argument("--key", required=True, help="S3 object key to query with S3 Select.")
    parser.add_argument(
        "--expression",
        help="Read-only S3 Select SQL expression. If omitted, the expression is read from stdin.",
    )
    parser.add_argument(
        "--input-serialization",
        choices=("lines", "document"),
        default="lines",
        help="JSON input shape for S3 Select: newline-delimited JSON or a JSON document.",
    )
    parser.add_argument(
        "--compression-type",
        choices=("none", "gzip", "bzip2"),
        default="none",
        help="Compression type for the source object.",
    )
    parser.add_argument(
        "--output-format",
        choices=("raw",),
        default="raw",
        help="Declared output rendering mode for this source adapter.",
    )
    args = parser.parse_args(argv)

    try:
        expression = _read_expression(args.expression, sys.stdin)
        for row in fetch_rows(
            bucket=args.bucket,
            key=args.key,
            expression=expression,
            input_serialization=args.input_serialization,
            compression_type=args.compression_type,
        ):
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
