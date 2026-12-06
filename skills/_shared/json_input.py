"""Whole-document vs line-delimited JSON input detection with bounded memory.

Ingest skills accept either one JSON document (a `{"Records": [...]}` digest, a
top-level array, a pretty-printed export) or NDJSON. `split_json_document`
decides which without buffering a JSONL stream: if the first non-blank line is
a complete JSON value, the input is one document only when every later line is
blank; otherwise the stream is replayed line by line as it is read. Only input
whose first line is not a complete value (a multi-line document, or a
malformed first record) is buffered up to 16 MiB / 65536 lines. Each line
is limited to 1 MiB UTF-8. CLOUD_SECURITY_INPUT_MODE=jsonl bypasses document
sniffing; document explicitly requires a single valid JSON document.

A leading UTF-8 byte-order mark is stripped once (stdin and `open(...,
encoding="utf-8")` keep it). When the first line is a JSON array and NDJSON
lines follow, the array's elements are replayed one per line ahead of the
rest, so they reach the ingester like any other NDJSON record instead of
being rejected as a non-object line. Line numbers in later per-line
diagnostics then count the expanded elements.
"""

from __future__ import annotations

import itertools
import json
import os
from collections.abc import Iterable, Iterator
from typing import Any

from skills._shared.errors import ContractError


class JsonInputError(ContractError, ValueError):
    """Payload-free framing error compatible with skill error envelopes."""


def split_json_document(
    stream: Iterable[str],
    *,
    mode: str | None = None,
    max_line_bytes: int = 1024 * 1024,
    max_document_bytes: int = 16 * 1024 * 1024,
    max_buffered_lines: int = 65536,
) -> tuple[Any, Iterator[str]]:
    """Return `(document, lines)`.

    `document` is the parsed value when the whole input is a single JSON
    document, else None (also None for a literal `null` document or blank
    input). `lines` replays every input line in order for line-by-line
    parsing, and is empty when the input is blank.
    """
    mode = mode or os.environ.get("CLOUD_SECURITY_INPUT_MODE", "auto")
    if mode not in {"auto", "jsonl", "document"}:
        raise JsonInputError("CLOUD_SECURITY_INPUT_MODE must be auto, jsonl or document")
    if min(max_line_bytes, max_document_bytes, max_buffered_lines) <= 0:
        raise JsonInputError("JSON input limits must be positive")
    it = _strip_leading_bom(_bounded_lines(stream, max_line_bytes))
    if mode == "jsonl":
        return None, it
    head: list[str] = []
    buffered_bytes = 0

    def append(line: str) -> None:
        nonlocal buffered_bytes
        buffered_bytes += len(line.encode("utf-8"))
        if buffered_bytes > max_document_bytes or len(head) >= max_buffered_lines:
            raise JsonInputError(
                "JSON document sniff limit exceeded; split batches or select jsonl mode"
            )
        head.append(line)

    if mode == "document":
        for line in it:
            append(line)
        try:
            return json.loads("".join(head)), iter(head)
        except (ValueError, RecursionError):
            raise JsonInputError("input must be one bounded JSON document") from None
    for line in it:
        append(line)
        if line.strip():
            break
    else:
        return None, iter(())

    try:
        first = json.loads(head[-1].strip())
    except RecursionError:
        raise JsonInputError("JSON nesting limit exceeded") from None
    except json.JSONDecodeError:
        for line in it:
            append(line)
        buf = head
        full = "\n".join(line.rstrip("\n") for line in buf).strip()
        try:
            return json.loads(full), iter(buf)
        except RecursionError:
            raise JsonInputError("JSON nesting limit exceeded") from None
        except json.JSONDecodeError:
            return None, iter(buf)
        except ValueError:
            raise JsonInputError("JSON number exceeds parser limits") from None
    except ValueError:
        raise JsonInputError("JSON number exceeds parser limits") from None

    first_index = len(head) - 1
    for line in it:
        append(line)
        if line.strip():
            if isinstance(first, list):
                head[first_index : first_index + 1] = [json.dumps(v) + "\n" for v in first]
            return None, itertools.chain(head, it)
    return first, iter(head)


def _strip_leading_bom(lines: Iterator[str]) -> Iterator[str]:
    for line in lines:
        yield line.removeprefix("\ufeff")
        break
    yield from lines


def _bounded_lines(stream: Iterable[str], limit: int) -> Iterator[str]:
    # TextIO.readline(size) prevents allocation of an entire untrusted line.
    # For generic iterables the producer owns allocation; validate on receipt.
    readline = getattr(stream, "readline", None)
    lines = iter(lambda: readline(limit + 1), "") if callable(readline) else iter(stream)
    for line in lines:
        try:
            size = len(line.encode("utf-8"))
        except UnicodeEncodeError:
            raise JsonInputError("input must be UTF-8 JSON") from None
        if size > limit:
            raise JsonInputError("JSON input line exceeds byte limit")
        yield line
