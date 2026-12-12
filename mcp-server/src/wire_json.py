"""Strict JSON decoding shared by MCP wire transports (after byte limits)."""

from __future__ import annotations

import json
import math
from collections.abc import Iterator
from typing import Any

MAX_NESTING = 64


def _object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON member")
        result[key] = value
    return result


def _constant(value: str) -> Any:
    raise ValueError("non-finite JSON number")


def _float(value: str) -> float:
    number = float(value)
    if not math.isfinite(number):
        raise ValueError("JSON number outside finite range")
    return number


def loads(payload: str | bytes) -> Any:
    """Reject ambiguous members, non-finite numbers, and excessive nesting.

    Diagnostics deliberately omit input content. Transport-specific size caps
    remain enforced by each reader before this decoder runs.
    """
    try:
        decoded = json.loads(
            payload, object_pairs_hook=_object, parse_constant=_constant, parse_float=_float
        )
        # Keep only one iterator per container level, not a second list of
        # every value in a wide request. Extra traversal state is O(depth).
        pending: list[tuple[Iterator[Any], int]] = [(iter([decoded]), 0)]
        while pending:
            children, depth = pending[-1]
            try:
                value = next(children)
            except StopIteration:
                pending.pop()
                continue
            if isinstance(value, (dict, list)):
                if depth >= MAX_NESTING:
                    raise ValueError("JSON nesting limit exceeded")
                pending.append(
                    (iter(value.values() if isinstance(value, dict) else value), depth + 1)
                )
        return decoded
    except (ValueError, RecursionError):
        raise ValueError("invalid JSON payload") from None
