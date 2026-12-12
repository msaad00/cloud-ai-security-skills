"""Strict JSON decoding shared by MCP wire transports (after byte limits)."""

from __future__ import annotations

import json
import math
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
        pending = [(decoded, 1)]
        while pending:
            value, depth = pending.pop()
            if isinstance(value, (dict, list)):
                if depth > MAX_NESTING:
                    raise ValueError("JSON nesting limit exceeded")
                children = value.values() if isinstance(value, dict) else value
                pending.extend((child, depth + 1) for child in children)
        return decoded
    except (ValueError, RecursionError):
        raise ValueError("invalid JSON payload") from None
