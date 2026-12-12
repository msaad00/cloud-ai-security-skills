"""The wire decoder has a predictable boundary independent of recursion settings."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import wire_json  # noqa: E402


def test_nesting_boundary():
    assert wire_json.loads("[" * 64 + "0" + "]" * 64)
    with pytest.raises(ValueError, match="invalid JSON payload"):
        wire_json.loads("[" * 65 + "0" + "]" * 65)


def test_json_strings_and_sibling_members_are_not_nesting_or_duplicates():
    assert wire_json.loads('{"a":{"key":1},"b":{"key":2},"text":"[[[\\""}') == {
        "a": {"key": 1},
        "b": {"key": 2},
        "text": '[[["',
    }


@pytest.mark.parametrize("payload", [b'{"a":"\xff"}', b'{"x":-Infinity}', b'{"x":1e999}'])
def test_invalid_payload_has_no_source_diagnostic(payload):
    with pytest.raises(ValueError, match="^invalid JSON payload$"):
        wire_json.loads(payload)


def test_wide_payload_does_not_count_siblings_as_depth():
    assert len(wire_json.loads("[" + ",".join("0" for _ in range(100_000)) + "]")) == 100_000
