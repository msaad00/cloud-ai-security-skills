"""Tests for `skills/_shared/json_input.py`."""

from __future__ import annotations

import importlib.util
import itertools
import json
import sys
from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

MOD_PATH = REPO_ROOT / "skills" / "_shared" / "json_input.py"
spec = importlib.util.spec_from_file_location("cs_json_input_test", MOD_PATH)
assert spec and spec.loader
JI = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = JI
spec.loader.exec_module(JI)


def _legacy(stream: Iterable[str]) -> tuple[Any, list[str]]:
    """The whole-buffer decision every ingester used before the shared helper."""
    buf = list(stream)
    full = "\n".join(line.rstrip("\n") for line in buf).strip()
    if not full:
        return None, []
    try:
        return json.loads(full), buf
    except json.JSONDecodeError:
        return None, buf


CORPUS: list[list[str]] = [
    [],
    [""],
    ["\n", "  \n", "\t\n"],
    ['{"a": 1}\n'],
    ['{"a": 1}'],
    ["\n", '{"a": 1}\n', "\n", "   \n"],
    ['{"a": 1}\n', '{"b": 2}\n'],
    ['{"a": 1}', '{"b": 2}'],
    ["\n", '{"a": 1}\n', "\n", '{"b": 2}\n', "garbage\n"],
    ["{\n", '  "Records": [\n', '    {"x": 1}\n', "  ]\n", "}\n"],
    ["[\n", '{"x": 1},\n', '{"x": 2}\n', "]\n"],
    ['[{"x": 1}, {"x": 2}]\n'],
    ["not json\n", '{"a": 1}\n'],
    ['{"a": 1\n', '{"b": 2}\n'],
    ["null\n"],
    ["null\n", '{"a": 1}\n'],
    ["5\n"],
    ['"s"\n', '"t"\n'],
    [' {"a": 1} \n', " \n"],
    ['{"a": 1}\r\n', "\r\n"],
    ['{"a": 1}\r\n', '{"b": 2}\r\n'],
    ['{"a": 1} {"b": 2}\n'],
    ['{"a": 1}\n', " \n", '{"b": 2}\n'],
]


@pytest.mark.parametrize("lines", CORPUS)
def test_matches_legacy_whole_buffer_decision(lines: list[str]) -> None:
    expected_doc, expected_lines = _legacy(lines)
    doc, replay = JI.split_json_document(lines)
    assert doc == expected_doc
    assert list(replay) == expected_lines


@pytest.mark.parametrize("lines", CORPUS)
def test_accepts_one_shot_iterators(lines: list[str]) -> None:
    expected_doc, expected_lines = _legacy(lines)
    doc, replay = JI.split_json_document(iter(lines))
    assert doc == expected_doc
    assert list(replay) == expected_lines


def test_jsonl_stream_is_consumed_lazily() -> None:
    consumed = 0

    def source() -> Iterator[str]:
        nonlocal consumed
        for i in range(100_000):
            consumed += 1
            yield json.dumps({"i": i}) + "\n"

    doc, replay = JI.split_json_document(source())
    assert doc is None
    assert consumed <= 2
    first = list(itertools.islice(replay, 3))
    assert [json.loads(line)["i"] for line in first] == [0, 1, 2]
    assert consumed <= 3
    assert sum(1 for _ in replay) == 100_000 - 3
    assert consumed == 100_000


def test_multiline_document_is_buffered_and_parsed() -> None:
    text = json.dumps({"Records": [{"eventID": str(i)} for i in range(3)]}, indent=2)
    doc, replay = JI.split_json_document(io_lines(text))
    assert doc == {"Records": [{"eventID": "0"}, {"eventID": "1"}, {"eventID": "2"}]}
    assert "".join(replay) == text


def io_lines(text: str) -> list[str]:
    return text.splitlines(keepends=True)


BOM = "﻿"


@pytest.mark.parametrize(
    ("lines", "expected_doc", "expected_lines"),
    [
        ([BOM + '{"a": 1}\n'], {"a": 1}, ['{"a": 1}\n']),
        ([BOM + '{"a": 1}\n', '{"b": 2}\n'], None, ['{"a": 1}\n', '{"b": 2}\n']),
        ([BOM + "\n", '{"a": 1}\n', '{"b": 2}\n'], None, ["\n", '{"a": 1}\n', '{"b": 2}\n']),
        (
            [BOM + "{\n", '  "Records": [{"x": 1}]\n', "}\n"],
            {"Records": [{"x": 1}]},
            ["{\n", '  "Records": [{"x": 1}]\n', "}\n"],
        ),
        ([BOM + '[{"x": 1}]\n'], [{"x": 1}], ['[{"x": 1}]\n']),
        # Only one leading BOM is stripped; a BOM later in the stream is data.
        ([BOM + BOM + '{"a": 1}\n'], None, [BOM + '{"a": 1}\n']),
        (['{"a": 1}\n', BOM + '{"b": 2}\n'], None, ['{"a": 1}\n', BOM + '{"b": 2}\n']),
    ],
)
def test_leading_utf8_bom_is_stripped_once(
    lines: list[str], expected_doc: Any, expected_lines: list[str]
) -> None:
    doc, replay = JI.split_json_document(iter(lines))
    assert doc == expected_doc
    assert list(replay) == expected_lines


@pytest.mark.parametrize(
    ("lines", "expected_lines"),
    [
        (
            ['[{"x": 1}, {"x": 2}]\n', '{"b": 3}\n'],
            ['{"x": 1}\n', '{"x": 2}\n', '{"b": 3}\n'],
        ),
        (
            ["\n", '[{"x": 1}]\r\n', "\n", '{"b": 3}\n', "garbage\n"],
            ["\n", '{"x": 1}\n', "\n", '{"b": 3}\n', "garbage\n"],
        ),
        (["[]\n", '{"b": 3}\n'], ['{"b": 3}\n']),
        (['[1, "s", null]\n', '{"b": 3}\n'], ["1\n", '"s"\n', "null\n", '{"b": 3}\n']),
        # Only the first line is expanded; a later array line is left to the
        # ingester's own per-line shape handling.
        (
            ['{"a": 1}\n', '[{"x": 1}]\n'],
            ['{"a": 1}\n', '[{"x": 1}]\n'],
        ),
    ],
)
def test_first_line_array_followed_by_ndjson_is_expanded(
    lines: list[str], expected_lines: list[str]
) -> None:
    doc, replay = JI.split_json_document(iter(lines))
    assert doc is None
    assert list(replay) == expected_lines


@pytest.mark.parametrize("prefix", ["broken\n", "{\n", "\n", "{}\n"])
def test_sniffing_stops_before_consuming_unbounded_source(prefix):
    consumed = 0

    def source():
        nonlocal consumed
        yield prefix
        for _ in range(100000):
            consumed += 1
            yield " \n"

    with pytest.raises(ValueError, match="sniff limit"):
        JI.split_json_document(source(), max_document_bytes=32)
    assert consumed < 20


def test_empty_iterable_items_are_also_bounded():
    with pytest.raises(ValueError, match="sniff limit"):
        JI.split_json_document(itertools.repeat(""), max_buffered_lines=10)


def test_jsonl_mode_preserves_lazy_malformed_record_handling():
    doc, lines = JI.split_json_document(iter(["bad\n", "{}\n"]), mode="jsonl")
    assert doc is None and list(lines) == ["bad\n", "{}\n"]


def test_utf8_limit_and_bounded_readline():
    import io

    class Observed(io.StringIO):
        sizes = []

        def readline(self, size=-1):
            self.sizes.append(size)
            return super().readline(size)

    stream = Observed("x" * 100000)
    with pytest.raises(ValueError, match="line exceeds"):
        JI.split_json_document(stream, max_line_bytes=16)
    assert stream.sizes == [17] and stream.tell() == 17
    with pytest.raises(ValueError, match="line exceeds"):
        JI.split_json_document(["é" * 9], max_line_bytes=16)


def test_explicit_document_and_invalid_mode(monkeypatch):
    assert JI.split_json_document(["{\n", "}"], mode="document")[0] == {}
    with pytest.raises(ValueError):
        JI.split_json_document(["bad"], mode="document")
    monkeypatch.setenv("CLOUD_SECURITY_INPUT_MODE", "invalid")
    with pytest.raises(ValueError, match="INPUT_MODE"):
        JI.split_json_document([])


def test_invalid_unicode_is_a_payload_free_contract_error():
    with pytest.raises(JI.JsonInputError) as error:
        JI.split_json_document(["\udcff"])
    assert error.value.error_class == "contract"
    assert str(error.value) == "input must be UTF-8 JSON"


@pytest.mark.parametrize("mode", ["auto", "document"])
def test_parser_recursion_failure_is_a_contract_error(monkeypatch, mode):
    def too_deep(*args, **kwargs):
        raise RecursionError("parser recursion limit")

    monkeypatch.setattr(JI.json, "loads", too_deep)
    with pytest.raises(JI.JsonInputError) as error:
        JI.split_json_document(["[]"], mode=mode)
    assert error.value.error_class == "contract"


@pytest.mark.parametrize("prefix", ["", '{\n"n":'])
def test_integer_parser_limit_is_a_payload_free_contract_error(prefix):
    text = prefix + "9" * 5000 + ("}" if prefix else "")
    with pytest.raises(JI.JsonInputError) as error:
        JI.split_json_document(io_lines(text))
    assert error.value.error_class == "contract"
    assert "99999" not in str(error.value)
