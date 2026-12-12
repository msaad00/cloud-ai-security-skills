"""Tests for source-s3-select."""

from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

_SRC = Path(__file__).resolve().parent.parent / "src" / "ingest.py"
_SPEC = importlib.util.spec_from_file_location("source_s3_select", _SRC)
assert _SPEC and _SPEC.loader
_INGEST = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(_INGEST)

_input_serialization = _INGEST._input_serialization
_normalize_expression = _INGEST._normalize_expression
_read_expression = _INGEST._read_expression
fetch_rows = _INGEST.fetch_rows


class _FakeS3Client:
    def __init__(self, payload):
        self.payload = payload
        self.kwargs = None

    def select_object_content(self, **kwargs):
        self.kwargs = kwargs
        return {"Payload": self.payload}


class TestNormalizeExpression:
    def test_allows_select(self):
        assert _normalize_expression("SELECT * FROM S3Object s") == "SELECT * FROM S3Object s"

    def test_rejects_multiple_statements(self):
        try:
            _normalize_expression("SELECT * FROM S3Object s; SELECT 2")
        except ValueError as exc:
            assert "multiple SQL statements" in str(exc)
        else:
            raise AssertionError("expected ValueError")

    def test_rejects_write_statement(self):
        try:
            _normalize_expression("DELETE FROM S3Object s")
        except ValueError as exc:
            assert "only SELECT statements" in str(exc)
        else:
            raise AssertionError("expected ValueError")


class TestReadExpression:
    def test_prefers_cli_expression(self):
        assert (
            _read_expression("SELECT * FROM S3Object s", ["SELECT 2"]) == "SELECT * FROM S3Object s"
        )

    def test_falls_back_to_stdin(self):
        assert (
            _read_expression(None, ["SELECT * ", "FROM S3Object s"]) == "SELECT * FROM S3Object s"
        )


class TestInputSerialization:
    def test_builds_lines_serialization(self):
        assert _input_serialization("lines", "none") == {"JSON": {"Type": "LINES"}}

    def test_builds_document_serialization_with_compression(self):
        assert _input_serialization("document", "gzip") == {
            "JSON": {"Type": "DOCUMENT"},
            "CompressionType": "GZIP",
        }


class TestFetchRows:
    def test_fetches_json_objects(self, monkeypatch):
        fake = _FakeS3Client(
            [
                {"Records": {"Payload": b'{"event":"a"}\n{"event":"b"}\n'}},
                {"End": {}},
            ]
        )
        monkeypatch.setattr(_INGEST, "_client", lambda: fake)

        rows = fetch_rows(
            bucket="sec-lake",
            key="events.jsonl",
            expression="SELECT * FROM S3Object s",
            input_serialization="lines",
            compression_type="none",
        )

        assert list(rows) == [{"event": "a"}, {"event": "b"}]
        assert fake.kwargs is not None
        assert fake.kwargs["Bucket"] == "sec-lake"
        assert fake.kwargs["Key"] == "events.jsonl"
        assert fake.kwargs["Expression"] == "SELECT * FROM S3Object s"
        assert fake.kwargs["InputSerialization"] == {"JSON": {"Type": "LINES"}}

    def test_wraps_non_dict_rows(self, monkeypatch):
        fake = _FakeS3Client(
            [
                {"Records": {"Payload": b'"value"\n'}},
            ]
        )
        monkeypatch.setattr(_INGEST, "_client", lambda: fake)

        rows = fetch_rows(
            bucket="sec-lake",
            key="values.jsonl",
            expression="SELECT _1 FROM S3Object s",
            input_serialization="lines",
            compression_type="none",
        )

        assert list(rows) == [{"value": "value"}]

    def test_stitches_partial_record_chunks(self, monkeypatch):
        fake = _FakeS3Client(
            [
                {"Records": {"Payload": b'{"event":"a"'}},
                {"Records": {"Payload": b"}\n"}},
            ]
        )
        monkeypatch.setattr(_INGEST, "_client", lambda: fake)

        rows = fetch_rows(
            bucket="sec-lake",
            key="events.jsonl",
            expression="SELECT * FROM S3Object s",
            input_serialization="lines",
            compression_type="none",
        )

        assert list(rows) == [{"event": "a"}]


@pytest.mark.parametrize("split", range(1, 22))
def test_unicode_at_every_frame_boundary(split):
    data = '{"name":"é雪😀"}\n'.encode()
    payload = [{"Records": {"Payload": part}} for part in (data[:split], data[split:])]
    assert list(_INGEST._iter_record_payloads(payload)) == ['{"name":"é雪😀"}']


@pytest.mark.parametrize("newline", [b"", b"\n"])
def test_record_limit_across_frames(monkeypatch, newline):
    monkeypatch.setattr(_INGEST, "MAX_RECORD_BYTES", 8)
    payload = [{"Records": {"Payload": b"1234"}}, {"Records": {"Payload": b"56789" + newline}}]
    with pytest.raises(ValueError, match="record.*limit"):
        list(_INGEST._iter_record_payloads(payload))


def test_limit_is_per_record(monkeypatch):
    monkeypatch.setattr(_INGEST, "MAX_RECORD_BYTES", 8)
    payload = [{"Records": {"Payload": b"12345678\n" * 1000}}]
    assert len(list(_INGEST._iter_record_payloads(payload))) == 1000


@pytest.mark.parametrize("data", [b'"\xff"\n', b'"\xe2'])
def test_invalid_utf8_fails(data):
    with pytest.raises(UnicodeDecodeError):
        list(_INGEST._iter_record_payloads([{"Records": {"Payload": data}}]))


class _Stream:
    def __init__(self, chunks):
        self.chunks = chunks
        self.closed = False
        self.consumed = 0

    def __iter__(self):
        for chunk in self.chunks:
            self.consumed += 1
            yield {"Records": {"Payload": chunk}}

    def close(self):
        self.closed = True


def _rows(monkeypatch, stream):
    monkeypatch.setattr(_INGEST, "_client", lambda: _FakeS3Client(stream))
    return fetch_rows(
        bucket="b",
        key="k",
        expression="SELECT * FROM S3Object",
        input_serialization="lines",
        compression_type="none",
    )


def test_yields_before_reading_next_frame_and_closes_early(monkeypatch):
    stream = _Stream([b'{"n":1}\n', b'{"n":2}\n'] * 1000)
    rows = _rows(monkeypatch, stream)
    assert stream.consumed == 0
    assert next(rows) == {"n": 1}
    assert stream.consumed == 1
    rows.close()
    assert stream.closed


@pytest.mark.parametrize("tail", [b'{"n":2}', b"invalid\n", b"\xff\n"])
def test_stream_closed_on_completion_and_failure(monkeypatch, tail):
    stream = _Stream([b'{"n":1}\n', tail])
    rows = _rows(monkeypatch, stream)
    assert next(rows) == {"n": 1}
    if tail.startswith(b"{"):
        assert list(rows) == [{"n": 2}]
    else:
        with pytest.raises((ValueError, UnicodeDecodeError)):
            list(rows)
    assert stream.closed


def test_rejects_query_before_creating_client(monkeypatch):
    def unexpected():
        pytest.fail("invalid SQL must not initialize a provider client")

    monkeypatch.setattr(_INGEST, "_client", unexpected)
    with pytest.raises(ValueError):
        list(
            fetch_rows(
                bucket="b",
                key="k",
                expression="DELETE FROM S3Object",
                input_serialization="lines",
                compression_type="none",
            )
        )
