"""Reject oversized frames before reading bodies or dispatching tools."""

import importlib.util
import io
import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
PATH = ROOT / "mcp-server/src/server.py"
SPEC = importlib.util.spec_from_file_location("mcp_input_bounds_server", PATH)
assert SPEC and SPEC.loader
SERVER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(SERVER)


class HeaderOnly(io.BytesIO):
    def read(self, size=-1):
        raise AssertionError("rejected headers must not read a body")


@pytest.mark.parametrize(
    "header",
    [
        b"Content-Length: 1048577\r\n\r\n",
        b"Content-Length: -1\r\n\r\n",
        b"Content-Length: 0\r\n\r\n",
        b"Content-Length: 2\r\nContent-Length: 2\r\n\r\n",
        b"Content-Length: " + b"9" * 8000 + b"\r\n\r\n",
        b"X: " + b"a" * 9000,
        b"X: a\n" * 2000,
        b"X: a\r\n\r\n",
    ],
)
def test_bad_headers_rejected_without_body_read(header):
    with pytest.raises(ValueError):
        SERVER._read_message(HeaderOnly(header))


@pytest.mark.parametrize(
    "data",
    [b"Content-Length: 20\r\n\r\n{}", b"Content-Length: 2\r\n", b"Content-Length: 2\r\n\r\n[]"],
)
def test_incomplete_or_nonobject_frames(data):
    with pytest.raises(ValueError):
        SERVER._read_message(io.BytesIO(data))


def test_exact_limit_and_next_frame():
    payload = json.dumps({"input": ""}).encode()
    payload = payload[:-2] + b"x" * (SERVER.MAX_MESSAGE_BYTES - len(payload)) + payload[-2:]
    stream = io.BytesIO(
        f"Content-Length: {len(payload)}\r\n\r\n".encode()
        + payload
        + b"Content-Length: 2\r\n\r\n{}"
    )
    assert len(SERVER._read_message(stream)["input"]) > 0
    assert SERVER._read_message(stream) == {}
    assert SERVER._read_message(stream) is None


def test_partial_stream_reads():
    class Partial(io.BytesIO):
        def read(self, size=-1):
            return super().read(min(size, 1))

    assert SERVER._read_message(Partial(b"Content-Length: 2\r\n\r\n{}")) == {}


def test_serve_closes_without_payload_in_stderr():
    result = subprocess.run(
        [sys.executable, str(PATH)],
        input=b"secret-header-without-colon\n\n",
        capture_output=True,
        timeout=10,
    )
    assert result.returncode == 2
    assert result.stdout == b""
    assert b"secret-header" not in result.stderr
    assert b"closing stdio" in result.stderr


@pytest.mark.parametrize(
    "payload",
    [
        b"{}",
        b"[]\n",
        b"\n",
        b'{"x":"\xff"}\n',
        b"{\n",
        b"{}" + b" " * (SERVER.MAX_MESSAGE_BYTES - 1) + b"\n",
    ],
)
def test_invalid_json_lines_are_rejected(payload):
    with pytest.raises((ValueError, UnicodeError)):
        SERVER._read_json_line(io.BytesIO(payload))


def test_json_line_exact_byte_limit_and_following_message():
    payload = b'{"x":"' + b"a" * (SERVER.MAX_MESSAGE_BYTES - 8) + b'"}'
    assert len(payload) == SERVER.MAX_MESSAGE_BYTES
    stream = io.BytesIO(payload + b"\r\n{}\n")
    assert SERVER._read_json_line(stream)["x"]
    assert SERVER._read_json_line(stream) == {}
    assert SERVER._read_json_line(stream) is None


@pytest.mark.parametrize(
    "first,second",
    [(b"{}\n", b"Content-Length: 2\r\n\r\n{}"), (b"Content-Length: 2\r\n\r\n{}", b"{}\n")],
)
def test_connection_does_not_switch_framing(first, second):
    result = subprocess.run(
        [sys.executable, str(PATH)], input=first + second, capture_output=True, timeout=10
    )
    assert result.returncode == 2
    assert b"closing stdio" in result.stderr
