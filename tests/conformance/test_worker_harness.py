"""Exercise the persistent worker protocol and per-call isolation in process."""

import io
import json
import os
import sys

import pytest

from skills._shared import worker_harness as harness


@pytest.mark.parametrize(
    "payload",
    [
        b"",
        b"invalid\n",
        b"Content-Length: invalid\r\n\r\n",
        b"\r\n",
        b"Content-Length: 1\r\n\r\n{",
        b"Content-Length: 1\r\n\r\n\xff",
        b"Content-Length: 2\r\n\r\n[]",
    ],
)
def test_invalid_protocol_input_stops_cleanly(payload):
    assert harness._read_framed(io.BytesIO(payload)) is None


@pytest.mark.parametrize(
    "code,expected,diagnostic", [(None, 0, ""), (7, 7, ""), ("failed", 1, "failed")]
)
def test_system_exit_becomes_result(code, expected, diagnostic):
    def main():
        raise SystemExit(code)

    result = harness._dispatch_one(main, {})
    assert result == {"stdout": "", "stderr": diagnostic, "exit_code": expected}


def test_exception_returns_failure_and_restores_caller_context(monkeypatch):
    monkeypatch.setenv("SKILL_CALLER_ID", "original")
    before = (sys.argv, sys.stdin, sys.stdout, sys.stderr)

    def main():
        assert os.environ["SKILL_CALLER_ID"] == "temporary"
        assert sys.argv[1:] == ["--flag", "4"]
        assert sys.stdin.read() == "payload"
        os.environ["SKILL_NEW_CONTEXT"] = "temporary"
        raise RuntimeError("synthetic failure")

    result = harness._dispatch_one(
        main,
        {
            "args": ["--flag", 4],
            "input": "payload",
            "context_env": {"SKILL_CALLER_ID": "temporary"},
        },
    )
    assert result["exit_code"] == 1
    assert result["stderr"] == "RuntimeError: synthetic failure\n"
    assert os.environ["SKILL_CALLER_ID"] == "original"
    assert "SKILL_NEW_CONTEXT" not in os.environ
    assert (sys.argv, sys.stdin, sys.stdout, sys.stderr) == before


@pytest.mark.parametrize("context", [[], {"OTHER": "x"}, {"SKILL_ID": 1}])
def test_invalid_context_does_not_execute(context):
    result = harness._dispatch_one(
        lambda: pytest.fail("must not execute"), {"context_env": context}
    )
    assert result["exit_code"] == 1
    assert result["stderr"] == "invalid worker context"


@pytest.mark.parametrize("limit", [True, "1024", 0, -1])
def test_invalid_limit_does_not_execute(limit):
    result = harness._dispatch_one(
        lambda: pytest.fail("must not execute"), {"output_limit_bytes": limit}
    )
    assert result["exit_code"] == 1
    assert result["stderr"] == "invalid worker output limit"


def test_repeated_overflow_cannot_restore_success():
    def main():
        for _ in range(2):
            try:
                sys.stdout.write("x" * 2048)
            except Exception:
                pass
        return 0

    assert harness._dispatch_one(main, {"output_limit_bytes": 1024})["output_overflow"] is True


def test_protocol_routes_requests_and_survives_failed_calls(monkeypatch):
    requests = io.BytesIO()
    messages = [
        {"id": 1, "method": "unknown"},
        {"id": 2, "method": "tools/call", "params": [1]},
        {"id": 3, "method": "tools/call", "params": {"args": ["--ok"]}},
    ]
    for message in messages:
        harness._write_framed(requests, message)
    requests.seek(0)
    replies = io.BytesIO()
    stdin = io.TextIOWrapper(requests)
    stdout = io.TextIOWrapper(replies)
    monkeypatch.setattr(sys, "stdin", stdin)
    monkeypatch.setattr(sys, "stdout", stdout)

    def main():
        print(json.dumps(sys.argv[1:]))
        return 3 if not sys.argv[1:] else 0

    assert harness.run_worker(main) == 0
    replies.seek(0)
    error = harness._read_framed(replies)
    failure = harness._read_framed(replies)
    success = harness._read_framed(replies)
    assert error["id"] == 1 and error["error"]["code"] == -32601
    assert failure["id"] == 2 and failure["result"]["exit_code"] == 3
    assert success["id"] == 3 and success["result"]["exit_code"] == 0
    assert json.loads(success["result"]["stdout"]) == ["--ok"]
    assert harness._read_framed(replies) is None


def test_exception_reporting_cannot_overflow_full_stderr_capture():
    def main():
        sys.stderr.write("x" * 1024)
        raise RuntimeError("must not escape or expose partial output")

    result = harness._dispatch_one(main, {"output_limit_bytes": 1024})
    assert result == {
        "stdout": "",
        "stderr": "worker output limit exceeded",
        "exit_code": 1,
        "output_overflow": True,
    }
