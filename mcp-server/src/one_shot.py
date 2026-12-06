"""Deadline-bound pipe I/O and owned process-group cleanup for POSIX calls."""

from __future__ import annotations

import locale
import os
import selectors
import signal
import subprocess
import time
from pathlib import Path
from typing import Any


def decode_output(data: bytes, encoding: str) -> str:
    """Match text-mode subprocess output without exposing undecodable payloads."""
    try:
        return data.decode(encoding).replace("\r\n", "\n").replace("\r", "\n")
    except UnicodeDecodeError:
        # ValueError subclasses would be classified as invalid client arguments.
        raise RuntimeError("skill output could not be decoded as text") from None


def overflow_result(command: list[str], max_bytes: int) -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(
        command,
        1,
        "",
        "skill output exceeded CLOUD_SECURITY_MCP_WORKER_MAX_BYTES "
        f"({max_bytes} bytes); process killed",
    )


def run_bytes(
    command: list[str],
    *,
    input: bytes,
    cwd: str | Path,
    env: dict[str, str] | None,
    timeout: float,
    max_bytes: int,
    preexec_fn: Any = None,
    limit_name: str = "output capture limit",
) -> subprocess.CompletedProcess[bytes]:
    """Bound I/O and process wait by one deadline after subprocess creation.

    The session belongs to this invocation. Ordinary descendants are cleaned up
    even if the direct child has exited; deliberately detached processes are not
    contained by a process group. No pipe reader or writer threads are created.
    """
    if os.name != "posix":
        raise RuntimeError("bounded byte execution requires POSIX")
    if type(max_bytes) is not int or max_bytes <= 0:
        raise ValueError("max_bytes must be a positive integer")
    with subprocess.Popen(
        command,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        cwd=cwd,
        env=env,
        preexec_fn=preexec_fn,
        start_new_session=True,
    ) as proc:
        deadline = time.monotonic() + timeout
        assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None
        captured = {"stdout": bytearray(), "stderr": bytearray()}
        try:
            pending = memoryview(input)
            with selectors.DefaultSelector() as selector:
                for name, stream in (("stdout", proc.stdout), ("stderr", proc.stderr)):
                    os.set_blocking(stream.fileno(), False)
                    selector.register(stream, selectors.EVENT_READ, name)
                if pending:
                    os.set_blocking(proc.stdin.fileno(), False)
                    selector.register(proc.stdin, selectors.EVENT_WRITE, "stdin")
                else:
                    proc.stdin.close()
                while selector.get_map():
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise subprocess.TimeoutExpired(command, timeout)
                    for key, _ in selector.select(remaining):
                        ready_stream = key.fileobj
                        if key.data == "stdin":
                            try:
                                # Small nonblocking writes keep stdout/stderr responsive.
                                pending = pending[os.write(key.fd, pending[:4096]) :]
                            except BlockingIOError:
                                continue
                            except BrokenPipeError:
                                pending = pending[:0]
                            if not pending:
                                selector.unregister(ready_stream)
                                proc.stdin.close()
                        else:
                            output = captured[key.data]
                            try:
                                chunk = os.read(key.fd, min(65536, max_bytes - len(output) + 1))
                            except BlockingIOError:
                                continue
                            if not chunk:
                                selector.unregister(ready_stream)
                            elif len(output) + len(chunk) > max_bytes:
                                return subprocess.CompletedProcess(
                                    command,
                                    1,
                                    b"",
                                    f"skill output exceeded {limit_name} ({max_bytes} bytes); process killed".encode(),
                                )
                            else:
                                output.extend(chunk)
                remaining = deadline - time.monotonic()
                if remaining <= 0 and proc.poll() is None:
                    raise subprocess.TimeoutExpired(command, timeout)
                try:
                    returncode = proc.wait(timeout=max(0, remaining))
                except subprocess.TimeoutExpired:
                    raise subprocess.TimeoutExpired(command, timeout) from None
            return subprocess.CompletedProcess(
                command,
                returncode,
                bytes(captured["stdout"]),
                bytes(captured["stderr"]),
            )
        finally:
            # Always target only the new session's group, including after leader exit.
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            proc.wait()


def run_posix(
    command: list[str],
    *,
    stdin_text: str,
    cwd: str | Path,
    env: dict[str, str] | None,
    timeout: float,
    preexec_fn: Any,
    max_bytes: int,
) -> subprocess.CompletedProcess[str]:
    """Preserve MCP text-mode semantics around the shared byte runner."""
    encoding = locale.getpreferredencoding(False)
    result = run_bytes(
        command,
        input=stdin_text.encode(encoding),
        cwd=cwd,
        env=env,
        timeout=timeout,
        preexec_fn=preexec_fn,
        max_bytes=max_bytes,
        limit_name="CLOUD_SECURITY_MCP_WORKER_MAX_BYTES",
    )
    return subprocess.CompletedProcess(
        command,
        result.returncode,
        decode_output(result.stdout, encoding),
        decode_output(result.stderr, encoding),
    )
