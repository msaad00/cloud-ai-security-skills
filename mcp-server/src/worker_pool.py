"""Opt-in persistent-worker pool for hot skill loops.

Cold-start `subprocess.run` per skill call dominates wall time on
benchmarks that iterate dozens of controls — every CSPM call re-imports
`boto3` / `google-cloud-*` / `azure-mgmt-*`, and on the audit machine
that's 12-18s of pure import latency before the first byte of work.
This module keeps an interpreter warm per skill name and pipes one
JSON-RPC `tools/call`-shaped message per invocation over the worker's
stdin/stdout, framed exactly like the existing wrapper protocol.

Design constraints (mirrored from the PR brief):

- **Off by default.** Operators opt in via
  `CLOUD_SECURITY_MCP_WORKER_POOL=on`. Existing deployments unaffected.
- **One worker per skill name.** Spawned lazily on first call; reused
  for subsequent calls; killed on idle TTL or process exit.
- **Idle TTL.** 5 minutes default, tunable via
  `CLOUD_SECURITY_MCP_WORKER_IDLE_SECONDS`.
- **Hard kill on output overflow.** A single call producing more than
  `CLOUD_SECURITY_MCP_WORKER_MAX_BYTES` (default 10 MB) of stdout kills
  the worker; the next call re-spawns cold.
- **No semantic change.** Audit envelope still fires once per resolved
  tool call. RLIMIT and the sandbox wrapper still apply — the worker
  process is the one that hits the cap and gets wrapped in `bwrap` /
  `sandbox-exec` when sandboxing is on.
- **No persistent state across invocations.** Each `invoke()` is
  independent at the skill level; reuse of the worker is a latency
  optimisation, not a contract for cross-call state.
- **Bounded outputs.** A worker that prints 1 GB of stdout doesn't OOM
  the parent — we drain into a bounded buffer and kill at MAX_BYTES.
"""

from __future__ import annotations

import atexit
import hashlib
import json
import os
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:  # pragma: no cover - import only for type checking
    from tool_registry import SkillSpec

WORKER_POOL_ENV = "CLOUD_SECURITY_MCP_WORKER_POOL"
WORKER_IDLE_SECONDS_ENV = "CLOUD_SECURITY_MCP_WORKER_IDLE_SECONDS"
WORKER_MAX_BYTES_ENV = "CLOUD_SECURITY_MCP_WORKER_MAX_BYTES"

DEFAULT_IDLE_SECONDS = 300  # 5 minutes
DEFAULT_MAX_BYTES = 10 * 1024 * 1024  # 10 MB
MAX_HEADER_BYTES = 8192

_TRUTHY = frozenset({"1", "true", "yes", "on"})


def is_enabled(env: dict[str, str] | None = None) -> bool:
    """Return True when `CLOUD_SECURITY_MCP_WORKER_POOL` is truthy.

    Truthy values match the rest of the wrapper: `1`, `true`, `yes`,
    `on` (case-insensitive). Missing / empty / anything else is off.
    """
    src = os.environ if env is None else env
    return src.get(WORKER_POOL_ENV, "").strip().lower() in _TRUTHY


def _idle_seconds(env: dict[str, str] | None = None) -> int:
    src = os.environ if env is None else env
    raw = (src.get(WORKER_IDLE_SECONDS_ENV) or "").strip()
    if not raw:
        return DEFAULT_IDLE_SECONDS
    try:
        value = int(raw)
    except ValueError:
        return DEFAULT_IDLE_SECONDS
    return max(value, 1)


def _max_bytes(env: dict[str, str] | None = None) -> int:
    src = os.environ if env is None else env
    raw = (src.get(WORKER_MAX_BYTES_ENV) or "").strip()
    if not raw:
        return DEFAULT_MAX_BYTES
    try:
        value = int(raw)
    except ValueError:
        return DEFAULT_MAX_BYTES
    return max(value, 1024)


@dataclass
class CompletedProcessShape:
    """Minimal `subprocess.CompletedProcess`-shaped record returned by
    `WorkerPool.invoke()` so server.py can treat it identically to the
    one-shot path."""

    returncode: int
    stdout: str
    stderr: str
    args: list[str] = field(default_factory=list)


def _read_framed(stream: Any, max_bytes: int) -> tuple[bytes, bool]:
    """Read one Content-Length-framed JSON message from `stream`.

    Returns `(payload_bytes, overflow)`. When `overflow` is True the
    declared length exceeded `max_bytes` and the caller must kill the
    worker — we still drain enough to keep the framing consistent for
    the next message would not be valid anyway.
    """
    headers: dict[str, str] = {}
    header_bytes = 0
    while True:
        line = stream.readline(MAX_HEADER_BYTES - header_bytes + 1)
        header_bytes += len(line)
        if header_bytes > MAX_HEADER_BYTES:
            return b"", True
        if not line:
            return b"", False
        if line in (b"\r\n", b"\n"):
            break
        try:
            name, value = line.decode("utf-8").split(":", 1)
        except ValueError:
            return b"", False
        name = name.strip().lower()
        if name in headers:
            return b"", False
        headers[name] = value.strip()
    length_raw = headers.get("content-length", "0")
    try:
        length = int(length_raw)
    except ValueError:
        return b"", False
    if length <= 0:
        return b"", False
    if length > max_bytes:
        return b"", True
    payload = stream.read(length)
    return payload, False


def _write_framed(stream: Any, message: dict[str, Any]) -> None:
    body = json.dumps(message).encode("utf-8")
    stream.write(f"Content-Length: {len(body)}\r\n\r\n".encode("utf-8"))
    stream.write(body)
    stream.flush()


def _environment_digest(env: dict[str, str]) -> str:
    # Per-call audit context is scoped by worker_harness. Credentials and
    # runtime configuration are process state and require a fresh interpreter.
    material = {key: value for key, value in env.items() if not key.startswith("SKILL_")}
    return hashlib.sha256(json.dumps(material, sort_keys=True).encode()).hexdigest()


@dataclass
class _Worker:
    """One long-running interpreter for a single skill name."""

    skill_name: str
    process: subprocess.Popen[bytes]
    environment_digest: str = ""
    lock: threading.Lock = field(default_factory=threading.Lock)
    last_used: float = field(default_factory=time.monotonic)


class WorkerPool:
    """Process-local pool keyed by skill name.

    Concurrency model: one worker per name, serialised by a per-worker
    lock. The pool dictionary is guarded by `_pool_lock` so spawn / kill
    decisions don't race across threads.
    """

    def __init__(self) -> None:
        self._workers: dict[str, _Worker] = {}
        self._pool_lock = threading.Lock()
        self._closed = False
        self._invoke_locks: dict[str, threading.Lock] = {}

    # ------------------------------------------------------------------
    # public surface

    def invoke(
        self,
        skill: SkillSpec,
        args: list[str],
        stdin_text: str,
        env: dict[str, str],
        timeout: float,
        *,
        spawn_command: list[str] | None = None,
        preexec_fn: Callable[[], None] | None = None,
    ) -> CompletedProcessShape:
        """Send one call to the warm worker for `skill.name`, spawning
        one if absent.

        `preexec_fn`, when given, is applied only at spawn time (POSIX
        only) so the worker process gets the same RLIMIT_AS / FSIZE /
        NPROC / CPU trust envelope as the one-shot `subprocess.run`
        path — see docs/RUNTIME_ISOLATION.md Layer 3 and
        docs/PERFORMANCE.md, both of which document RLIMIT as applying
        unchanged to worker-mode calls."""
        deadline = time.monotonic() + timeout
        with self._pool_lock:
            admission = self._invoke_locks.setdefault(skill.name, threading.Lock())
        if not admission.acquire(timeout=max(0.0, timeout)):
            raise subprocess.TimeoutExpired(args, timeout)
        try:
            return self._invoke_serialized(
                skill,
                args,
                stdin_text,
                env,
                max(0.0, deadline - time.monotonic()),
                spawn_command=spawn_command,
                preexec_fn=preexec_fn,
            )
        finally:
            admission.release()

    def _invoke_serialized(
        self,
        skill: SkillSpec,
        args: list[str],
        stdin_text: str,
        env: dict[str, str],
        timeout: float,
        *,
        spawn_command: list[str] | None,
        preexec_fn: Callable[[], None] | None,
    ) -> CompletedProcessShape:
        deadline = time.monotonic() + timeout
        self._reap_idle()
        worker = self._get_or_spawn(skill, env, spawn_command=spawn_command, preexec_fn=preexec_fn)
        # Per-worker serialisation: a second concurrent `invoke()` for
        # the same skill name queues behind this one. One worker per
        # name is the contract.
        if not worker.lock.acquire(timeout=max(0.0, deadline - time.monotonic())):
            raise subprocess.TimeoutExpired(args, timeout)
        try:
            try:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise subprocess.TimeoutExpired(args, timeout)
                completed = self._dispatch_with_deadline(worker, args, stdin_text, remaining, env)
            except subprocess.TimeoutExpired:
                self._kill_locked(worker)
                raise
            except _WorkerOverflowError:
                self._kill_locked(worker)
                return CompletedProcessShape(
                    returncode=1,
                    stdout="",
                    stderr=(
                        "worker output exceeded "
                        f"CLOUD_SECURITY_MCP_WORKER_MAX_BYTES "
                        f"({_max_bytes()} bytes); worker killed"
                    ),
                    args=args,
                )
            except _WorkerCrashError as exc:
                self._kill_locked(worker)
                return CompletedProcessShape(
                    returncode=1,
                    stdout="",
                    stderr=f"worker crashed: {exc}",
                    args=args,
                )
            worker.last_used = time.monotonic()
            return completed
        finally:
            worker.lock.release()

    def _dispatch_with_deadline(
        self, worker: _Worker, args: list[str], stdin_text: str, timeout: float, env: dict[str, str]
    ) -> CompletedProcessShape:
        expired = threading.Event()

        def expire() -> None:
            expired.set()
            try:
                worker.process.kill()
            except OSError:
                pass  # Already exited; dispatch will classify the result.

        timer = threading.Timer(timeout, expire)
        timer.daemon = True
        timer.start()
        try:
            return self._dispatch(worker, args, stdin_text, timeout, env)
        finally:
            timer.cancel()
            timer.join()  # Never let a late timer kill the next invocation.
            if expired.is_set():
                raise subprocess.TimeoutExpired(args, timeout)

    def shutdown(self) -> None:
        """Kill every worker and forget them. Idempotent."""
        with self._pool_lock:
            self._closed = True
            workers = list(self._workers.values())
            self._workers.clear()
        for worker in workers:
            self._terminate(worker.process)

    # Test / introspection helpers -------------------------------------

    def _has_worker(self, name: str) -> bool:
        with self._pool_lock:
            return name in self._workers

    # ------------------------------------------------------------------
    # internals

    def _get_or_spawn(
        self,
        skill: SkillSpec,
        env: dict[str, str],
        *,
        spawn_command: list[str] | None,
        preexec_fn: Callable[[], None] | None = None,
    ) -> _Worker:
        with self._pool_lock:
            if self._closed:
                raise RuntimeError("worker pool is shut down")
            existing = self._workers.get(skill.name)
            if existing is not None and existing.process.poll() is None:
                if existing.environment_digest == _environment_digest(env):
                    return existing
                # Same-skill admission is held: no invocation can be using
                # this worker while credentials/configuration are replaced.
                self._terminate(existing.process)
            if existing is not None:
                self._workers.pop(skill.name, None)
            worker = self._spawn(skill, env, spawn_command=spawn_command, preexec_fn=preexec_fn)
            self._workers[skill.name] = worker
            return worker

    def _spawn(
        self,
        skill: SkillSpec,
        env: dict[str, str],
        *,
        spawn_command: list[str] | None,
        preexec_fn: Callable[[], None] | None = None,
    ) -> _Worker:
        if spawn_command is None:
            entrypoint = skill.entrypoint
            if entrypoint is None:
                raise ValueError(f"skill {skill.name} has no entrypoint")
            spawn_command = [sys.executable, str(entrypoint), "--worker"]
        # `preexec_fn` is POSIX-only, same restriction `subprocess.run`
        # imposes on the one-shot path in server.py.
        process = subprocess.Popen(
            spawn_command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
            cwd=str(_repo_root()),
            preexec_fn=preexec_fn if os.name == "posix" else None,
        )
        return _Worker(
            skill_name=skill.name, process=process, environment_digest=_environment_digest(env)
        )

    def _dispatch(
        self,
        worker: _Worker,
        args: list[str],
        stdin_text: str,
        timeout: float,
        env: dict[str, str],
    ) -> CompletedProcessShape:
        process = worker.process
        if process.poll() is not None or process.stdin is None or process.stdout is None:
            raise _WorkerCrashError(
                f"worker for {worker.skill_name} not running (exit={process.returncode})"
            )
        max_bytes = _max_bytes()
        request = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "args": args,
                "input": stdin_text,
                "timeout_seconds": timeout,
                "output_limit_bytes": max_bytes,
                "context_env": {
                    key: value for key, value in env.items() if key.startswith("SKILL_")
                },
            },
        }
        try:
            _write_framed(process.stdin, request)
        except (BrokenPipeError, OSError) as exc:
            raise _WorkerCrashError(str(exc)) from exc

        # The parent deadline covers both blocked writes and reply reads.
        payload, overflow = _read_framed(process.stdout, max_bytes)
        if overflow:
            raise _WorkerOverflowError()
        if not payload:
            stderr_text = ""
            if process.stderr is not None:
                try:
                    stderr_text = process.stderr.read(8192).decode("utf-8", errors="replace")
                except Exception:  # pragma: no cover - best-effort drain
                    stderr_text = ""
            raise _WorkerCrashError(stderr_text or "worker closed stdout")

        if len(payload) > max_bytes:
            raise _WorkerOverflowError()

        try:
            decoded = json.loads(payload.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise _WorkerCrashError(f"worker reply not JSON: {exc}") from exc

        result = decoded.get("result") if isinstance(decoded, dict) else None
        if not isinstance(result, dict):
            err = decoded.get("error") if isinstance(decoded, dict) else None
            message = ""
            if isinstance(err, dict):
                message = str(err.get("message", ""))
            return CompletedProcessShape(
                returncode=1,
                stdout="",
                stderr=message or "worker returned malformed reply",
                args=args,
            )

        if result.get("output_overflow") is True:
            raise _WorkerOverflowError()
        stdout = str(result.get("stdout", ""))
        stderr = str(result.get("stderr", ""))
        returncode = int(result.get("exit_code", 0))
        if len(stdout.encode("utf-8")) > max_bytes:
            raise _WorkerOverflowError()
        return CompletedProcessShape(
            returncode=returncode,
            stdout=stdout,
            stderr=stderr,
            args=args,
        )

    def _reap_idle(self) -> None:
        ttl = _idle_seconds()
        now = time.monotonic()
        stale: list[_Worker] = []
        with self._pool_lock:
            for name, worker in list(self._workers.items()):
                if now - worker.last_used > ttl or worker.process.poll() is not None:
                    # last_used marks completion, not idleness while a call is
                    # running. Never reap a busy worker from another request.
                    if not worker.lock.acquire(blocking=False):
                        continue
                    try:
                        stale.append(worker)
                        self._workers.pop(name, None)
                    finally:
                        worker.lock.release()
        for worker in stale:
            self._terminate(worker.process)

    def _kill_locked(self, worker: _Worker) -> None:
        with self._pool_lock:
            current = self._workers.get(worker.skill_name)
            if current is worker:
                self._workers.pop(worker.skill_name, None)
        self._terminate(worker.process)

    @staticmethod
    def _terminate(process: subprocess.Popen[bytes]) -> None:
        if process.poll() is not None:
            return
        try:
            process.terminate()
        except Exception:  # pragma: no cover - already gone
            pass
        try:
            process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            try:
                process.kill()
            except Exception:  # pragma: no cover - already gone
                pass
            try:
                process.wait(timeout=1)
            except subprocess.TimeoutExpired:  # pragma: no cover - kernel slow
                pass


class _WorkerOverflowError(Exception):
    """Raised when a worker exceeded `CLOUD_SECURITY_MCP_WORKER_MAX_BYTES`."""


class _WorkerCrashError(Exception):
    """Raised when a worker process exited or closed its pipes mid-call."""


def _repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


# Module-level singleton + atexit cleanup. The cleanup runs on normal
# interpreter shutdown so we don't leak warmed Python interpreters
# after the wrapper exits.
pool = WorkerPool()


def _atexit_shutdown() -> None:  # pragma: no cover - exercised via atexit
    pool.shutdown()


atexit.register(_atexit_shutdown)
