"""Sink fan-out — pipe each ingest output line through every configured
shipped sink skill. Sinks are subprocesses (matching the MCP wrapper
contract); each one gets its own correlation_id so the audit chain
joins back to the originating webhook request.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import uuid
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[3]
_MCP_SRC = REPO_ROOT / "mcp-server" / "src"
if str(_MCP_SRC) not in sys.path:
    sys.path.insert(0, str(_MCP_SRC))

from arg_policy import is_wrapper_only_env  # noqa: E402  pylint: disable=wrong-import-position
from one_shot import run_bytes  # noqa: E402


def output_capture_limit(env: Mapping[str, str] | None = None) -> int:
    src = os.environ if env is None else env
    value = int(src.get("WEBHOOK_MAX_OUTPUT_BYTES", "10485760"))
    if value <= 0:
        raise ValueError("WEBHOOK_MAX_OUTPUT_BYTES must be positive")
    return value


# Map of operator-friendly sink name -> shipped skill entrypoint.
_SINK_SKILL_NAMES: dict[str, str] = {
    "s3": "sink-s3-jsonl",
    "snowflake": "sink-snowflake-jsonl",
    "clickhouse": "sink-clickhouse-jsonl",
}


@dataclass(frozen=True)
class SinkResult:
    target: str
    ok: bool
    exit_code: int
    correlation_id: str
    error: str = ""
    status: str = "failed"
    receipt: dict[str, Any] = field(default_factory=dict)


def _sink_targets(env: dict[str, str] | None = None) -> list[str]:
    src = os.environ if env is None else env
    raw = (src.get("WEBHOOK_SINK_TARGETS") or "").strip()
    if not raw:
        return []
    return [t.strip() for t in raw.split(",") if t.strip()]


def _sink_entrypoint(skill_name: str) -> Path | None:
    """Resolve a sink skill name to its `src/sink.py` entrypoint.

    We don't go through `tool_registry` here because the receiver wants a
    deterministic path and a sink skill's entrypoint name is fixed by
    convention.
    """
    candidate = REPO_ROOT / "skills" / "output" / skill_name / "src" / "sink.py"
    return candidate if candidate.is_file() else None


def sink_config(env: Mapping[str, str]) -> dict[str, dict[str, Any]]:
    """Validate operator-owned destinations; request content never supplies flags."""
    targets = _sink_targets(dict(env))
    if len(targets) != len(set(targets)) or any(t not in _SINK_SKILL_NAMES for t in targets):
        raise ValueError("WEBHOOK_SINK_TARGETS must contain unique supported sinks")
    try:
        config = json.loads(env.get("WEBHOOK_SINK_CONFIG", "{}"))
    except ValueError:
        raise ValueError("WEBHOOK_SINK_CONFIG must be a JSON object") from None
    if not isinstance(config, dict) or set(config) != set(targets):
        raise ValueError("WEBHOOK_SINK_CONFIG must configure exactly the enabled targets")
    for target, options in config.items():
        required = {"bucket", "prefix"} if target == "s3" else {"table"}
        if not isinstance(options, dict) or set(options) - required - {"mode", "approval"}:
            raise ValueError(f"invalid configuration for {target}")
        if any(
            not isinstance(options.get(k), str)
            or not options[k].strip()
            or options[k].startswith("-")
            for k in required
        ):
            raise ValueError(f"missing destination for {target}")
        mode = options.get("mode", "dry_run")
        if not isinstance(mode, str) or mode not in {"dry_run", "apply"}:
            raise ValueError(f"invalid sink mode for {target}")
        if mode == "apply":
            approval = options.get("approval")
            if not isinstance(approval, dict) or set(approval) != {"approver", "role", "reference"}:
                raise ValueError("apply requires an operator approval record")
            if any(not isinstance(v, str) or not v.strip() for v in approval.values()) or approval[
                "role"
            ] not in {"security_lead", "data_platform_owner"}:
                raise ValueError("apply requires a named approver, allowed role and reference")
    return config


def _receipt(stdout: bytes, target: str, apply: bool) -> dict[str, Any]:
    try:
        value = json.loads(stdout)
    except ValueError:
        raise ValueError("sink returned an invalid receipt") from None
    if (
        not isinstance(value, dict)
        or value.get("record_type") != "sink_result"
        or value.get("sink") != target
        or value.get("dry_run") is not (not apply)
    ):
        raise ValueError("sink receipt does not match the requested operation")
    count_key = "written_records" if target == "s3" else "inserted_records"
    count = value.get(count_key)
    inputs = value.get("input_records")
    if (
        type(count) is not int
        or type(inputs) is not int
        or count < 0
        or inputs < 0
        or count != (inputs if apply else 0)
    ):
        raise ValueError("sink receipt has inconsistent record counts")
    # Return only the bounded delivery summary, never arbitrary child output.
    return {"sink": target, "dry_run": not apply, "input_records": inputs, count_key: count}


def fan_out(
    body: bytes,
    parent_correlation_id: str,
    *,
    env: dict[str, str] | None = None,
) -> list[SinkResult]:
    """Invoke configured sink entrypoints and distinguish plans from delivery."""
    src = dict(os.environ if env is None else env)
    config = sink_config(src)
    results: list[SinkResult] = []
    for target, options in config.items():
        cid = f"{parent_correlation_id}.{target}"
        entry = _sink_entrypoint(_SINK_SKILL_NAMES[target])
        if entry is None:
            results.append(SinkResult(target, False, -1, cid, "sink entrypoint missing"))
            continue
        apply = options.get("mode", "dry_run") == "apply"
        keys = ("bucket", "prefix") if target == "s3" else ("table",)
        command = [sys.executable, str(entry)]
        for key in keys:
            command.extend([f"--{key}", options[key]])
        command.append("--apply" if apply else "--dry-run")
        try:
            completed = run_bytes(
                command,
                input=body,
                max_bytes=output_capture_limit(src),
                cwd=REPO_ROOT,
                env=_build_child_env(src, cid, target),
                timeout=120,
            )
            if completed.returncode:
                results.append(
                    SinkResult(
                        target,
                        False,
                        completed.returncode,
                        cid,
                        "sink execution failed; delivery may be partial",
                    )
                )
                continue
            receipt = _receipt(completed.stdout, target, apply)
            if apply:
                receipt["approval"] = options["approval"]
            results.append(
                SinkResult(
                    target,
                    True,
                    0,
                    cid,
                    status="delivered" if apply else "dry_run",
                    receipt=receipt,
                )
            )
        except subprocess.TimeoutExpired:
            results.append(
                SinkResult(target, False, -1, cid, "sink timeout; delivery state unknown")
            )
        except (ValueError, OSError):
            results.append(
                SinkResult(
                    target,
                    False,
                    -1,
                    cid,
                    "sink receipt unavailable or invalid; delivery state unknown",
                )
            )
    return results


_SAFE_CHILD_ENV_VARS = (
    "HOME",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "PATH",
    "PATHEXT",
    "PYTHONHOME",
    "PYTHONPATH",
    "TZ",
    "USER",
    "VIRTUAL_ENV",
)


_CREDENTIALS = {
    "s3": (
        "AWS_ACCESS_KEY_ID",
        "AWS_SECRET_ACCESS_KEY",
        "AWS_SESSION_TOKEN",
        "AWS_PROFILE",
        "AWS_REGION",
        "AWS_DEFAULT_REGION",
        "AWS_ROLE_ARN",
        "AWS_WEB_IDENTITY_TOKEN_FILE",
        "AWS_SHARED_CREDENTIALS_FILE",
        "AWS_CONFIG_FILE",
    ),
    "snowflake": (
        "SNOWFLAKE_ACCOUNT",
        "SNOWFLAKE_USER",
        "SNOWFLAKE_PASSWORD",
        "SNOWFLAKE_WAREHOUSE",
        "SNOWFLAKE_DATABASE",
        "SNOWFLAKE_SCHEMA",
        "SNOWFLAKE_ROLE",
    ),
    "clickhouse": (
        "CLICKHOUSE_HOST",
        "CLICKHOUSE_USER",
        "CLICKHOUSE_PASSWORD",
        "CLICKHOUSE_PORT",
        "CLICKHOUSE_DATABASE",
        "CLICKHOUSE_SECURE",
    ),
}


def _build_child_env(
    src: Mapping[str, str], correlation_id: str, target: str = ""
) -> dict[str, str]:
    env: dict[str, str] = {}
    for key in _SAFE_CHILD_ENV_VARS:
        value = src.get(key)
        if value:
            env[key] = value
    for key, raw_value in src.items():
        if not key.startswith("CLOUD_SECURITY_") or is_wrapper_only_env(key):
            continue
        value = raw_value.strip()
        if value:
            env[key] = value
    for key in _CREDENTIALS.get(target, ()):
        if src.get(key):
            env[key] = src[key]
    env["PYTHONUNBUFFERED"] = "1"
    env["SKILL_CORRELATION_ID"] = correlation_id
    return env


def new_correlation_id() -> str:
    return str(uuid.uuid4())
