"""End-to-end tests for `skills/_shared/library.py`."""

from __future__ import annotations

import importlib.util
import io
import json
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
LIB_PATH = REPO_ROOT / "skills" / "_shared" / "library.py"
spec = importlib.util.spec_from_file_location("cs_library_test", LIB_PATH)
assert spec and spec.loader
LIB = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = LIB
spec.loader.exec_module(LIB)


def test_constructor_rejects_unknown_skill_in_allowlist():
    with pytest.raises(LIB.SkillNotAllowed):
        LIB.SkillsClient(allowed_skills=("ingest-cloudtrail-ocsf", "this-does-not-exist"))


def test_constructor_accepts_known_skills():
    client = LIB.SkillsClient(allowed_skills=("ingest-cloudtrail-ocsf",))
    assert "ingest-cloudtrail-ocsf" in client.list_skills()


def test_list_skills_with_no_allowlist_returns_full_set():
    client = LIB.SkillsClient()
    assert "ingest-cloudtrail-ocsf" in client.list_skills()
    assert "detect-okta-mfa-fatigue" in client.list_skills()
    # Read-only should be at least as big as the allowlist case.
    assert len(client.list_skills()) >= 70


def test_invoke_unknown_skill_raises():
    client = LIB.SkillsClient(allowed_skills=("ingest-cloudtrail-ocsf",))
    with pytest.raises(LIB.SkillNotAllowed):
        client.invoke("nonexistent")


def test_invoke_skill_outside_allowlist_raises():
    client = LIB.SkillsClient(allowed_skills=("ingest-cloudtrail-ocsf",))
    with pytest.raises(LIB.SkillNotAllowed):
        client.invoke("detect-okta-mfa-fatigue")


def test_invoke_remediation_without_dry_run_is_refused():
    """The library shim refuses write-capable invocations the same way
    the MCP wrapper does — `--apply` on a remediation handler.py is
    blocked unless we're on a runner that owns its own gate."""
    client = LIB.SkillsClient(allowed_skills=("remediate-mcp-tool-quarantine",))
    with pytest.raises(LIB.SkillCallRefused):
        client.invoke("remediate-mcp-tool-quarantine", args=["--apply"])


def test_invoke_remediation_dry_run_default_requires_approval_context():
    """The shipped MCP wrapper's bar: ANY non-read-only call with
    declared approver_roles needs an approval_context — even when
    `--apply` is absent and the skill is dry-run-default. This locks
    in MCP-parity for the library shim."""
    client = LIB.SkillsClient(allowed_skills=("remediate-mcp-tool-quarantine",))
    # No approval_context → refused even though no --apply.
    with pytest.raises(LIB.SkillCallRefused, match="approval_context"):
        client.invoke("remediate-mcp-tool-quarantine", stdin=b"{}")


def test_invoke_remediation_dry_run_with_approval_context_runs():
    """Same skill, same dry-run path, but with an approval_context that
    meets `min_approvers` — the gate accepts and the subprocess runs."""
    client = LIB.SkillsClient(allowed_skills=("remediate-mcp-tool-quarantine",))
    result = client.invoke(
        "remediate-mcp-tool-quarantine",
        stdin=b"{}",
        approval_context={
            "approver_emails": ["lead@example.com", "commander@example.com"],
            "ticket_id": "SEC-1",
        },
    )
    assert isinstance(result, LIB.SkillResult)
    assert result.correlation_id


def test_invoke_apply_without_approval_context_refused():
    """remediate-okta-session-kill is generic write-capable; --apply
    requires _approval_context."""
    client = LIB.SkillsClient(allowed_skills=("remediate-okta-session-kill",))
    with pytest.raises(LIB.SkillCallRefused):
        client.invoke("remediate-okta-session-kill", args=["--apply"])


def test_invoke_dry_run_with_approval_context_is_allowed():
    """--dry-run + a valid approval_context is the planning shape an
    agent uses to preview a remediation. Gate accepts."""
    client = LIB.SkillsClient(allowed_skills=("remediate-okta-session-kill",))
    result = client.invoke(
        "remediate-okta-session-kill",
        args=["--dry-run"],
        stdin=b"{}",
        approval_context={
            "approver_email": "approver@example.com",
            "ticket_id": "SEC-2",
        },
    )
    assert isinstance(result, LIB.SkillResult)


def test_invoke_read_only_skill_returns_skill_result():
    """End-to-end happy path for a read-only skill — runs the actual
    subprocess so we verify the SafeChildEnv / RLIMIT path."""
    client = LIB.SkillsClient(allowed_skills=("ingest-cloudtrail-ocsf",))
    raw = (
        REPO_ROOT / "skills" / "detection-engineering" / "golden" / "cloudtrail_raw_sample.jsonl"
    ).read_bytes()
    result = client.invoke("ingest-cloudtrail-ocsf", stdin=raw)
    assert result.exit_code == 0, result.stderr
    assert result.stdout
    # Ingester emits one OCSF JSONL record per CloudTrail event.
    assert b"\n" in result.stdout or len(result.stdout) > 0


def test_audit_writer_receives_one_record_per_call():
    """Audit writers must see one structured record per invocation. The
    record shape matches the MCP wrapper's so downstream tooling
    works."""
    seen: list[dict] = []
    client = LIB.SkillsClient(
        allowed_skills=("ingest-cloudtrail-ocsf",),
        audit_writer=lambda rec: seen.append(rec),
    )
    raw = (
        REPO_ROOT / "skills" / "detection-engineering" / "golden" / "cloudtrail_raw_sample.jsonl"
    ).read_bytes()
    client.invoke("ingest-cloudtrail-ocsf", stdin=raw)
    assert len(seen) == 1
    record = seen[0]
    assert record["event"] == "skills_library_call"
    assert record["skill"] == "ingest-cloudtrail-ocsf"
    assert record["category"] == "ingestion"
    assert record["result"] == "success"
    assert record["exit_code"] == 0
    assert record["correlation_id"]


def test_audit_writer_exception_does_not_break_call():
    """An exception in the operator's audit writer must not crash the
    call — the audit channel is best-effort."""

    def _broken_writer(rec):
        raise RuntimeError("operator's sink is down")

    client = LIB.SkillsClient(
        allowed_skills=("ingest-cloudtrail-ocsf",),
        audit_writer=_broken_writer,
    )
    raw = (
        REPO_ROOT / "skills" / "detection-engineering" / "golden" / "cloudtrail_raw_sample.jsonl"
    ).read_bytes()
    result = client.invoke("ingest-cloudtrail-ocsf", stdin=raw)
    assert result.exit_code == 0


def test_audit_writer_exception_emits_structured_warning(monkeypatch):
    """A failing audit writer must not crash the call, but the failure must
    not be silent either: one structured JSON warning lands on stderr."""

    def _broken_writer(rec):
        raise RuntimeError("operator's sink is down")

    handler = LIB._log.logger.handlers[0]
    buf = io.StringIO()
    monkeypatch.setattr(handler, "stream", buf)

    client = LIB.SkillsClient(
        allowed_skills=("ingest-cloudtrail-ocsf",),
        audit_writer=_broken_writer,
    )
    raw = (
        REPO_ROOT / "skills" / "detection-engineering" / "golden" / "cloudtrail_raw_sample.jsonl"
    ).read_bytes()
    result = client.invoke("ingest-cloudtrail-ocsf", stdin=raw)
    assert result.exit_code == 0

    lines = [line for line in buf.getvalue().splitlines() if line.strip()]
    assert len(lines) == 1
    warning = json.loads(lines[0])
    assert warning["level"] == "warning"
    assert warning["event"] == "skills_library_audit_writer_failed"
    assert warning["error_type"] == "RuntimeError"
    assert warning["error"] == "operator's sink is down"
    assert warning["skill"] == "ingest-cloudtrail-ocsf"
    assert warning["correlation_id"] == result.correlation_id


def test_approval_count_helper_handles_empty():
    assert LIB._approval_count(None) == 0
    assert LIB._approval_count({}) == 0


def test_approval_count_helper_dedupes():
    assert LIB._approval_count({"approver_emails": ["a@x.com", "b@x.com", "a@x.com"]}) == 2


def test_approval_count_helper_falls_back_to_singular():
    assert LIB._approval_count({"approver_email": "a@x.com"}) == 1
    assert LIB._approval_count({"approver_id": "a-1"}) == 1


@pytest.mark.parametrize("token", ["--appl", "--app", "--apply=1"])
def test_invoke_refuses_abbreviated_apply(token):
    client = LIB.SkillsClient(allowed_skills=("remediate-mcp-tool-quarantine",))
    approval = {"approver_ids": ["a-1", "a-2"], "ticket_id": "SEC-1"}
    with pytest.raises(LIB.SkillCallRefused, match="write-capable"):
        client.invoke("remediate-mcp-tool-quarantine", args=[token], approval_context=approval)


def test_child_env_excludes_wrapper_secrets(monkeypatch):
    monkeypatch.setenv("CLOUD_SECURITY_AUDIT_HMAC_KEY", "k" * 40)
    monkeypatch.setenv("CLOUD_SECURITY_MCP_AUDIT_LOG", "/tmp/audit.jsonl")
    monkeypatch.setenv("CLOUD_SECURITY_HTTP_MAX_ATTEMPTS", "3")
    client = LIB.SkillsClient(allowed_skills=("ingest-cloudtrail-ocsf",))
    env = client._build_child_env("corr-1", None)
    assert "CLOUD_SECURITY_AUDIT_HMAC_KEY" not in env
    assert "CLOUD_SECURITY_MCP_AUDIT_LOG" not in env
    assert env["CLOUD_SECURITY_HTTP_MAX_ATTEMPTS"] == "3"


@pytest.mark.parametrize("restriction", ["detect-okta-mfa-fatigue", "unknown-skill", ", ,"])
def test_operator_allowlist_blocks_invocation_before_subprocess(monkeypatch, restriction):
    monkeypatch.setenv("CLOUD_SECURITY_MCP_ALLOWED_SKILLS", restriction)
    client = LIB.SkillsClient(allowed_skills=("ingest-cloudtrail-ocsf",))

    def unexpected_execution(*args, **kwargs):
        pytest.fail("denied skill reached subprocess execution")

    monkeypatch.setattr(LIB, "run_bytes", unexpected_execution)
    assert client.list_skills() == []
    with pytest.raises(LIB.SkillNotAllowed):
        client.invoke("ingest-cloudtrail-ocsf", stdin=b"")


def test_operator_and_client_allowlists_intersect(monkeypatch):
    monkeypatch.setenv(
        "CLOUD_SECURITY_MCP_ALLOWED_SKILLS",
        " ingest-cloudtrail-ocsf, detect-okta-mfa-fatigue, ingest-cloudtrail-ocsf ",
    )
    client = LIB.SkillsClient(allowed_skills=("ingest-cloudtrail-ocsf", "convert-ocsf-to-sarif"))
    assert client.list_skills() == ["ingest-cloudtrail-ocsf"]


def test_operator_allowlist_applies_without_constructor_restriction(monkeypatch):
    monkeypatch.setenv("CLOUD_SECURITY_MCP_ALLOWED_SKILLS", "ingest-cloudtrail-ocsf")
    client = LIB.SkillsClient()
    assert client.list_skills() == ["ingest-cloudtrail-ocsf"]
    assert client.invoke("ingest-cloudtrail-ocsf", stdin=b"").ok


def test_operator_restriction_is_rechecked_on_existing_clients(monkeypatch):
    monkeypatch.delenv("CLOUD_SECURITY_MCP_ALLOWED_SKILLS", raising=False)
    client = LIB.SkillsClient(allowed_skills=("ingest-cloudtrail-ocsf",))
    assert client.list_skills() == ["ingest-cloudtrail-ocsf"]
    monkeypatch.setenv("CLOUD_SECURITY_MCP_ALLOWED_SKILLS", "detect-okta-mfa-fatigue")
    assert client.list_skills() == []
    with pytest.raises(LIB.SkillNotAllowed):
        client.invoke("ingest-cloudtrail-ocsf", stdin=b"")


@pytest.mark.parametrize("restriction", ["", "   "])
def test_blank_operator_restriction_preserves_constructor_allowlist(monkeypatch, restriction):
    monkeypatch.setenv("CLOUD_SECURITY_MCP_ALLOWED_SKILLS", restriction)
    client = LIB.SkillsClient(allowed_skills=("ingest-cloudtrail-ocsf",))
    assert client.list_skills() == ["ingest-cloudtrail-ocsf"]


@pytest.mark.parametrize("stream", ["stdout", "stderr"])
def test_library_bounds_real_child_output_and_recovers(monkeypatch, stream):
    client = LIB.SkillsClient(allowed_skills=("ingest-cloudtrail-ocsf",), max_output_bytes=1024)
    original = LIB.build_command
    monkeypatch.setattr(
        LIB,
        "build_command",
        lambda *a: [sys.executable, "-c", f"import sys; sys.{stream}.buffer.write(b'x' * 2048)"],
    )
    result = client.invoke("ingest-cloudtrail-ocsf", stdin=b"")
    assert result.exit_code == 1
    assert result.stdout == b""
    assert b"output capture limit" in result.stderr
    assert b"xxxx" not in result.stderr
    monkeypatch.setattr(LIB, "build_command", original)
    recovered = client.invoke("ingest-cloudtrail-ocsf", stdin=b"")
    assert recovered.ok and recovered.stdout == b""


@pytest.mark.parametrize("cap", [0, -1, True, "1024"])
def test_library_rejects_invalid_output_budget(cap):
    with pytest.raises(ValueError, match="max_output_bytes"):
        LIB.SkillsClient(max_output_bytes=cap)
