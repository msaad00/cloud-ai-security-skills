"""The scanner map describes data flows, not permission to execute them."""

from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
KEYS = {
    "read_findings",
    "read_inventory",
    "read_audit_log",
    "write_findings",
    "outbound_http",
    "shell_exec",
}
REPO = "https://github.com/koda-ai-studio/cloud-ai-security-skills"


@pytest.mark.parametrize(
    "path", sorted((ROOT / "skills").glob("*/*/SKILL.md")), ids=lambda p: p.parent.name
)
def test_skill_boundary(path):
    meta = yaml.safe_load(path.read_text().split("---", 2)[1])
    category, name = path.parent.parts[-2:]
    assert meta["metadata"]["homepage"] == REPO
    assert meta["metadata"]["source"] == f"{REPO}/tree/main/skills/{category}/{name}"
    caps = meta["capabilities"]
    assert set(caps) == KEYS and all(type(v) is bool for v in caps.values())
    assert caps["shell_exec"] is False
    live = (
        category in {"output", "remediation"}
        or name.startswith(("source-", "cspm-"))
        or name in {"discover-environment", "iam-departures-reconciler"}
    )
    assert caps["outbound_http"] is live
    if meta.get("network_egress"):
        assert caps["outbound_http"]
    if category == "detection":
        assert caps["read_audit_log"] and caps["write_findings"]
    if category in {"evaluation", "discovery"}:
        assert caps["read_inventory"]
    if category in {"view", "output"} or name.startswith("remediate-"):
        assert caps["read_findings"]
    if category in {"remediation", "view", "discovery"}:
        assert not caps["write_findings"]
    if (path.parent / "infra/terraform").is_dir():
        assert "terraform" in meta["metadata"]["optional_bins"]
    if name == "ingest-k8s-audit-ocsf":
        assert "kubectl" in meta["metadata"]["optional_bins"]
