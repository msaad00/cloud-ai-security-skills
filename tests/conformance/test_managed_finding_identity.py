"""Managed-finding dedupe must not collapse distinct provider identities."""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
CASES = [
    ("guardduty", "ingest-guardduty-ocsf", "Id", "convert_finding"),
    ("security_hub", "ingest-security-hub-ocsf", "Id", "convert_finding"),
    ("gcp_scc", "ingest-gcp-scc-ocsf", "name", "convert_finding"),
    ("azure_defender", "ingest-azure-defender-for-cloud-ocsf", "id", "convert_alert"),
]


@pytest.mark.parametrize("fixture,skill,key,converter", CASES)
def test_legacy_collision_pair_stays_distinct_and_replay_stable(fixture, skill, key, converter):
    spec = importlib.util.spec_from_file_location(
        f"identity_{fixture}", ROOT / "skills/ingestion" / skill / "src/ingest.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    raw = json.loads(
        (ROOT / "skills/detection-engineering/golden" / f"{fixture}_raw_sample.json").read_text()
    )
    raw = raw.get("Findings", raw.get("value", [raw.get("finding")]))[0]
    for invalid in (["private-identity"], {"private": "identity"}, "private\nidentity"):
        malformed = copy.deepcopy(raw)
        malformed[key] = invalid
        with pytest.raises(ValueError, match="source identity") as error:
            getattr(module, converter)(malformed)
        assert "private" not in str(error.value)
    ids = ["finding-31800", "finding-66225"]
    assert (
        hashlib.sha256(ids[0].encode()).hexdigest()[:8]
        == hashlib.sha256(ids[1].encode()).hexdigest()[:8]
    )
    uids = []
    for source_id in ids:
        event = copy.deepcopy(raw)
        event[key] = source_id
        output = getattr(module, converter)(event)
        uid = output["finding_info"]["uid"]
        assert "-v2-" in uid and len(uid.rsplit("-", 1)[1]) == 32
        assert getattr(module, converter)(event)["finding_info"]["uid"] == uid
        uids.append(uid)
    assert len(set(uids)) == 2
    if fixture in {"guardduty", "security_hub"}:
        event = copy.deepcopy(raw)
        field = "AccountId" if fixture == "guardduty" else "AwsAccountId"
        event[field] = "999900001111"
        assert (
            getattr(module, converter)(event)["finding_info"]["uid"]
            != getattr(module, converter)(raw)["finding_info"]["uid"]
        )
