"""Taxonomy identity checks must fail independently of detector happy paths."""

from __future__ import annotations

import json
import shutil

import pytest

from scripts.build_mitre_catalogs import compact
from scripts.validate_mitre_mappings import DATA, check_source, load_catalogs


@pytest.fixture(scope="module")
def catalogs():
    return load_catalogs()


@pytest.mark.parametrize(
    "source,fragment",
    [
        ('MITRE_TECHNIQUE_UID = "T9999"', "unknown ID"),
        ('MITRE_TECHNIQUE_UID = "T1078"\nMITRE_TECHNIQUE_NAME = "Brute Force"', "name"),
        (
            'MITRE_TECHNIQUE_UID = "T1078"\nMITRE_TECHNIQUE_NAME = "Valid Accounts"\nMITRE_TACTIC_UID = "TA0006"',
            "tactic",
        ),
        ('ATLAS_TECHNIQUE_UID = "AML.T0051"', "ATLAS_VERSION"),
        ('MITRE_VERSION = "v99"', "unsupported ATT&CK"),
        ('MITRE_VERSION = "v20.1"\nMITRE_TECHNIQUE_UID = "T1562.001"', "retired ID"),
    ],
)
def test_invalid_mapping_fails(source, fragment, catalogs):
    errors, _ = check_source(source, catalogs)
    assert any(fragment in error for error in errors)


def test_valid_atlas_subtechnique_and_tactic(catalogs):
    errors, _ = check_source(
        """ATLAS_VERSION = "2026.11"
ATLAS_TECHNIQUE_UID = "AML.T0069.002"
ATLAS_TECHNIQUE_NAME = "System Prompt"
ATLAS_TACTIC_UID = "AML.TA0008"
ATLAS_TACTIC_NAME = "Discovery"
""",
        catalogs,
    )
    assert errors == []


def test_legacy_compatibility_does_not_hide_current_retirement(catalogs):
    errors, drift = check_source(
        'MITRE_VERSION = "v14"\nMITRE_TECHNIQUE_UID = "T1562.001"', catalogs
    )
    assert errors == []
    assert len(drift) == 1 and "T1685" in drift[0]


def test_catalog_tamper_is_rejected(tmp_path):
    shutil.copytree(DATA, tmp_path / "data")
    lock = json.loads((tmp_path / "data/sources.lock.json").read_text())
    path = tmp_path / "data" / lock["sources"][0]["catalog_file"]
    path.write_text("{}")
    with pytest.raises(ValueError, match="checksum"):
        load_catalogs(tmp_path / "data")


def test_atlas_relationship_compaction():
    source = b"""tactics:
  AML.TA0008: {name: Discovery}
techniques:
  AML.T0069: {name: Discover LLM System Information}
  AML.T0069.002: {name: System Prompt}
relationships:
  AML.T0069.002:
    achieves: [{target: AML.TA0008}]
    specializes: [{target: AML.T0069}]
"""
    records = compact(source, "atlas")["records"]
    assert records["AML.T0069.002"]["parent"] == "AML.T0069"
    assert records["AML.T0069.002"]["tactics"] == ["AML.TA0008"]


def test_unknown_source_format_is_rejected():
    with pytest.raises(ValueError):
        compact(b"{}", "other")


def test_ci_rejects_reintroduced_legacy_retirement(tmp_path, monkeypatch):
    import scripts.validate_mitre_mappings as validator

    path = tmp_path / "skills/detection/regression/src"
    path.mkdir(parents=True)
    (path / "detect.py").write_text('MITRE_VERSION = "v14"\nMITRE_TECHNIQUE_UID = "T1562.001"')
    monkeypatch.setattr(validator, "ROOT", tmp_path)
    assert validator.main() == 1


@pytest.mark.parametrize(
    "source",
    [
        'MITRE_TECHNIQUE_UID="T1078"\nMITRE_TACTIC_UID="TA0006"',
        'mapping={"technique_uid":"T1078", "tactic_uid":"TA0006"}',
    ],
)
def test_missing_name_does_not_bypass_tactic_validation(source, catalogs):
    errors, _ = check_source(source, catalogs)
    assert any("tactic" in e for e in errors)


@pytest.mark.parametrize(
    "mapping,fragment",
    [
        ({"technique_uid": "TA0006"}, "kind"),
        ({"tactic_uid": "T1078"}, "kind"),
        ({"technique_uid": "T1078", "sub_technique_uid": "T1098.001"}, "parent"),
        ({"sub_technique_uid": "T1078"}, "sub-technique"),
    ],
)
def test_mapping_roles_and_parent_must_match_catalog(mapping, fragment, catalogs):
    errors, _ = check_source(f"mapping = {mapping!r}", catalogs)
    assert any(fragment in e for e in errors)


def test_name_optional_valid_mapping_passes(catalogs):
    errors, _ = check_source(
        'mapping={"technique_uid":"T1078", "sub_technique_uid":"T1078.004", "tactic_uid":"TA0001"}',
        catalogs,
    )
    assert errors == []


@pytest.mark.parametrize(
    "mapping,fragment",
    [
        ({"technique": {"uid": "T1078"}, "tactic": {"uid": "TA0006"}}, "tactic"),
        ({"technique": {"uid": "TA0006"}}, "kind"),
        ({"technique": {"uid": "T1078"}, "sub_technique": {"uid": "T1098.001"}}, "parent"),
        ({"technique": {"uid": "T1078"}, "sub_technique": {"uid": "T1078"}}, "sub-technique"),
    ],
)
def test_nested_ocsf_relationships_are_checked(mapping, fragment, catalogs):
    errors, _ = check_source(f"mapping = {mapping!r}", catalogs)
    assert any(fragment in error for error in errors)


def test_emitted_golden_mapping_is_checked_with_its_version(tmp_path, monkeypatch):
    import scripts.validate_mitre_mappings as validator

    golden = tmp_path / "skills/detection-engineering/golden"
    golden.mkdir(parents=True)
    event = {
        "class_uid": 2004,
        "finding_info": {
            "attacks": [
                {
                    "version": "v20.1",
                    "technique": {"uid": "T1562.008"},
                }
            ]
        },
    }
    path = golden / "regression.ocsf.jsonl"
    path.write_text(json.dumps(event))
    monkeypatch.setattr(validator, "ROOT", tmp_path)
    assert validator.main() == 1
    event["finding_info"]["attacks"][0]["technique"]["uid"] = "T1685.002"
    path.write_text(json.dumps(event))
    assert validator.main() == 0
