# Pinned MITRE taxonomy evidence

The compact catalogs contain IDs, names, tactic relationships, parent links and
retirement flags from official MITRE data. `sources.lock.json` records immutable
upstream commits, source SHA-256 digests and generated-catalog SHA-256 digests.
The upstream license notices are included beside the derived catalogs.

| Baseline | Purpose |
| --- | --- |
| ATT&CK Enterprise 14.1 | Compatibility baseline for existing `v14` detector output |
| ATT&CK Enterprise 20.1 | Baseline for five migrated detectors, GuardDuty normalization and retirement checks |
| ATLAS 2026.11 | Explicit baseline for the 13 ATLAS-tagged detectors |

CI runs `python scripts/validate_mitre_mappings.py` offline. It rejects unknown
or retired IDs in the declared or current pinned baseline, incorrect statically declared names,
and statically resolved technique/tactic mismatches, including nested OCSF relationships.
It also checks emitted golden mappings against their declared baseline. It scans literal IDs in
detector `src/*.py` and `src/*.json`; it cannot prove semantic appropriateness,
interpret every computed mapping, or establish attack coverage or effectiveness.
Names may use either the canonical subtechnique name or `Parent: Subtechnique`.

Reproduce the compact files from checksum-verified upstream inputs:

```bash
uv run python scripts/build_mitre_catalogs.py --source-dir /tmp/mitre-sources --download
uv run python scripts/validate_mitre_mappings.py
```

Omit `--download` to rebuild offline from previously downloaded source files.
Updating a baseline requires reviewing the upstream release, changing the lock
and catalog together, reviewing names/tactics/retirements, and updating tests.
Runtime detectors do not fetch framework data or phone home.

## Retired mappings migrated

The four cloud logging detectors (`detect-aws-cloudtrail-event-selector-tampering`,
`detect-azure-activity-logs-disabled`, `detect-cloudtrail-disabled`, and
`detect-gcp-audit-logs-disabled`) now emit v20.1 / T1685.002 (Disable or Modify
Cloud Log). `detect-snowflake-network-policy-disable` emits v20.1 / T1686.001
(Cloud Firewall). All five use TA0112 (Defense Impairment).

This replaces their former T1562.001 / T1562.007 and TA0005 mappings. Update
SIEM technique/tactic filters; detection predicates and finding identities are
unchanged. Historical findings retain their original version. Other detectors
still declare their 14.1-compatible baseline; the per-skill registry separates
the two versions. This is not a full ATT&CK v20.1 migration.

CI now fails on any ID retired in the current pinned catalog even when valid
in a declared legacy baseline, preventing these five regressions from returning.
GuardDuty normalization also uses v20.1 and corrects vendor-purpose/technique
relationships; Security Hub tactic and technique annotations remain separate
unless the source establishes a relationship. There are currently zero retirement notices. Framework skill counts measure
tagged bundles, not the percentage of MITRE techniques detected.

## Corrected mappings

System-prompt extraction now uses AML.T0069.002 / Discovery; the old IDs referred
to Search Application Repositories and Physical Environment Access. Databricks
model artifact collection uses AML.T0035 / Collection. Cluster init-script
persistence uses T1037. Other changes correct official names and tactic
relationships without changing matching predicates. OAuth grant findings tag
potential application-token use; the grant alone does not prove lateral movement.

See [detection-quality evidence](../../../docs/DETECTION_QUALITY.md) for the
separate synthetic scoring corpus and its limits.
