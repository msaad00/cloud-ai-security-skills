# Pinned MITRE taxonomy evidence

The compact catalogs contain IDs, names, tactic relationships, parent links and
retirement flags from official MITRE data. `sources.lock.json` records immutable
upstream commits, source SHA-256 digests and generated-catalog SHA-256 digests.
The upstream license notices are included beside the derived catalogs.

| Baseline | Purpose |
| --- | --- |
| ATT&CK Enterprise 14.1 | Compatibility baseline for existing `v14` detector output |
| ATT&CK Enterprise 20.1 | Current pinned migration reference; not a claim that every detector has migrated |
| ATLAS 2026.11 | Explicit baseline for the 13 ATLAS-tagged detectors |

CI runs `python scripts/validate_mitre_mappings.py` offline. It rejects unknown
or retired IDs in the declared baseline, incorrect statically declared names,
and statically resolved technique/tactic mismatches. It scans literal IDs in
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

## Explicit migration backlog

The validator reports five legacy mappings valid in 14.1 but retired in 20.1:

- `detect-aws-cloudtrail-event-selector-tampering`, `detect-azure-activity-logs-disabled`,
  `detect-cloudtrail-disabled`, and `detect-gcp-audit-logs-disabled` use T1562.001;
  upstream replacement: T1685 (Disable or Modify Tools).
- `detect-snowflake-network-policy-disable` uses T1562.007;
  upstream replacement: T1686.001 (Cloud Firewall).

These are migration notices, not silent substitutions. ATT&CK 20.1 also changes
tactic organization, so migration needs an explicit output-contract review.
The existing `v14` wire value remains compatible; the registry now records the
exact 14.1 validation baseline. Framework skill counts measure tagged bundles,
not the percentage of MITRE techniques detected.

## Corrected mappings

System-prompt extraction now uses AML.T0069.002 / Discovery; the old IDs referred
to Search Application Repositories and Physical Environment Access. Databricks
model artifact collection uses AML.T0035 / Collection. Cluster init-script
persistence uses T1037. Other changes correct official names and tactic
relationships without changing matching predicates. OAuth grant findings tag
potential application-token use; the grant alone does not prove lateral movement.

See [detection-quality evidence](../../../docs/DETECTION_QUALITY.md) for the
separate synthetic scoring corpus and its limits.
