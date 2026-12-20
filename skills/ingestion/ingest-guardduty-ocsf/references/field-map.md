# ingest-guardduty-ocsf OCSF field map

Full GuardDuty-finding → OCSF-field mapping for `ingest-guardduty-ocsf`. Pulled out of `SKILL.md` to keep that file under the progressive-disclosure target ([#247](https://github.com/koda-ai-studio/cloud-ai-security-skills/issues/247)).

## Native output format

`--output-format native` returns one JSON object per GuardDuty finding with:

- `schema_mode: "native"`
- `canonical_schema_version`
- `record_type: "detection_finding"`
- `event_uid` and `finding_uid`
- `provider`, `account_uid`, `region`
- `time_ms`
- `severity_id`, `severity`, `status_id`, `status`
- `title`, `description`, `finding_types`
- `attacks`, `resources`, `cloud`, `source`, and `evidence`

The native shape keeps the same normalized semantics as the OCSF projection,
but omits `class_uid`, `category_uid`, `type_uid`, and `metadata.product`.

## GuardDuty Type → MITRE ATT&CK mapping

GuardDuty finding types follow the format:

```
<ThreatPurpose>:<ResourceTypeAffected>/<ThreatFamily>.<DetectionMechanism>[!Artifact]
```

The skill extracts the `ThreatPurpose` prefix and the `ThreatFamily` segment and looks them up in two deterministic tables:

| `ThreatPurpose` | MITRE tactic |
|---|---|
| `Backdoor` | TA0011 Command and Control |
| `CredentialAccess` | TA0006 Credential Access |
| `CryptoCurrency` | TA0040 Impact |
| `DefenseEvasion` / `Stealth` | TA0005 Defense Evasion |
| `Discovery` | TA0007 Discovery |
| `Execution` | TA0002 Execution |
| `Exfiltration` | TA0010 Exfiltration |
| `Impact` | TA0040 Impact |
| `InitialAccess` | TA0001 Initial Access |
| `Persistence` | TA0003 Persistence |
| `Policy` | TA0005 Defense Evasion |
| `PrivilegeEscalation` | TA0004 Privilege Escalation |
| `Recon` | TA0043 Reconnaissance |
| `Trojan` | TA0002 Execution |
| `UnauthorizedAccess` | TA0001 Initial Access |

Exact matches use the curated technique table, with ATT&CK v20.1 tactics
validated against the pinned catalog. Vendor threat-purpose names are not
assumed to be MITRE tactic relationships: instance credentials and brute force
map to Credential Access; cloud object reads map to Collection; discovery
maps to Discovery; denial of service maps to Impact; cloud-log impairment maps
to T1685.002 / TA0112. Source finding types remain available in the output.

S3 public-access policy changes do not claim the compute-infrastructure
technique T1578; they retain only the recognized purpose tactic.

Unknown exact types keep a recognized tactic without an empty technique UID.
Unknown purposes have no MITRE annotation. These are normalization mappings,
not a new detection or proof of the attack mechanism.

## Severity mapping

GuardDuty severity is a float on a 1.0–8.9 scale. The skill maps it to `severity_id`:

| GuardDuty severity | OCSF `severity_id` | Label |
|---:|---:|---|
| 0.0 – 1.9 | 1 | Informational |
| 2.0 – 3.9 | 2 | Low |
| 4.0 – 5.9 | 3 | Medium |
| 6.0 – 7.9 | 4 | High |
| 8.0 – 8.9 | 5 | Critical |

The raw float is also preserved as an observable (`gd.severity`) so rules don't lose precision.

## Deterministic finding UID

`finding_info.uid` is `det-gd-v2-<32 hex>`, derived from SHA-256 of the
JSON tuple `[account, region, GuardDuty Id]`. This replaces the 32-bit legacy
ID, which could collide at ordinary batch volumes. The source ID remains in
`evidence.raw_events[].uid`. Migrate dedupe/suppression/join keys before replay;
use source ID plus account and region to reconcile historical findings.

## What's NOT mapped (yet)

GuardDuty findings carry rich context that OCSF has field homes for; the first version focuses on fields any downstream converter or evaluator needs:

- `finding_info.uid`, `title`, `desc`, `types`
- `finding_info.attacks[]` (tactic + technique + sub_technique when known)
- `finding_info.first_seen_time` / `last_seen_time` (from `Service.EventFirstSeen/LastSeen`)
- `severity_id` (from the 1.0–8.9 scale)
- `cloud.account.uid` / `cloud.region` (from `AccountId` / `Region`)
- `resources[]` (from `Resource.ResourceType` plus the type-specific sub-object)
- A curated `observables[]` list (resource id, resource type, GuardDuty type, severity float)
- `evidence.raw_events[]` with the GuardDuty finding Id + ARN (pointer, not body)

Fields **explicitly out of scope** for v0.1: the full `Service.Action` sub-tree (varies by finding type), `Resource` sub-objects beyond the type tag, NetworkConnectionAction bytes/ports (add when a detector needs them).

Provider IDs must be nonblank printable strings of at most 4,096 characters;
malformed identities are rejected without echoing their contents.
