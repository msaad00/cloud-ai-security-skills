# Investigating ARTEX-like cloud activity

This is a defensive investigation and response runbook for existing skills.
There is no ARTEX fingerprint detector or captured ARTEX telemetry in this repo.
A matching API sequence cannot establish the attacking tool, actor or intent.
An authorized pentest and an intrusion may produce the same cloud events.

The [FBI's 13 November 2026 ARTEX advisory](https://www.ic3.gov/CSA/2026/261113.Pdf)
describes an open-source autonomous penetration-testing framework and reports
cloud permission discovery, additional application credentials and privilege
escalation among observed behaviors. The routes below are our narrow mapping to
shipped rules, not a claim that the repo covers every advisory technique.
ATT&CK describes adversary techniques; ATLAS describes threats involving AI.
Neither taxonomy turns a generic behavior match into ARTEX attribution.

## Route the evidence

| Observed behavior | Normalize and detect | What the rule cannot establish |
| --- | --- | --- |
| Rapid successful AWS discovery calls | [CloudTrail ingest](../skills/ingestion/ingest-cloudtrail-ocsf/SKILL.md) → [AWS enumeration burst](../skills/detection/detect-aws-enumeration-burst/SKILL.md) | Covers a curated API list, six events / five distinct calls / five minutes per account-region-principal; not every permission probe or failed DryRun call |
| Entra application / service-principal credential addition | [Entra audit ingest](../skills/ingestion/ingest-entra-directory-audit-ocsf/SKILL.md) → [credential addition](../skills/detection/detect-entra-credential-addition/SKILL.md) | Does not distinguish malicious persistence from approved rotation; does not supply an offending credential keyId |
| Entra service-principal app-role assignment | Same Entra ingester → [app-role escalation](../skills/detection/detect-entra-role-grant-escalation/SKILL.md) | Does not cover every directory role, Azure subscription role or Conditional Access change |
| AWS IAM access-key creation | CloudTrail ingest → [access-key creation](../skills/detection/detect-aws-access-key-creation/SKILL.md) | Flags successful creation, including legitimate administration; not proof that the key was used |
| Tool drift or injection in an instrumented MCP proxy | [MCP proxy ingest](../skills/ingestion/ingest-mcp-proxy-ocsf/SKILL.md) → [tool drift](../skills/detection/detect-mcp-tool-drift/SKILL.md) / [prompt injection](../skills/detection/detect-prompt-injection-mcp-proxy/SKILL.md) | Requires proxy telemetry; does not recognize an arbitrary red-team framework or prove successful exploitation |

Raw logs must first pass through the matching ingester. Preserve tenant,
account, region, actor, session, target and source event identifiers. A rule
without the necessary telemetry is **not evaluated**, not a negative result.
Do not infer network exfiltration or endpoint compromise from control-plane
enumeration alone. Endpoint execution, web exploitation and data-plane transfer
need their own evidence sources and response procedures.

## Investigate without changing cloud state

1. Open a case with the detection UID, source event UIDs, UTC window, tenant /
   account scope, log source and collection time. Preserve immutable raw
   evidence and checksums in the customer's approved case store; redact secrets
   from analyst exports and never paste credentials into agent prompts.
2. Check the authorized exercise register, approved change/rotation tickets,
   named operator, target scope and time window. Do not globally suppress a rule
   merely because the team uses a red-team tool. Escalate activity outside the
   approved scope.
3. Reproduce the finding from a bounded log slice. Keep the original ordering
   and adjacent time window for burst rules. Record the repo revision, command,
   input hash, output hash and any normalization errors or missing sources.
4. Correlate the actor/session with sign-in context, target ownership, prior
   permissions, subsequent credential use and role changes. Build a timeline
   across sources only when identity links are evidenced; similar names are
   not sufficient. Record confirmed facts separately from hypotheses.
5. Classify the result as authorized activity, suspicious activity requiring
   investigation, confirmed unauthorized action, or insufficient evidence.
   Record the reason and the next evidence request. A single detector match
   is not a severity or attribution verdict.

## Plan response and verify closure

For the two supported Entra finding types,
[`remediate-entra-credential-revoke`](../skills/remediation/remediate-entra-credential-revoke/SKILL.md)
plans disabling the targeted service principal and obtaining a credential/grant
triage inventory. Despite its name, it does **not** automatically select and
revoke the offending keyId. Review service impact, protected principals,
explicit tenant binding and selective revocation with the incident owner.
Application-target handling must follow the exact worker contract; never guess
an object mapping from display name alone.

For supported MCP findings,
[`remediate-mcp-tool-quarantine`](../skills/remediation/remediate-mcp-tool-quarantine/SKILL.md)
plans an operator-side tool quarantine. It requires two distinct approvers for
apply and does not kill calls already in flight. Other findings need a compatible
response skill or the customer's documented manual incident process; a broad
"ARTEX response" must not disable unrelated identities or tools.

Always inspect a dry-run plan first. Apply only with the per-skill approval,
incident/maintenance window, allowed target and audit configuration. MCP and
`SkillsClient` keep write-capable calls in safe mode; approval metadata does not
enable apply through those wrappers. Use the skill's authorized CLI/provider
workflow for a separately approved action.

Retain the required audit pointers, then schedule supported `--reverify` checks.
`VERIFIED` confirms expected state at check time; `DRIFT` reopens the issue;
`UNREACHABLE` leaves the outcome unknown. A missing required audit row after an
apparently successful change is a failure to investigate. See
[HITL_POLICY.md](HITL_POLICY.md) and
[REMEDIATION_VERIFICATION.md](REMEDIATION_VERIFICATION.md).

## Evidence and acceptance

Use the [labelled corpus](../skills/detection-engineering/scoring/corpus.yaml)
and each detector's tests to inspect exactly which synthetic behaviors are
covered. They are rule regressions, not an ARTEX emulation, live attack replay
or operational accuracy study. Follow [ADOPTION_PILOT.md](ADOPTION_PILOT.md) for
independently labelled customer evidence and false-positive review.

A completed case records source provenance, authorization context, reproduced
findings, observed impact, response approval (if any), audit references,
verification time/status and remaining telemetry gaps. Keep the case open when
required evidence or verification is missing.
