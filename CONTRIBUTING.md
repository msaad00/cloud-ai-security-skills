# Contributing

Contributions are welcome. This repo follows a skills-based structure — each security automation is a self-contained skill under `skills/`.

## Adding a new skill

1. Create a directory under the layered skill tree that matches the work:
   - `skills/ingestion/<skill-name>/`
   - `skills/discovery/<skill-name>/`
   - `skills/detection/<skill-name>/`
   - `skills/evaluation/<skill-name>/`
   - `skills/view/<skill-name>/`
   - `skills/remediation/<skill-name>/`
2. Add a `SKILL.md` with the required frontmatter:

```yaml
---
name: your-skill-name
description: >-
  One-paragraph description of what this skill does and when to use it.
license: Apache-2.0
compatibility: >-
  Runtime requirements (Python version, cloud SDKs, permissions needed).
metadata:
  author: your-github-handle
  version: 0.1.0
  frameworks:
    - Framework names this skill maps to
  cloud: aws | gcp | azure | multi
---
```

3. Put source code in `src/` within your skill directory
4. Put infrastructure-as-code in `infra/` only when the skill needs it
5. Put tests in `tests/` — every skill should have tests
6. Add a `REFERENCES.md` that links only to the official docs, schemas, APIs, or benchmark sources the skill depends on
7. Make sure `SKILL.md` explicitly includes both `Use when...` and `Do NOT use...`
8. Document whether the skill is read-only, dry-run capable, HITL-gated, or side-effectful
9. Document accepted input modes (`raw`, `canonical`, `ocsf`) and supported output modes (`native`, `ocsf`, `bridge`) when they apply
10. Document whether the mapping is lossless or lossy, and which source-native identifiers must survive normalization
11. Add tests for malformed input, provider quirks, and any deprecated API shape you are intentionally supporting during migration
12. Regenerate `docs/SKILL_INDEX.md` (the CI `validate-docs` gate will fail if it drifts), update `docs/framework-coverage.json` with your skill's framework and provider tags, and bump counts in `skills/README.md`
13. Add or update the skill entry in `docs/framework-coverage.json` when the change affects framework, provider, or asset coverage

## Code standards

- Python 3.11+ with type hints
- Typing bar: `skills/detection/*/src`, `skills/remediation/*/src`, and
  `skills/_shared/` are strict-typed. New skills in those layers are picked up
  automatically and must pass `make typecheck` (runs `scripts/run_mypy.sh` in a
  dev-group-only env, same as CI) under
  `--disallow-untyped-defs --disallow-incomplete-defs --warn-return-any`
  (plus `--disallow-any-generics` for detection and `skills/_shared/`). Missing
  imports are errors: if a new optional third-party SDK has no stubs, add it to
  the scoped `[[tool.mypy.overrides]]` list in `pyproject.toml` rather than
  ignoring imports globally. Add real annotations and narrow `Any`/`Optional` at the
  boundary; use `typing.cast` only for genuinely untyped third-party SDK returns
  (boto3/azure/google/kubernetes). Blanket `# type: ignore` is not accepted — a
  `# type: ignore[code]` is allowed only with a specific error code and a
  one-line justification for a real third-party-stub gap.
- No hardcoded credentials — use environment variables or AWS Secrets Manager
- Least-privilege IAM — document every permission your skill needs
- Tests use `pytest` with `moto` for AWS mocking
- Map to compliance frameworks where applicable (CIS, MITRE, NIST, OWASP)
- Prefer only official vendor docs, schemas, and APIs in `REFERENCES.md`
- Put structured results on `stdout`, debug/warning detail on `stderr`, and fail closed on invalid input
- Follow [`docs/SKILL_CONTRACT.md`](docs/SKILL_CONTRACT.md) for the minimum shipped-skill bar
- Keep framework claims measurable and machine-readable via [`docs/COVERAGE_MODEL.md`](docs/COVERAGE_MODEL.md) and [`docs/framework-coverage.json`](docs/framework-coverage.json)
- Design for all execution modes up front: CLI, CI, MCP, and persistent/serverless wrappers should not require different skill code
- If the skill can write state, require dry-run-first behavior and document the approval/audit model
- Use the repo schema-mode contract in [`docs/NATIVE_VS_OCSF.md`](docs/NATIVE_VS_OCSF.md) and keep state/history semantics aligned with [`docs/STATE_AND_TIMELINE_MODEL.md`](docs/STATE_AND_TIMELINE_MODEL.md)

## Pull request process

1. Fork the repo and create a feature branch
2. Add or modify skills following the structure above
3. Install the locked toolchain once: `uv sync --all-groups` (CI installs from the same `uv.lock` with `uv sync --frozen`)
4. Run the full local gate: `make check` runs lint (`make lint`: ruff check + format check), type checking (`make typecheck`: `scripts/run_mypy.sh`, the same command CI's `type-check` job runs; the detection and remediation layers and `skills/_shared/` are strict-typed — see Code standards), the shared validators (`make validate`), and the test suites over the same paths CI runs (`make test`). While iterating on one skill, `uv run pytest skills/<layer>/your-skill/tests/ -v` is the fast loop
5. Shared validators: `make validate` runs the same validator set CI enforces (contract, integrity, runtime, structure, presets, dependency consistency, framework coverage, OCSF metadata, counts, deny-list parity, provenance, trust frontmatter, safe-skill bar, golden OCSF, and docs sync). If `validate_skill_structure.py` flags an empty subtree under `skills/detection-engineering/` (or anywhere else), it usually means stale `__pycache__` from an earlier on-disk layout — run `git clean -fdX skills/detection-engineering/` to drop ignored files only, then re-run the validator.
6. Open a PR against `main` with a clear description. CI picks up new skills automatically: test lanes are whole layer directories (`skills/<layer>/`), so there is no per-skill registration in `ci.yml`; a new layer or test root must be added to a lane in `.github/actions/test-lane/action.yml` or `test-ai-infra` fails its partition check. PRs that change only Markdown outside the code trees (or `docs/images/`) skip the heavy lanes. See [`docs/CI_WORKFLOW.md`](docs/CI_WORKFLOW.md)
7. If the PR is intended for a release cut, follow [`docs/RELEASE_CHECKLIST.md`](docs/RELEASE_CHECKLIST.md) before tagging

## Security

If you find a security vulnerability, do NOT open a public issue. See [SECURITY.md](SECURITY.md) for responsible disclosure instructions.

### Label-controlled auto-merge

The Auto Merge workflow uses `pull_request`, runs only for same-repository PRs,
and does not check out the PR or run repository scripts. A non-draft PR must have the
`automerge` label before it enables GitHub's native auto-merge. Forks are
excluded before a job with write permissions can start. The merge request is
bound to the current API head SHA to reject a concurrent head update.
Repository branch protection and required checks still apply. Adding this
workflow does not label or merge any PR automatically.
