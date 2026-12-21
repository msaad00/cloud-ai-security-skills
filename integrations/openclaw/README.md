# Local security triage

Use Python 3.11+ on macOS or Linux. Verify the [v0.18.1 release](../../docs/INSTALL.md)
before use. Each optional instruction folder here is MIT-0. The separately installed
engine and its source remain Apache-2.0. The three wrappers use existing rules
and add no credentials, cloud calls or remediation capabilities.

From the verified project root, make the absolute path available to the agent
runtime and test a synthetic case.

```sh
export KODA_SKILLS_ROOT="$PWD"
python3 -I "$KODA_SKILLS_ROOT/scripts/local_triage.py" tool-drift --demo
```

Copy only the desired directory into the agent's skills folder. For OpenClaw
use the workspace's `skills/` directory and check `openclaw skills list`.
For Claude Code use `.claude/skills/` and for Codex use `.agents/skills/`.
Review the instructions before enabling any skill. Restart the session after
setting the environment. The OpenClaw metadata gate is client-specific.

| Directory | Rule argument | Synthetic events | Expected matches |
| --- | --- | ---: | ---: |
| koda-tool-drift | tool-drift | 7 | 1 |
| koda-prompt-injection | prompt-injection | 2 | 1 |
| koda-access-key | access-key | 4 | 1 |

Run real data yourself in a private terminal. Omit `--demo` and pipe a local
export into stdin. Keep raw files outside the agent workspace. Share only the
summary. A zero count covers normalized events only. An ingester may skip
unsupported rows. An error or a truncated batch cannot establish a clean result.
Use the underlying CLI for detailed evidence. No live agent, cloud or detection
accuracy claim follows from fixture replay.
