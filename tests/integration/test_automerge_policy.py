"""Exercise merge authorization with a local gh stub; never call GitHub."""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = yaml.load((ROOT / ".github/workflows/automerge.yml").read_text(), Loader=yaml.BaseLoader)  # nosec B506
JOB = WORKFLOW["jobs"]["enable-automerge"]


def test_event_and_permissions_exclude_privileged_fork_trigger():
    assert set(WORKFLOW["on"]) == {"pull_request"}
    assert WORKFLOW["permissions"] == {"contents": "read"}
    assert "github.event.pull_request.head.repo.full_name == github.repository" in JOB["if"]
    assert all("uses" not in step for step in JOB["steps"])


@pytest.mark.parametrize(
    "draft,repo,label,sha,merged,rc",
    [
        (False, "owner/repo", "automerge", "a" * 40, True, 0),
        (True, "owner/repo", "automerge", "a" * 40, False, 0),
        (False, "fork/repo", "automerge", "a" * 40, False, 0),
        (False, "owner/repo", "", "a" * 40, False, 0),
        (False, "owner/repo", "automerge", "", False, 1),
    ],
)
def test_only_same_repo_labeled_ready_pr_can_enable_merge(
    tmp_path, draft, repo, label, sha, merged, rc
):
    stub = tmp_path / "gh"
    stub.write_text("""#!/bin/bash
set -eu
if [[ "$1" == "api" ]]; then
  if [[ "$2" == */labels ]]; then printf '%s\\n' "$MOCK_LABEL";
  else printf '%s\\n' "$MOCK_PR"; fi
elif [[ "$1" == "pr" && "$2" == "merge" ]]; then
  printf '%s\\n' "$@" > "$MOCK_MERGE_LOG"
else exit 99; fi
""")
    stub.chmod(0o755)
    log = tmp_path / "merge.log"
    env = dict(
        os.environ,
        PATH=str(tmp_path) + os.pathsep + os.environ["PATH"],
        PR_NUMBER="123",
        REPOSITORY="owner/repo",
        MOCK_LABEL=label,
        MOCK_MERGE_LOG=str(log),
        MOCK_PR=json.dumps(
            {"draft": draft, "head": {"repo": {"full_name": repo}, "ref": "feature", "sha": sha}}
        ),
    )
    result = subprocess.run(
        ["bash", "-c", JOB["steps"][0]["run"]], env=env, capture_output=True, text=True
    )
    assert result.returncode == rc, result.stderr
    assert log.exists() == merged
    if merged:
        args = log.read_text().splitlines()
        assert "--auto" in args
        assert args[args.index("--match-head-commit") + 1] == sha
