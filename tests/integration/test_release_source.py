"""Exercise the release workflow's real source-packaging step before signing."""

from __future__ import annotations

import os
import subprocess
import tarfile
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.parametrize("tag,ok", [("v0.17.0", True), ("v9.9.9", False)])
def test_source_archive_is_the_committed_tree(tmp_path, tag, ok):
    workflow = yaml.safe_load((ROOT / ".github/workflows/release-assets.yml").read_text())
    step = next(
        s
        for s in workflow["jobs"]["signed-release-assets"]["steps"]
        if s.get("name", "").startswith("Build source tarball")
    )
    (tmp_path / "pyproject.toml").write_text('[project]\nversion = "0.17.0"\n')
    (tmp_path / "example.txt").write_text("committed source\n")
    for args in (
        ["init", "-q"],
        ["add", "."],
        [
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.invalid",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-qm",
            "fixture",
        ],
    ):
        subprocess.run(["git", *args], cwd=tmp_path, check=True, capture_output=True)
    (tmp_path / "example.txt").write_text("uncommitted change\n")
    (tmp_path / "untracked.txt").write_text("must not ship\n")
    env = {**os.environ, "RELEASE_TAG": tag, "GITHUB_ENV": str(tmp_path / "github-env")}
    result = subprocess.run(
        ["bash", "-c", step["run"]],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert (result.returncode == 0) is ok, result.stderr
    if ok:
        archive = tmp_path / f"cloud-ai-security-skills-{tag}-source.tar.gz"
        with tarfile.open(archive) as src:
            root = f"cloud-ai-security-skills-{tag}/"
            member = src.extractfile(root + "example.txt")
            assert member is not None
            assert member.read() == b"committed source\n"
            assert root + "untracked.txt" not in src.getnames()
    else:
        assert not list(tmp_path.glob("*.tar.gz"))
        assert not (tmp_path / "github-env").exists()
