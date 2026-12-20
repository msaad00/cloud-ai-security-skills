"""Audit every registry pin, including optional groups and other platforms."""

import subprocess
import sys
import tomllib
from collections import defaultdict
from pathlib import Path
from tempfile import TemporaryDirectory


def main() -> int:
    lock = tomllib.loads((Path(__file__).resolve().parents[1] / "uv.lock").read_text())
    versions: dict[str, set[str]] = defaultdict(set)
    for package in lock["package"]:
        if "registry" in package["source"]:
            versions[package["name"]].add(package["version"])
    if not versions:
        raise ValueError("No registry dependencies to audit")
    # pip-audit rejects two different versions of one project in a single file.
    batches: list[list[str]] = [[] for _ in range(max(map(len, versions.values())))]
    for name, pins in sorted(versions.items()):
        for index, version in enumerate(sorted(pins)):
            batches[index].append(f"{name}=={version}")
    failed = False
    with TemporaryDirectory() as directory:
        requirements = Path(directory) / "pins.txt"
        for batch in batches:
            requirements.write_text("\n".join(batch) + "\n")
            result = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "pip_audit",
                    "--no-deps",
                    "--disable-pip",
                    "--strict",
                    "-r",
                    str(requirements),
                ],
                check=False,
            )
            failed |= result.returncode != 0
    return int(failed)


if __name__ == "__main__":
    raise SystemExit(main())
