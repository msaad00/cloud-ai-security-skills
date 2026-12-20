"""Build a read-only stdio subset from a clean checkout and locked PyYAML."""

import hashlib
import json
import tomllib
import zipfile
from importlib.metadata import distribution
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SKILLS = (
    "ingestion/ingest-mcp-proxy-ocsf",
    "ingestion/ingest-cloudtrail-ocsf",
    "detection/detect-mcp-tool-drift",
    "detection/detect-prompt-injection-mcp-proxy",
    "detection/detect-aws-access-key-creation",
)
REPO = "https://github.com/koda-ai-studio/cloud-ai-security-skills"


def build(out: Path) -> Path:
    version = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["version"]
    name = "cloud-ai-security-skills"
    manifest = {
        "manifest_version": "0.3",
        "name": name,
        "version": version,
        "description": "Normalize MCP proxy and CloudTrail logs and detect tool drift, injection and access key creation.",
        "author": {"name": "Koda AI Studio"},
        "license": "Apache-2.0",
        "homepage": REPO,
        "compatibility": {"platforms": ["darwin", "linux"], "runtimes": {"python": ">=3.11"}},
        "server": {
            "type": "python",
            "entry_point": "mcp-server/src/server.py",
            "mcp_config": {
                "command": "python3",
                "args": ["-I", "-S", "${__dirname}/mcp-server/src/server.py"],
            },
        },
    }
    files = [ROOT / "LICENSE", ROOT / "pyproject.toml"]
    for pattern in ("mcp-server/src/*.py", "skills/_shared/*.py"):
        files.extend(ROOT.glob(pattern))
    for skill in SKILLS:
        folder = ROOT / "skills" / skill
        files.append(folder / "SKILL.md")
        files.extend(folder.glob("mcp_tool_schema.json"))
        files.extend(folder.glob("src/*.py"))
    data = {p.relative_to(ROOT).as_posix(): p.read_bytes() for p in files}
    # Only pure Python modules. Keep the dependency's license in the archive.
    dep = distribution("PyYAML")
    for item in dep.files or ():
        if item.parent == Path("yaml") and item.suffix == ".py":
            data[str(item)] = item.read_binary()
        elif item.name == "LICENSE":
            data["PyYAML-LICENSE"] = item.read_binary()
    if not {"yaml/__init__.py", "PyYAML-LICENSE"} <= data.keys():
        raise RuntimeError("incomplete PyYAML distribution")
    data["manifest.json"] = json.dumps(manifest, indent=2).encode()
    bundle = out / f"{name}.mcpb"
    with zipfile.ZipFile(bundle, "x") as archive:
        for path, payload in sorted(data.items()):
            archive.writestr(zipfile.ZipInfo(path), payload)
    server = {
        "$schema": "https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json",
        "name": "io.github.koda-ai-studio/" + name,
        "description": manifest["description"],
        "repository": {"url": REPO, "source": "github"},
        "version": version,
        "packages": [
            {
                "registryType": "mcpb",
                "identifier": f"{REPO}/releases/download/v{version}/{bundle.name}",
                "fileSha256": hashlib.sha256(bundle.read_bytes()).hexdigest(),
                "transport": {"type": "stdio"},
            }
        ],
    }
    (out / "server.json").write_text(json.dumps(server, indent=2) + "\n")
    return bundle


if __name__ == "__main__":
    build(Path.cwd())
