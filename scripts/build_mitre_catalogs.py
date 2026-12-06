"""Rebuild compact MITRE catalogs from explicitly pinned upstream files.

Network access occurs only with --download. Normal validation is offline.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import urllib.request
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "skills/detection-engineering/frameworks"
LOCK = DATA / "sources.lock.json"


def canonical(value: Any) -> bytes:
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def compact(raw: bytes, kind: str) -> dict[str, Any]:
    records: dict[str, Any] = {}
    if kind == "attack":
        source = json.loads(raw)
        objects = source["objects"]
        stix_ids = {}
        for obj in objects:
            if obj["type"] not in {"attack-pattern", "x-mitre-tactic"}:
                continue
            external = next(
                r["external_id"]
                for r in obj["external_references"]
                if r.get("source_name") == "mitre-attack"
            )
            stix_ids[obj["id"]] = external
            records[external] = {
                "name": obj["name"],
                "kind": "technique" if obj["type"] == "attack-pattern" else "tactic",
                "revoked": obj.get("revoked", False),
                "deprecated": obj.get("x_mitre_deprecated", False),
                "tactics": [],
            }
        phases = {
            o["x_mitre_shortname"]: stix_ids[o["id"]]
            for o in objects
            if o["type"] == "x-mitre-tactic"
        }
        for obj in objects:
            if obj["type"] == "attack-pattern":
                records[stix_ids[obj["id"]]]["tactics"] = sorted(
                    phases[p["phase_name"]]
                    for p in obj.get("kill_chain_phases", [])
                    if p["kill_chain_name"] == "mitre-attack"
                )
            if (
                obj["type"] == "relationship"
                and obj.get("relationship_type") in {"revoked-by", "subtechnique-of"}
                and obj.get("source_ref") in stix_ids
                and obj.get("target_ref") in stix_ids
            ):
                key = "replacement" if obj["relationship_type"] == "revoked-by" else "parent"
                records[stix_ids[obj["source_ref"]]][key] = stix_ids[obj["target_ref"]]
    elif kind == "atlas":
        source = yaml.safe_load(raw)
        for group, kind_name in (("tactics", "tactic"), ("techniques", "technique")):
            for uid, obj in source[group].items():
                relations = source["relationships"].get(uid, {})
                record = {
                    "name": obj["name"],
                    "kind": kind_name,
                    "revoked": obj.get("revoked", False),
                    "deprecated": obj.get("deprecated", False),
                    "tactics": sorted(r["target"] for r in relations.get("achieves", [])),
                }
                parents = relations.get("specializes", [])
                if parents:
                    record["parent"] = parents[0]["target"]
                records[uid] = record
    else:
        raise ValueError("unknown source format")
    return {"schema_version": 1, "records": records}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-dir", type=Path, required=True)
    parser.add_argument("--download", action="store_true")
    args = parser.parse_args()
    lock = json.loads(LOCK.read_text())
    args.source_dir.mkdir(parents=True, exist_ok=True)
    for item in lock["sources"]:
        source = args.source_dir / item["source_file"]
        if args.download:
            # Only immutable paths in the two official upstream repositories.
            prefix = f"https://raw.githubusercontent.com/{item['repository']}/{item['commit']}/"
            if (
                item["repository"]
                not in {"mitre-attack/attack-stix-data", "mitre-atlas/atlas-data"}
                or not item["url"].startswith(prefix)
                or len(item["commit"]) != 40
            ):
                raise ValueError("source must be an immutable official MITRE URL")
            with urllib.request.urlopen(item["url"], timeout=60) as response:  # nosec B310
                raw = response.read(80 * 1024 * 1024 + 1)
            if len(raw) > 80 * 1024 * 1024:
                raise ValueError("upstream dataset exceeds download bound")
            source.write_bytes(raw)
        raw = source.read_bytes()
        if digest(raw) != item["source_sha256"]:
            raise ValueError(f"source checksum mismatch: {item['id']}")
        result = canonical(compact(raw, item["format"]))
        if digest(result) != item["catalog_sha256"]:
            raise ValueError(f"catalog checksum mismatch: {item['id']}")
        (DATA / item["catalog_file"]).write_bytes(result)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
