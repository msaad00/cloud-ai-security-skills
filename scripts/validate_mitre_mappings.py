"""Offline MITRE identity checks against checksum-pinned official catalogs.

Checks literal IDs and statically declared ID/name/tactic pairs in detector
source. This validates taxonomy references, not detection effectiveness.
"""

from __future__ import annotations

import ast
import hashlib
import json
import re
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "skills/detection-engineering/frameworks"
ID = re.compile(r"(?<![\w.])(?:AML\.T(?:A)?\d{4}(?:\.\d{3})?|TA\d{4}|T\d{4}(?:\.\d{3})?)\b")


def load_catalogs(data: Path = DATA) -> dict[str, dict[str, Any]]:
    lock = json.loads((data / "sources.lock.json").read_text())
    catalogs = {}
    for source in lock["sources"]:
        payload = (data / source["catalog_file"]).read_bytes()
        if hashlib.sha256(payload).hexdigest() != source["catalog_sha256"]:
            raise ValueError(f"MITRE catalog checksum mismatch: {source['id']}")
        catalogs[source["id"]] = json.loads(payload)["records"]
    if set(catalogs) != {"attack-v14.1", "attack-v20.1", "atlas-2026.11"}:
        raise ValueError("missing or unexpected MITRE baseline")
    return catalogs


def resolve(node: ast.AST, values: dict[str, Any]) -> Any:
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, ast.Name):
        return values.get(node.id)
    if isinstance(node, (ast.List, ast.Tuple)):
        return [resolve(v, values) for v in node.elts]
    if isinstance(node, ast.Dict):
        return {
            resolve(k, values): resolve(v, values)
            for k, v in zip(node.keys, node.values)
            if k is not None
        }
    return None


def declarations(text: str) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    tree = ast.parse(text)
    values: dict[str, Any] = {}
    for node in tree.body:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    values[target.id] = resolve(node.value, values)
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.value:
            values[node.target.id] = resolve(node.value, values)
    pairs = []
    for key, uid in values.items():
        if key.endswith("_UID") and isinstance(uid, str) and ID.fullmatch(uid):
            stem = key[:-4]
            pairs.append({"uid": uid, "name": values.get(stem + "_NAME")})
            if stem.endswith("TACTIC"):
                pairs[-1]["kind"] = "tactic"
            elif stem.endswith("TECHNIQUE"):
                pairs[-1]["kind"] = "technique"
            if stem.endswith("TECHNIQUE"):
                prefix = stem.split("TECHNIQUE")[0].removesuffix("SUB")
                pairs[-1]["tactic"] = values.get(prefix + "TACTIC_UID")
    for child in ast.walk(tree):
        if not isinstance(child, ast.Dict):
            continue
        record = resolve(child, values)
        # OCSF uses nested objects. Preserve their relationship context;
        # checking each uid/name object alone misses wrong tactics and parents.
        for field in ("technique", "sub_technique", "tactic"):
            nested = record.get(field)
            if isinstance(nested, dict):
                record[field + "_uid"] = nested.get("uid")
                record[field + "_name"] = nested.get("name")
        for field in ("technique", "sub_technique", "tactic"):
            uid = record.get(field + "_uid")
            if isinstance(uid, str) and ID.fullmatch(uid):
                pairs.append(
                    {
                        "uid": uid,
                        "name": record.get(field + "_name"),
                        "kind": "tactic" if field == "tactic" else "technique",
                        "sub_technique": field == "sub_technique",
                        "parent": record.get("technique_uid") if field == "sub_technique" else None,
                        "tactic": record.get("tactic_uid") if field != "tactic" else None,
                    }
                )
        if isinstance(record.get("uid"), str) and ID.fullmatch(record["uid"]):
            pairs.append({"uid": record["uid"], "name": record.get("name")})
    return values, pairs


def check_source(
    text: str, catalogs: dict[str, Any], *, python: bool = True
) -> tuple[list[str], list[str]]:
    errors: list[str] = []
    drift: list[str] = []
    values, pairs = declarations(text) if python else ({}, [])
    attack_version = next(
        (v for k, v in values.items() if k in {"MITRE_VERSION", "ATTACK_VERSION"}), "v14"
    )
    if attack_version not in {"v14", "v14.1", "v20.1"}:
        errors.append(f"unsupported ATT&CK baseline: {attack_version}")
    baseline = "attack-v20.1" if attack_version == "v20.1" else "attack-v14.1"

    def lookup(uid: str) -> Any:
        return catalogs["atlas-2026.11" if uid.startswith("AML.") else baseline].get(uid)

    ids = set(ID.findall(text))
    if (
        any(u.startswith("AML.") for u in ids)
        and python
        and values.get("ATLAS_VERSION") != "2026.11"
    ):
        errors.append("ATLAS_VERSION must pin 2026.11")
    for uid in sorted(ids):
        item = lookup(uid)
        if item is None:
            errors.append(f"unknown ID: {uid}")
        elif item["revoked"] or item["deprecated"]:
            errors.append(f"retired ID in declared baseline: {uid}")
        if not uid.startswith("AML."):
            current = catalogs["attack-v20.1"].get(uid)
            if current and (current["revoked"] or current["deprecated"]):
                drift.append(
                    f"{uid} retired in v20.1; replacement {current.get('replacement', 'requires review')}"
                )
    for pair in pairs:
        uid, name = pair["uid"], pair.get("name")
        item = lookup(uid)
        if not item:
            continue
        if pair.get("kind") and pair["kind"] != item["kind"]:
            errors.append(f"{uid}: kind {item['kind']} cannot be used as {pair['kind']}")
        if pair.get("sub_technique") and not item.get("parent"):
            errors.append(f"{uid}: expected a sub-technique")
        if pair.get("parent") and pair["parent"] != item.get("parent"):
            errors.append(f"{uid}: parent {pair['parent']} != {item.get('parent')}")
        if name:
            allowed = {item["name"]}
            if item.get("parent"):
                allowed.add(lookup(item["parent"])["name"] + ": " + item["name"])
            if name not in allowed:
                errors.append(f"{uid}: name {name!r} != {item['name']!r}")
        tactic = pair.get("tactic")
        if tactic and item["kind"] == "technique" and tactic not in item["tactics"]:
            errors.append(f"{uid}: tactic {tactic} not in {item['tactics']}")
    return sorted(set(errors)), sorted(set(drift))


def check_attack(attack: Any, catalogs: dict[str, Any]) -> list[str]:
    """Validate an emitted OCSF mapping against its own declared baseline."""
    if not isinstance(attack, dict):
        return ["attack mapping must be an object"]
    technique = attack.get("technique")
    if technique is None and isinstance(attack.get("tactic"), dict):
        technique = attack["tactic"]
    if not isinstance(technique, dict) or not isinstance(technique.get("uid"), str):
        return ["attack mapping requires technique.uid or tactic.uid"]
    for field in ("technique", "sub_technique", "tactic"):
        if field not in attack:
            continue
        value = attack[field]
        if not isinstance(value, dict) or not isinstance(value.get("uid"), str):
            return [f"{field}.uid must be a string"]
        if not ID.fullmatch(value["uid"]):
            return [f"invalid {field}.uid"]
    version = attack.get("version")
    if technique["uid"].startswith("AML."):
        declaration = f"ATLAS_VERSION = {version!r}"
    else:
        declaration = f"MITRE_VERSION = {version!r}"
    errors, drift = check_source(f"{declaration}\nmapping = {attack!r}", catalogs)
    return errors + drift


def main() -> int:
    catalogs = load_catalogs()
    errors: list[str] = []
    drift: list[str] = []
    for path in sorted((ROOT / "skills/detection").glob("*/src/*")):
        if path.suffix not in {".py", ".json"}:
            continue
        failures, notices = check_source(path.read_text(), catalogs, python=path.suffix == ".py")
        errors.extend(f"{path.relative_to(ROOT)}: {e}" for e in failures)
        drift.extend(f"{path.parent.parent.name}: {e}" for e in notices)
    # Replayed golden outputs also exercise computed mappings that the source
    # AST cannot resolve. Use each emitted mapping's version, not a file default.
    for path in sorted((ROOT / "skills/detection-engineering/golden").glob("*.ocsf.jsonl")):
        for lineno, line in enumerate(path.read_text().splitlines(), 1):
            if not line.strip():
                continue
            event = json.loads(line)
            if not isinstance(event, dict) or event.get("class_uid") != 2004:
                continue
            finding = event.get("finding_info")
            attacks = finding.get("attacks") if isinstance(finding, dict) else None
            feature = (
                event.get("metadata", {}).get("product", {}).get("feature", {}).get("name", "")
            )
            if not attacks and feature.startswith("ingest-"):
                continue  # Managed findings need not carry MITRE annotations.
            if not isinstance(attacks, list) or not attacks:
                errors.append(f"{path.name}:{lineno}: missing finding_info.attacks")
                continue
            for attack in attacks:
                errors.extend(
                    f"{path.name}:{lineno}: {error}" for error in check_attack(attack, catalogs)
                )
    for entry in errors:
        print(entry)
    for entry in drift:
        print("Legacy migration: " + entry)
    print(f"MITRE source validation: {len(errors)} errors; {len(drift)} legacy migration notices")
    return int(bool(errors or drift))


if __name__ == "__main__":
    raise SystemExit(main())
