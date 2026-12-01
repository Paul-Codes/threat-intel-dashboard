"""MITRE ATT&CK reference data.

The full ATT&CK bundle is ~40 MB, so we boil it down to a small index
(techniques, groups and software with their aliases) and commit that. It is
refreshed when older than a week.

The index gives us canonical names: "Cozy Bear", "Midnight Blizzard" and
"NOBELIUM" all resolve to the ATT&CK group "APT29".
"""

from __future__ import annotations

import json
import re
import time

import httpx

from .config import ATTACK_INDEX_FILE, ATTACK_URL, USER_AGENT

MAX_AGE_SECONDS = 7 * 24 * 3600
INDEX_VERSION = 3  # bump when the index format changes, to force a rebuild


def _external_id(obj: dict) -> str | None:
    for ref in obj.get("external_references", []):
        if ref.get("source_name") == "mitre-attack":
            return ref.get("external_id")
    return None


def _clean_description(text: str) -> str:
    text = re.sub(r"\(Citation:[^)]*\)", "", text or "")
    text = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", text)  # markdown links -> text
    text = re.sub(r"\s+", " ", text).strip()
    if len(text) > 600:
        text = text[:600].rsplit(". ", 1)[0] + "."
    return text


def build_index() -> dict:
    resp = httpx.get(ATTACK_URL, headers={"User-Agent": USER_AGENT}, timeout=120, follow_redirects=True)
    resp.raise_for_status()
    bundle = resp.json()

    techniques: dict[str, dict] = {}
    groups: list[dict] = []
    software: list[dict] = []
    stix_to_ext: dict[str, tuple[str, str, str]] = {}  # stix id -> (type, external id, name)
    for obj in bundle["objects"]:
        ext = _external_id(obj)
        if ext and not (obj.get("revoked") or obj.get("x_mitre_deprecated")):
            stix_to_ext[obj["id"]] = (obj["type"], ext, obj.get("name", ""))
    # Tactic order and names come from the Enterprise matrix itself, so new or
    # renamed tactics (e.g. "Stealth") are picked up automatically.
    tactic_by_id = {o["id"]: o for o in bundle["objects"] if o.get("type") == "x-mitre-tactic"}
    matrix = next((o for o in bundle["objects"] if o.get("type") == "x-mitre-matrix"), {})
    tactics = [{"id": _external_id(tactic_by_id[t]), "shortname": tactic_by_id[t].get("x_mitre_shortname"),
                "name": tactic_by_id[t].get("name")}
               for t in matrix.get("tactic_refs", []) if t in tactic_by_id]
    collection = next((o for o in bundle["objects"] if o.get("type") == "x-mitre-collection"), {})
    attack_version = collection.get("x_mitre_version")  # None if the bundle has no collection record
    group_uses: dict[str, dict] = {}
    for obj in bundle["objects"]:
        if obj.get("type") != "relationship" or obj.get("relationship_type") != "uses" or obj.get("revoked"):
            continue
        src, tgt = stix_to_ext.get(obj["source_ref"]), stix_to_ext.get(obj["target_ref"])
        if not src or not tgt or src[0] != "intrusion-set":
            continue
        uses = group_uses.setdefault(src[1], {"techniques": set(), "software": set()})
        if tgt[0] == "attack-pattern":
            uses["techniques"].add(tgt[1])
        elif tgt[0] in ("malware", "tool"):
            uses["software"].add(tgt[2])
    for obj in bundle["objects"]:
        if obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue
        kind = obj.get("type")
        ext_id = _external_id(obj)
        if kind == "attack-pattern" and ext_id:
            desc = _clean_description(obj.get("description", ""))
            techniques[ext_id] = {
                "name": obj["name"],
                "tactics": sorted(p["phase_name"] for p in obj.get("kill_chain_phases", [])),
                "description": (desc.split(". ")[0] + ".") if desc else "",
            }
        elif kind == "intrusion-set" and ext_id:
            uses = group_uses.get(ext_id, {"techniques": set(), "software": set()})
            groups.append({
                "id": ext_id, "name": obj["name"],
                "aliases": sorted(set(obj.get("aliases", [])) - {obj["name"]}),
                "description": _clean_description(obj.get("description", "")),
                "techniques": sorted(uses["techniques"]),
                "software": sorted(uses["software"]),
            })
        elif kind in ("malware", "tool") and ext_id:
            aliases = set(obj.get("x_mitre_aliases", [])) - {obj["name"]}
            software.append({"id": ext_id, "name": obj["name"], "kind": kind, "aliases": sorted(aliases)})

    return {
        "version": INDEX_VERSION,
        "built": int(time.time()),
        "attack_version": attack_version,
        "tactics": tactics,
        "techniques": dict(sorted(techniques.items())),
        "groups": sorted(groups, key=lambda g: g["name"]),
        "software": sorted(software, key=lambda s: s["name"]),
    }


def load_index(refresh: bool = False) -> dict:
    """Return the ATT&CK index, rebuilding it if missing, stale or requested."""
    if ATTACK_INDEX_FILE.exists() and not refresh:
        index = json.loads(ATTACK_INDEX_FILE.read_text())
        if index.get("version") == INDEX_VERSION and time.time() - index.get("built", 0) < MAX_AGE_SECONDS:
            return index
    try:
        index = build_index()
    except httpx.HTTPError as exc:
        if ATTACK_INDEX_FILE.exists():
            print(f"[attack] refresh failed ({exc}); using cached index")
            return json.loads(ATTACK_INDEX_FILE.read_text())
        raise
    ATTACK_INDEX_FILE.parent.mkdir(parents=True, exist_ok=True)
    ATTACK_INDEX_FILE.write_text(json.dumps(index, indent=1, sort_keys=True))
    print(f"[attack] index built: {len(index['techniques'])} techniques, "
          f"{len(index['groups'])} groups, {len(index['software'])} software")
    return index


def _norm(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "", name.lower())


class Resolver:
    """Maps any known name or alias to a canonical ATT&CK entity."""

    def __init__(self, index: dict):
        self.index = index
        self.techniques: dict[str, dict] = index["techniques"]
        self.groups: dict[str, dict] = {}
        self.software: dict[str, dict] = {}
        for g in index["groups"]:
            for n in [g["name"], *g["aliases"]]:
                self.groups.setdefault(_norm(n), g)
        for s in index["software"]:
            for n in [s["name"], *s["aliases"]]:
                self.software.setdefault(_norm(n), s)

    def group(self, name: str) -> dict | None:
        return self.groups.get(_norm(name))

    def software_entry(self, name: str) -> dict | None:
        return self.software.get(_norm(name))

    def technique(self, attack_id: str) -> dict | None:
        return self.techniques.get(attack_id.upper())
