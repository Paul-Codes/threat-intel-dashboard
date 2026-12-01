"""ATT&CK technique heatmap data and an ATT&CK Navigator layer export.

Counts come from our extractions (techniques Claude mapped, validated against
ATT&CK). Roundup posts are excluded from actor/malware attribution, like
elsewhere, but still count as technique mentions.
"""

from __future__ import annotations

import json
from collections import Counter
from datetime import datetime, timezone

from .attack import Resolver
from .config import SITE_DIR
from .correlate import ROUNDUP_RE, attributed_actors

LAYER_FILE = SITE_DIR / "exports" / "attack-navigator-layer.json"


def build_techniques(result: dict, resolver: Resolver, index: dict) -> dict:
    now = datetime.now(timezone.utc)
    stats: dict[str, dict] = {}
    for art, ext, published, norm in result["items"]:
        age = (now.date() - published.date()).days
        if not 0 <= age < 30:
            continue
        roundup = bool(ROUNDUP_RE.search(art["title"]))
        for tid in norm["technique"]:
            st = stats.setdefault(tid, {"activity": [0] * 30, "actors": Counter(), "malware": Counter(), "articles": []})
            st["activity"][29 - age] += 1
            st["articles"].append(art["id"])
            if not roundup:
                st["actors"].update(attributed_actors(norm))
                st["malware"].update(norm["malware"].keys())

    techniques = []
    for tid, st in stats.items():
        t = resolver.technique(tid) or {}
        act = st["activity"]
        techniques.append({
            "id": tid, "name": t.get("name", tid), "tactics": t.get("tactics", []),
            "description": t.get("description", ""),
            "parent": tid.split(".")[0] if "." in tid else None,
            "count_30d": sum(act), "count_7d": sum(act[-7:]), "prev_7d": sum(act[-14:-7]),
            "activity": act,
            "actors": [a for a, _ in st["actors"].most_common(10)],
            "malware": [m for m, _ in st["malware"].most_common(10)],
            "articles": st["articles"][:30],
        })
    techniques.sort(key=lambda t: (t["count_30d"], t["count_7d"]), reverse=True)
    return {"tactics": index.get("tactics", []), "attack_version": index.get("attack_version"),
            "techniques": techniques}


def navigator_layer(name: str, description: str, scored: list[dict], attack_version: str | None) -> dict:
    """scored: [{"id", "score", "comment"}]. ATT&CK Navigator layer format 4.5."""
    max_score = max((t["score"] for t in scored), default=1) or 1
    parents_with_subs = {t["id"].split(".")[0] for t in scored if "." in t["id"]}
    versions = {"layer": "4.5", "navigator": "5.1.0"}
    if attack_version:
        versions["attack"] = str(attack_version)
    return {
        "name": name,
        "versions": versions,
        "domain": "enterprise-attack",
        "description": description,
        "sorting": 3,  # by score, descending
        "layout": {"layout": "side", "showName": True, "showID": True, "aggregateFunction": "max"},
        "hideDisabled": False,
        "techniques": [
            {"techniqueID": t["id"], "score": t["score"], "comment": t.get("comment", ""), "enabled": True,
             "showSubtechniques": t["id"] in parents_with_subs}
            for t in scored
        ],
        "gradient": {"colors": ["#fbe3f2", "#ff4fb0", "#8a1d5e"], "minValue": 0, "maxValue": max_score},
        "legendItems": [],
        "metadata": [{"name": "generated_by", "value": "Threat Intel Kit"},
                     {"name": "source", "value": "https://paul-codes.github.io/threat-intel-dashboard/"}],
        "showTacticRowBackground": True,
        "tacticRowBackground": "#2a1838",
        "selectTechniquesAcrossTactics": True,
        "selectSubtechniquesWithParent": False,
    }


def write_layer(view: dict) -> None:
    scored = [{"id": t["id"], "score": t["count_30d"],
               "comment": f"{t['count_30d']} reports in 30 days, {t['count_7d']} in the last 7 "
                          f"(previous 7: {t['prev_7d']})."
                          + (f" Actors: {', '.join(t['actors'][:5])}." if t["actors"] else "")}
              for t in view["techniques"]]
    layer = navigator_layer(
        "Threat Intel Kit: techniques in the news (30 days)",
        f"Techniques mapped from public threat reporting, generated {datetime.now(timezone.utc):%Y-%m-%d}. "
        "Score = number of reports in the last 30 days.",
        scored, view.get("attack_version"))
    LAYER_FILE.parent.mkdir(parents=True, exist_ok=True)
    LAYER_FILE.write_text(json.dumps(layer, indent=1))
