"""Turn per-article extractions into entities, links and correlated stories."""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from itertools import combinations

from .attack import Resolver
from .config import DEFAULT_SOURCE_WEIGHT, SOURCE_WEIGHT

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$")
SEVERITY_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}
# Entity types strong enough to say "these articles are about the same thing".
STORY_LINK_TYPES = ("actor", "malware", "cve")
ROUNDUP_RE = re.compile(
    r"recap|round-?up|weekly|week in|this week|threat intelligence report|newsletter|"
    r"digest|wrap-?up|patch tuesday|\bbriefing\b|\bnews in brief\b|threat evolution in|"
    r"\bstatistics\b|\bin review\b|landscape report|threatsday|\bbulletin\b|in other news", re.IGNORECASE)


def _parse_time(value: str | None) -> datetime:
    if value:
        try:
            dt = datetime.fromisoformat(value)
            return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        except ValueError:
            pass
    return datetime.now(timezone.utc)


RANK = {"mentioned": 0, "suspected": 1, "confirmed": 2}


def attribution_level(a: dict) -> str:
    """How strongly an article ties an actor to the activity.

    An actor only counts as attributed (for targeting, techniques, CVEs, IOCs)
    with a supporting evidence quote. Keyword matches have no quote, so they
    are mentions. A Claude attribution check can downgrade a link.
    """
    if a.get("verified") is False or not (a.get("evidence") or "").strip():
        return "mentioned"
    level = a.get("attribution") or "confirmed"  # extractions made before this field existed
    return level if level in RANK else "mentioned"


def attributed_actors(norm: dict) -> list[str]:
    return [n for n, info in norm["actor"].items() if info.get("attributed")]


def normalise(extraction: dict, resolver: Resolver) -> dict:
    """Canonicalise names and drop anything that fails validation.

    Returns {"actor": {...}, "malware": {...}, "cve": {...}, "technique": {...}}
    mapping canonical key -> display info, plus facets.
    """
    out: dict[str, dict] = {"actor": {}, "malware": {}, "cve": {}, "technique": {}}
    for a in extraction.get("actors", []):
        entry = None
        for name in [a.get("name", ""), *a.get("aliases", [])]:
            entry = resolver.group(name) if name else None
            if entry:
                break
        name = entry["name"] if entry else a.get("name", "").strip()
        if not name or len(name) > 60:
            continue
        info = out["actor"].setdefault(name, {
            "attack_id": entry["id"] if entry else None,
            "aliases": set(entry["aliases"]) if entry else set(),
            "motivation": a.get("motivation") or "unknown",
            "country": a.get("attributed_country"),
            "evidence": a.get("evidence") or "",
            "attribution": "mentioned", "attributed": False,
        })
        info["aliases"].update(x for x in a.get("aliases", []) if x and x != name)
        level = attribution_level(a)
        if RANK[level] > RANK[info["attribution"]]:
            info.update(attribution=level, evidence=a.get("evidence") or info["evidence"])
        info["attributed"] = info["attribution"] in ("confirmed", "suspected")
    for m in extraction.get("malware", []):
        entry = resolver.software_entry(m) if m else None
        name = entry["name"] if entry else (m or "").strip()
        if name and len(name) <= 60 and name not in out["actor"]:
            out["malware"].setdefault(name, {"attack_id": entry["id"] if entry else None,
                                             "kind": entry["kind"] if entry else "malware"})
    for c in extraction.get("cves", []):
        c = (c or "").strip().upper()
        if CVE_RE.match(c):
            out["cve"].setdefault(c, {})
    for t in extraction.get("techniques", []):
        tid = (t.get("attack_id") or "").strip().upper()
        tech = resolver.technique(tid)
        if tech:  # drops IDs that do not exist (guards against hallucination)
            out["technique"].setdefault(tid, {"name": tech["name"], "tactics": tech["tactics"]})
    return out


def correlate(articles: list[dict], resolver: Resolver, kev: list[dict], days: int = 30) -> dict:
    now = datetime.now(timezone.utc)
    window_start = now - timedelta(days=days)
    week_start = now - timedelta(days=7)
    kev_by_cve = {k["cve"]: k for k in kev}

    items = []
    for art in articles:
        ext = art.get("extraction") or {}
        if not ext.get("relevant", True):
            continue
        published = _parse_time(art.get("published"))
        if published < window_start:
            continue
        items.append((art, ext, published, normalise(ext, resolver)))
    items.sort(key=lambda x: x[2], reverse=True)

    # ---- entities -------------------------------------------------------
    entities: dict[str, dict] = {}
    edge_weight: Counter = Counter()
    article_entities: dict[str, list[str]] = {}
    for art, ext, published, norm in items:
        keys = []
        for etype, found in norm.items():
            for name, info in found.items():
                key = f"{etype}:{name}"
                keys.append(key)
                ent = entities.setdefault(key, {
                    "key": key, "type": etype, "name": name, "articles": [],
                    "sources": set(), "count_7d": 0, "first_seen": published, "last_seen": published,
                    "aliases": set(), "attack_id": None, "detail": {},
                })
                ent["articles"].append(art["id"])
                ent["sources"].add(art["source"])
                ent["count_7d"] += published >= week_start
                ent["first_seen"] = min(ent["first_seen"], published)
                ent["last_seen"] = max(ent["last_seen"], published)
                if etype == "actor":
                    ent["aliases"].update(info["aliases"])
                    ent["attack_id"] = ent["attack_id"] or info["attack_id"]
                    d = ent["detail"]
                    if info.get("motivation") not in (None, "unknown"):
                        d["motivation"] = info["motivation"]
                    if info.get("country"):
                        d.setdefault("countries", Counter())[info["country"]] += 1
                elif etype == "malware":
                    ent["attack_id"] = ent["attack_id"] or info["attack_id"]
                    ent["detail"]["kind"] = info["kind"]
                elif etype == "technique":
                    ent["attack_id"] = name
                    ent["detail"] = {"name": info["name"], "tactics": info["tactics"]}
                elif etype == "cve" and name in kev_by_cve:
                    ent["detail"] = {"kev": kev_by_cve[name]}
        article_entities[art["id"]] = keys
        # Roundup posts list many unrelated items; co-mention there is not a link.
        if not ROUNDUP_RE.search(art["title"]):
            for a, b in combinations(sorted(set(keys)), 2):
                edge_weight[(a, b)] += 1

    # KEV entries that no article mentioned still deserve a CVE node.
    for cve, k in kev_by_cve.items():
        added = _parse_time(k["added"] + "T00:00:00+00:00")
        if added >= week_start and f"cve:{cve}" not in entities:
            entities[f"cve:{cve}"] = {
                "key": f"cve:{cve}", "type": "cve", "name": cve, "articles": [], "sources": {"CISA KEV"},
                "count_7d": 1, "first_seen": added, "last_seen": added, "aliases": set(),
                "attack_id": None, "detail": {"kev": k},
            }

    for ent in entities.values():
        n30, n7 = len(ent["articles"]), ent["count_7d"]
        nsrc = sum(SOURCE_WEIGHT.get(s, DEFAULT_SOURCE_WEIGHT) for s in ent["sources"])
        recency_days = (now - ent["last_seen"]).total_seconds() / 86400
        kev_bonus = 3 if ent["detail"].get("kev") else 0
        ent["score"] = round(n7 * 2 + n30 * 0.5 + nsrc * 1.5 + kev_bonus - min(recency_days, 30) * 0.1, 2)

    # ---- stories: articles linked by shared actor / malware / CVE ---------
    parent = {art["id"]: art["id"] for art, *_ in items}

    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    # Roundups ("Weekly Recap", "Threat Intelligence Report") mention everything,
    # so they would chain unrelated stories together. They still count as
    # mentions of each entity, but never link stories.
    roundups = {art["id"] for art, *_ in items if ROUNDUP_RE.search(art["title"])}
    for key, ent in entities.items():
        linkable = [a for a in ent["articles"] if a not in roundups]
        if ent["type"] in STORY_LINK_TYPES and 1 < len(linkable) <= 12:
            first = linkable[0]
            for other in linkable[1:]:
                parent[find(other)] = find(first)

    by_root: dict[str, list] = defaultdict(list)
    for art, ext, published, norm in items:
        if art["id"] not in roundups:
            by_root[find(art["id"])].append((art, ext, published))

    stories = []
    for root, members in by_root.items():
        sources = {a["source"] for a, _, _ in members}
        # A correlation means independent sources reporting the same thing.
        if len(members) < 2 or len(sources) < 2:
            continue
        keys = Counter(k for a, _, _ in members for k in article_entities[a["id"]])
        shared = [k for k, n in keys.most_common() if n > 1 and k.split(":", 1)[0] in STORY_LINK_TYPES]
        top_sev = max((SEVERITY_RANK.get(e.get("severity", "low"), 0) for _, e, _ in members), default=0)
        lead = max(members, key=lambda m: (SEVERITY_RANK.get(m[1].get("severity", "low"), 0), m[2]))
        stories.append({
            "id": root,
            "title": lead[0]["title"],
            "summary": lead[1].get("summary", ""),
            "severity": [k for k, v in SEVERITY_RANK.items() if v == top_sev][0],
            "articles": [a["id"] for a, _, _ in sorted(members, key=lambda m: m[2], reverse=True)],
            "sources": sorted(sources),
            "shared_entities": shared[:8],
            "entities": [k for k, _ in keys.most_common(15)],
            "first_seen": min(p for _, _, p in members).isoformat(),
            "last_seen": max(p for _, _, p in members).isoformat(),
            "score": round(len(members) + sum(SOURCE_WEIGHT.get(s, DEFAULT_SOURCE_WEIGHT) for s in sources) * 1.5
                           + top_sev * 2, 2),
        })
    stories.sort(key=lambda s: (s["score"], s["last_seen"]), reverse=True)

    edges = [{"a": a, "b": b, "w": w} for (a, b), w in edge_weight.items()]
    return {"entities": entities, "edges": edges, "stories": stories, "items": items}
