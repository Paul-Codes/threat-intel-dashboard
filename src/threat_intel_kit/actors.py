"""Actor profiles: identity, targeting, techniques, CVEs, malware, activity.

Built from our own correlations (Claude extractions already include sectors,
countries, attribution and motivation) plus the MITRE ATT&CK group record
(description, documented techniques and software). No extra Claude calls.
"""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta, timezone

from .attack import Resolver
from .correlate import ROUNDUP_RE, attributed_actors


def build_profiles(result: dict, resolver: Resolver, cve_records: list[dict]) -> list[dict]:
    now = datetime.now(timezone.utc)
    entities = result["entities"]
    items = result["items"]
    cves_by_actor: dict[str, list[dict]] = {}
    for c in cve_records:
        for name in c.get("actors", []):
            cves_by_actor.setdefault(name, []).append(c)

    # Per-actor aggregates over the articles that mention them.
    per: dict[str, dict] = {}
    for art, ext, published, norm in items:
        roundup = bool(ROUNDUP_RE.search(art["title"]))
        actors_here = list(norm["actor"].keys())
        linked = set(attributed_actors(norm))
        for name in actors_here:
            p = per.setdefault(name, {
                "sectors": Counter(), "countries": Counter(), "techniques": Counter(), "malware": Counter(),
                "related": Counter(), "attributed": Counter(), "motivation": Counter(), "days": Counter(),
                "evidence": [],
            })
            day = (now.date() - published.date()).days
            if 0 <= day < 30:
                p["days"][day] += 1
            info = norm["actor"][name]
            if name not in linked:
                continue  # a passing mention: counts as activity, but says nothing about the actor
            if info.get("country"):
                p["attributed"][info["country"]] += 1
            if info.get("motivation") and info["motivation"] != "unknown":
                p["motivation"][info["motivation"]] += 1
            if info.get("evidence") and len(p["evidence"]) < 3 and not roundup:
                p["evidence"].append({"quote": info["evidence"], "article": art["id"],
                                      "level": info.get("attribution")})
            if roundup:
                # Roundups and passing mentions don't tie this actor to the
                # article's targeting or techniques.
                continue
            p["sectors"].update(ext.get("sectors", []))
            p["countries"].update(ext.get("countries", []))
            p["techniques"].update(norm["technique"].keys())
            p["malware"].update(norm["malware"].keys())
            p["related"].update(a for a in linked if a != name)

    profiles = []
    for key, ent in entities.items():
        if ent["type"] != "actor":
            continue
        name = ent["name"]
        p = per.get(name)
        if not p:
            continue
        group = resolver.group(name) or {}
        documented = set(group.get("techniques", []))
        seen = p["techniques"]
        days = [p["days"].get(d, 0) for d in range(29, -1, -1)]  # oldest -> newest
        last7, prev7 = sum(days[-7:]), sum(days[-14:-7])
        techniques_seen = [
            {"id": t, "name": (resolver.technique(t) or {}).get("name", t), "count": n,
             "documented": t in documented, "tactics": (resolver.technique(t) or {}).get("tactics", [])}
            for t, n in seen.most_common(15)
        ]
        documented_list = [
            {"id": t, "name": (resolver.technique(t) or {}).get("name", t)}
            for t in sorted(documented) if resolver.technique(t)
        ]
        cves = sorted(cves_by_actor.get(name, []), key=lambda c: c["score"], reverse=True)
        profiles.append({
            "key": key,
            "name": name,
            "attack_id": ent["attack_id"] or group.get("id"),
            "aliases": sorted(set(ent["aliases"]) | set(group.get("aliases", [])) - {name})[:20],
            "description": group.get("description", ""),
            "attributed_country": p["attributed"].most_common(1)[0][0] if p["attributed"] else None,
            "motivation": p["motivation"].most_common(1)[0][0] if p["motivation"] else None,
            "evidence": p["evidence"],
            "count_7d": ent["count_7d"], "count_30d": len(ent["articles"]),
            "trend": last7 - prev7, "activity": days,
            "first_seen": ent["first_seen"].isoformat(), "last_seen": ent["last_seen"].isoformat(),
            "sources": sorted(ent["sources"]),
            "sectors": p["sectors"].most_common(10),
            "countries": p["countries"].most_common(10),
            "techniques_seen": techniques_seen,
            "techniques_new": [t["id"] for t in techniques_seen if documented and not t["documented"]],
            "techniques_documented": documented_list,
            "cves": [{"id": c["id"], "epss": c["epss"], "kev": bool(c["kev"]),
                      "ransomware": bool(c["kev"] and c["kev"].get("ransomware"))} for c in cves[:15]],
            "malware_seen": [{"name": m, "count": n} for m, n in p["malware"].most_common(12)],
            "software_documented": group.get("software", [])[:30],
            "related": [{"name": a, "count": n} for a, n in p["related"].most_common(10)],
            "articles": ent["articles"][:40],
            "score": ent["score"],
        })
    profiles.sort(key=lambda a: (a["count_7d"], a["count_30d"], a["score"]), reverse=True)
    return profiles
