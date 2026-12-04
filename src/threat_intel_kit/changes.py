"""What's new: daily snapshots and a diff against yesterday and last week.

Each run writes a compact snapshot to data/snapshots/YYYY-MM-DD.json (the
day's latest run wins; 14 days are kept) and compares the current state with
the latest snapshot from an earlier day ("since yesterday") and the
most recent one at least ~7 days old ("last 7 days"). No Claude calls.
"""

from __future__ import annotations

import hashlib
import json
import os
from collections import Counter
from datetime import datetime, timedelta, timezone

from .config import DATA_DIR, SITE_DIR

SNAP_DIR = DATA_DIR / "snapshots"
OUT_FILE = SITE_DIR / "data" / "changes.json"
KEEP = 14
EPSS_JUMP = 0.10


def _vkey(v: dict) -> str:
    return hashlib.sha1(f"{v['g']}|{v['t']}".encode()).hexdigest()[:10]


def snapshot(now: datetime, dashboard: dict, result: dict, cve_view: dict | None,
             profiles: list[dict], rw_view: dict | None, previous: dict | None, advisories: dict | None = None) -> dict:
    snap = {
        "at": now.isoformat(timespec="seconds"),
        "stats": {k: v for k, v in dashboard["stats"].items() if isinstance(v, (int, float))},
        "articles": {a["id"]: a["source"] for a in dashboard["articles"]},
        "entities": {k: len(e["articles"]) for k, e in result["entities"].items()
                     if e["type"] in ("actor", "malware", "cve")},
        "names": {k: e["name"] for k, e in result["entities"].items() if e["type"] in ("actor", "malware", "cve")},
        "stories": [{"id": s["id"], "title": s["title"], "articles": s["articles"], "sources": s["sources"]}
                    for s in dashboard["stories"]],
        "cves": {c["id"]: {"kev": bool(c["kev"]), "rw": bool(c["kev"] and c["kev"].get("ransomware")),
                           "added": (c["kev"] or {}).get("added") or "",
                           "first_poc": (c.get("timeline") or {}).get("first_poc") or "",
                           "epss": c["epss"], "poc": c["poc_count"] + len(c["exploits"])}
                 for c in (cve_view or {}).get("cves", [])},
        "actors": {a["name"]: [t["id"] for t in a["techniques_seen"]] for a in profiles},
    }
    if advisories is not None:
        snap["advisories"] = sorted({f"{a['vendor']}|{a['id']}" for a in advisories["items"]})
    elif previous and "advisories" in previous:
        snap["advisories"] = previous["advisories"]
    if rw_view is not None:
        snap["ransomware"] = {"groups": {g["name"]: g["count_30d"] for g in rw_view["groups"]},
                              "victims": sorted(_vkey(v) for v in rw_view["victims"])}
    elif previous and "ransomware" in previous:
        snap["ransomware"] = previous["ransomware"]  # source down: carry forward, don't report a drop
    return snap


def _load_snapshots() -> list[dict]:
    snaps = []
    for p in sorted(SNAP_DIR.glob("*.json")):
        try:
            snaps.append(json.loads(p.read_text()))
        except (OSError, ValueError):
            continue
    return snaps


def _pick(snaps: list[dict], now: datetime, min_age: timedelta) -> dict | None:
    old = [s for s in snaps if now - datetime.fromisoformat(s["at"]) >= min_age]
    return old[-1] if old else None


def _pick_yesterday(snaps: list[dict], now: datetime) -> dict | None:
    """The latest snapshot from an earlier day (at least 6 hours old), whatever time it was taken.

    A fixed 20-hour age missed yesterday whenever its snapshot was taken later in the day
    than this run; comparing with the previous day's snapshot is what "since yesterday" means.
    """
    old = [s for s in snaps if datetime.fromisoformat(s["at"]).date() < now.date()
           and now - datetime.fromisoformat(s["at"]) >= timedelta(hours=6)]
    return old[-1] if old else None


def diff(cur: dict, base: dict, dashboard: dict, rw_view: dict | None, tech_names: dict,
         advisories: dict | None = None) -> dict:
    hours = (datetime.fromisoformat(cur["at"]) - datetime.fromisoformat(base["at"])).total_seconds() / 3600
    arts = {a["id"]: a for a in dashboard["articles"]}
    new_articles = [a for a in cur["articles"] if a not in base["articles"]]
    new_articles.sort(key=lambda a: arts[a]["published"] if a in arts else "", reverse=True)

    base_art_story = {a: s for s in base["stories"] for a in s["articles"]}
    stories_new, stories_grown = [], []
    for s in cur["stories"]:
        prior = {base_art_story[a]["id"]: base_art_story[a] for a in s["articles"] if a in base_art_story}
        if not prior:
            stories_new.append({"id": s["id"], "title": s["title"], "sources": s["sources"]})
            continue
        old_sources = set().union(*(set(p["sources"]) for p in prior.values()))
        added = [x for x in s["sources"] if x not in old_sources]
        if added:
            stories_grown.append({"id": s["id"], "title": s["title"], "new_sources": added})

    entities_new = sorted(
        ({"key": k, "type": k.split(":", 1)[0], "name": cur["names"].get(k, k.split(":", 1)[1]), "count": n}
         for k, n in cur["entities"].items() if k not in base["entities"]),
        key=lambda e: e["count"], reverse=True)

    kev_added, rw_flagged, epss_jumps, poc_new = [], [], [], []
    base_day = base["at"][:10]
    for cid, c in cur["cves"].items():
        b = base["cves"].get(cid)
        # An old KEV entry we only just started tracking is not a new one.
        known = b is not None or c["added"] >= base_day
        if c["kev"] and known and not (b and b["kev"]):
            kev_added.append(cid)
        if c["rw"] and known and not (b and b["rw"]):
            rw_flagged.append(cid)
        if b and c["epss"] is not None and b["epss"] is not None:
            if c["epss"] - b["epss"] >= EPSS_JUMP or (b["epss"] >= 0.01 and c["epss"] >= 2 * b["epss"]):
                epss_jumps.append({"id": cid, "from": b["epss"], "to": c["epss"]})
        if c["poc"] and not (b and b["poc"]) and (b or c["first_poc"] >= base_day):
            poc_new.append({"id": cid, "count": c["poc"]})
    epss_jumps.sort(key=lambda x: x["to"] - x["from"], reverse=True)

    actor_techniques = []
    for name, techs in cur["actors"].items():
        if name not in base["actors"]:
            continue  # brand-new actors are already listed under entities_new
        added = [t for t in techs if t not in base["actors"][name]]
        if added:
            actor_techniques.append({"name": name, "techniques": [{"id": t, "name": tech_names.get(t, t)} for t in added]})

    ransomware = None
    if "ransomware" in cur and "ransomware" in base and rw_view is not None:
        seen = set(base["ransomware"]["victims"])
        fresh = [v for v in rw_view["victims"] if _vkey(v) not in seen]
        by_group = Counter(v["g"] for v in fresh)
        days = max(hours / 24, 0.5)
        surges = []
        for g, n in by_group.items():
            expected = base["ransomware"]["groups"].get(g, 0) / 30 * days
            if n >= 5 and n >= 2 * expected:
                surges.append({"name": g, "new": n, "expected": round(expected, 1)})
        ransomware = {
            "victims_new": len(fresh), "by_group": by_group.most_common(12),
            "groups_new": [g for g in by_group if g not in base["ransomware"]["groups"]],
            "surges": sorted(surges, key=lambda s: s["new"], reverse=True),
            "victims": fresh[:50],
        }

    adv_new = []
    if advisories is not None and "advisories" in base:
        seen = set(base["advisories"])
        adv_new = [f"{a['vendor']}|{a['id']}" for a in advisories["items"] if f"{a['vendor']}|{a['id']}" not in seen]
    return {
        "advisories_new": adv_new[:300],
        "baseline_at": base["at"], "hours": round(hours, 1),
        "stats_prev": base.get("stats"),  # headline numbers at the baseline run, for the stats-bar deltas
        "articles_new": len(new_articles), "articles": new_articles[:60],
        "articles_by_source": Counter(cur["articles"][a] for a in new_articles).most_common(),
        "stories_new": stories_new, "stories_grown": stories_grown,
        "entities_new": entities_new[:60],
        "cves": {"kev_added": kev_added, "ransomware": rw_flagged, "epss_jumps": epss_jumps[:20], "poc_new": poc_new[:20]},
        "actor_techniques": actor_techniques,
        "ransomware": ransomware,
    }


def build(now: datetime, dashboard: dict, result: dict, cve_view: dict | None, profiles: list[dict],
          rw_view: dict | None, tech_names: dict, advisories: dict | None = None) -> None:
    snaps = _load_snapshots()
    cur = snapshot(now, dashboard, result, cve_view, profiles, rw_view, snaps[-1] if snaps else None, advisories)
    windows = {}
    for label, age in (("1d", None), ("7d", timedelta(days=6, hours=12))):
        base = _pick_yesterday(snaps, now) if age is None else _pick(snaps, now, age)
        windows[label] = diff(cur, base, dashboard, rw_view, tech_names, advisories) if base else None
    if windows["7d"] is None and snaps:
        # Not a week of history yet: compare with the oldest snapshot we have.
        oldest = snaps[0]
        if windows["1d"] is None or oldest["at"] != windows["1d"]["baseline_at"]:
            windows["7d"] = diff(cur, oldest, dashboard, rw_view, tech_names, advisories)
        else:
            windows["7d"] = windows["1d"]
    OUT_FILE.parent.mkdir(parents=True, exist_ok=True)
    OUT_FILE.write_text(json.dumps({"generated_at": dashboard["generated_at"], "windows": windows},
                                   ensure_ascii=False, separators=(",", ":")))

    # One baseline per day. The 08:00 UK main run (TIK_SNAPSHOT=always) sets it, so each
    # morning compares 08:00 with 08:00; top-ups and manual runs only fill a missing day.
    SNAP_DIR.mkdir(parents=True, exist_ok=True)
    snap_file = SNAP_DIR / f"{now.date().isoformat()}.json"
    if os.environ.get("TIK_SNAPSHOT", "if-missing") == "always" or not snap_file.exists():
        snap_file.write_text(json.dumps(cur, separators=(",", ":")))
    for old in sorted(SNAP_DIR.glob("*.json"))[:-KEEP]:
        old.unlink()
    w = windows["1d"]
    print(f"[changes] {len(snaps)} earlier snapshots; since yesterday: "
          + (f"{w['articles_new']} articles, {len(w['stories_new'])} new stories, "
             f"{len(w['entities_new'])} new entities" if w else "no baseline yet"))
