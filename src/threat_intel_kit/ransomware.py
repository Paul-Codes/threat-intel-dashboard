"""Ransomware leak-site victims (claimed by the groups, unverified).

Primary source: ransomware.live's public victims file (no key; they ask for at
most one download per 30 minutes). Fallback: RansomLook's /api/recent, which
has no sector or country. If both fail, the previous published file is kept.

Leak-site (.onion) links are never published. No Claude calls.
"""

from __future__ import annotations

import json
import os
import re
from collections import Counter
from datetime import datetime, timedelta, timezone

import httpx

from .attack import Resolver
from .config import SITE_DIR, USER_AGENT
from .correlate import ROUNDUP_RE

RL_URL = "https://data.ransomware.live/victims.json"
RANSOMLOOK_URL = "https://www.ransomlook.io/api/recent"
OUT_FILE = SITE_DIR / "data" / "ransomware.json"            # summary: loads with the overview
VICTIMS_FILE = SITE_DIR / "data" / "ransomware_victims.json"  # the victim list: loaded when needed
DAYS = 30
MIN_REFETCH = timedelta(minutes=30)  # ransomware.live asks for at most one download per 30 minutes
UNKNOWN = {"", "not found", "unknown", "n/a", "none"}


def _date(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(value.strip().replace(" ", "T").replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _clean(text: str | None, limit: int) -> str:
    text = re.sub(r"https?://\S+|\S+\.onion\S*", "", text or "")  # no links of any kind
    text = re.sub(r"\s+", " ", text).strip()
    return text if len(text) <= limit else text[:limit].rsplit(" ", 1)[0] + "…"


def _domain(website: str | None) -> str:
    w = (website or "").strip().lower()
    w = re.sub(r"^[a-z]+://", "", w).split("/")[0]
    if not w or w.endswith(".onion") or not re.fullmatch(r"[a-z0-9.-]+\.[a-z]{2,}", w):
        return ""
    return w


def _norm(name: str) -> str:
    n = re.sub(r"[^a-z0-9]+", "", name.lower())
    n = re.sub(r"^the", "", n)
    return re.sub(r"(ransomware|ransom|team|group|leaks?|locker)$", "", n) or n


def fetch_victims() -> tuple[list[dict], str]:
    headers = {"User-Agent": USER_AGENT}
    since = datetime.now(timezone.utc) - timedelta(days=DAYS)
    local = os.environ.get("TIK_RANSOMWARE_FILE")  # dev: reuse a downloaded copy, respecting their rate limit
    if local:
        return _parse(json.loads(open(local, encoding="utf-8").read()), "ransomware.live", since)
    try:
        resp = httpx.get(RL_URL, headers=headers, timeout=120, follow_redirects=True)
        resp.raise_for_status()
        rows = resp.json()
        source = "ransomware.live"
    except (httpx.HTTPError, ValueError) as exc:
        print(f"[ransomware] ransomware.live failed ({exc}); trying RansomLook")
        resp = httpx.get(RANSOMLOOK_URL, headers=headers, timeout=60, follow_redirects=True)
        resp.raise_for_status()
        rows = resp.json()
        source = "RansomLook"
    return _parse(rows, source, since)


def _parse(rows: list[dict], source: str, since: datetime) -> tuple[list[dict], str]:
    victims = []
    for r in rows:
        found = _date(r.get("discovered"))
        if not found or found < since:
            continue
        country = (r.get("country") or "").strip().upper()
        sector = (r.get("activity") or "").strip()
        victims.append({
            "t": _clean(r.get("post_title"), 140) or "(unnamed)",
            "g": (r.get("group_name") or "unknown").strip(),
            "d": found.isoformat(timespec="seconds"),
            "p": (_date(r.get("published")) or found).date().isoformat(),
            "w": _domain(r.get("website")),
            "c": country if country.lower() not in UNKNOWN and len(country) == 2 else "Unknown",
            "s": sector if sector.lower() not in UNKNOWN else "Unknown",
            "x": _clean(r.get("description"), 240),
        })
    victims.sort(key=lambda v: v["d"], reverse=True)
    return victims, source


def _link_entities(groups: list[str], result: dict, resolver: Resolver) -> dict[str, list[str]]:
    """Map leak-site group names to our actor/malware entity keys."""
    by_norm: dict[str, list[str]] = {}
    for key, e in result["entities"].items():
        if e["type"] not in ("actor", "malware"):
            continue
        for n in [e["name"], *e.get("aliases", [])]:
            by_norm.setdefault(_norm(n), []).append(key)
    links = {}
    for g in groups:
        keys = list(dict.fromkeys(by_norm.get(_norm(g), [])))
        canon = resolver.software_entry(g) or resolver.group(g)
        if canon:
            keys += [k for k in by_norm.get(_norm(canon["name"]), []) if k not in keys]
        links[g] = keys
    return links


def _recent_copy() -> tuple[list[dict], str, str] | None:
    """The published data, if it was fetched less than MIN_REFETCH ago."""
    try:
        prev = json.loads(VICTIMS_FILE.read_text())
        fetched = datetime.fromisoformat(prev["fetched_at"])
    except (OSError, ValueError, KeyError):
        return None
    age = datetime.now(timezone.utc) - fetched
    if age >= MIN_REFETCH:
        return None
    since = (datetime.now(timezone.utc) - timedelta(days=DAYS)).isoformat()
    print(f"[ransomware] reusing data fetched {int(age.total_seconds() // 60)} minutes ago "
          f"(source asks for at most one download per 30 minutes)")
    return [v for v in prev["victims"] if v["d"] >= since], prev["source"], prev["fetched_at"]


def build_view(result: dict, resolver: Resolver, cve_records: list[dict]) -> dict | None:  # noqa: C901
    recent = _recent_copy()
    if recent:
        victims, source, fetched_at = recent
    else:
        try:
            victims, source = fetch_victims()
        except (httpx.HTTPError, ValueError) as exc:
            print(f"[ransomware] both sources failed ({exc}); keeping previous data")
            return None
        fetched_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    today = datetime.now(timezone.utc).date()
    per: dict[str, dict] = {}
    for v in victims:
        age = (today - datetime.fromisoformat(v["d"]).date()).days
        g = per.setdefault(v["g"], {"activity": [0] * DAYS, "sectors": Counter(), "countries": Counter(),
                                    "last": v["d"]})
        if 0 <= age < DAYS:
            g["activity"][DAYS - 1 - age] += 1
        g["sectors"][v["s"]] += 1
        g["countries"][v["c"]] += 1

    links = _link_entities(list(per), result, resolver)
    # CVEs tied to a group only via focused reporting: not roundups or stats
    # reports, and at most five CVEs in the article.
    score = {c["id"]: c["score"] for c in cve_records}
    focused_cves: dict[str, Counter] = {}
    for art, _ext, _published, norm in result["items"]:
        if ROUNDUP_RE.search(art["title"]) or not 0 < len(norm["cve"]) <= 5:
            continue
        for etype in ("actor", "malware"):
            for name in norm[etype]:
                focused_cves.setdefault(f"{etype}:{name}", Counter()).update(norm["cve"].keys())
    entities = result["entities"]
    groups = []
    for name, g in per.items():
        act = g["activity"]
        keys = links.get(name, [])
        arts = []
        for k in keys:
            for a in entities[k]["articles"]:
                if a not in arts:
                    arts.append(a)
        cve_hits = Counter()
        for k in keys:
            cve_hits.update(focused_cves.get(k, {}))
        cves = [c for c, _ in sorted(cve_hits.items(), key=lambda x: (-x[1], -score.get(x[0], 0)))][:10]
        groups.append({
            "name": name,
            "count_30d": sum(act), "count_7d": sum(act[-7:]), "prev_7d": sum(act[-14:-7]),
            "activity": act, "last": g["last"],
            "sectors": g["sectors"].most_common(8), "countries": g["countries"].most_common(8),
            "entities": keys, "articles": arts[:20], "cves": cves,
            "url": f"https://www.ransomware.live/group/{name}",
        })
    groups.sort(key=lambda g: (g["count_7d"], g["count_30d"]), reverse=True)
    daily = [0] * DAYS
    for g in groups:
        daily = [a + b for a, b in zip(daily, g["activity"])]
    print(f"[ransomware] {len(victims)} victims in {DAYS}d from {len(groups)} groups ({source}); "
          f"{sum(1 for g in groups if g['entities'])} groups linked to news entities")
    return {
        "source": source, "fetched_at": fetched_at,
        "source_url": "https://www.ransomware.live/" if source == "ransomware.live" else "https://www.ransomlook.io/",
        "days": DAYS, "daily": daily,
        "sectors": Counter(v["s"] for v in victims).most_common(15),
        "countries": Counter(v["c"] for v in victims).most_common(15),
        "groups": groups, "victims": victims,
    }


def write(view: dict | None, generated_at: str) -> None:
    """Two files: a small summary for the overview and the full victim list for the pages that need it."""
    if view is None:
        return  # keep the last good files
    OUT_FILE.parent.mkdir(parents=True, exist_ok=True)
    victims = view["victims"]
    summary = {k: v for k, v in view.items() if k != "victims"}
    summary["victims_total"] = len(victims)
    summary["victims_7d"] = sum(view["daily"][-7:])  # same calendar-day basis as the charts and trends
    OUT_FILE.write_text(json.dumps({"generated_at": generated_at, **summary}, ensure_ascii=False, separators=(",", ":")))
    VICTIMS_FILE.write_text(json.dumps({"generated_at": generated_at, "source": view["source"],
                                        "fetched_at": view["fetched_at"], "victims": victims},
                                       ensure_ascii=False, separators=(",", ":")))

