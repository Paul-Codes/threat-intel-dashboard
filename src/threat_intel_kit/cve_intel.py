"""CVE intelligence: EPSS, NVD (CVSS, products), public exploits/PoCs, timelines.

No Claude calls here. Sources (all free, no key required):
- FIRST EPSS API: exploit-prediction probability, refreshed daily
- NVD API 2.0: CVSS, description, CWE, affected products (cached 7 days)
  Optional NVD_API_KEY env var raises the rate limit 10x.
- Exploit-DB (GitLab CSV): public exploits with publish dates
- PoC-in-GitHub (nomi-sec): GitHub proof-of-concept repos with creation dates
- CISA KEV (already collected): exploited in the wild, ransomware use
"""

from __future__ import annotations

import csv
import io
import json
import os
import re
import time
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone

import httpx

from .config import DATA_DIR, USER_AGENT

CACHE_FILE = DATA_DIR / "cve_cache.json"
EPSS_URL = "https://api.first.org/data/v1/epss"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
EXPLOITDB_CSV = "https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv"
POC_URL = "https://raw.githubusercontent.com/nomi-sec/PoC-in-GitHub/master/{year}/{cve}.json"

NVD_TTL_DAYS = 7
POC_TTL_DAYS = 2
NVD_MAX_PER_RUN = int(os.environ.get("TIK_NVD_MAX", "60"))
CVE_RE = re.compile(r"^CVE-(\d{4})-\d{4,7}$")
EXPLOITED_RE = re.compile(
    r"exploited in the wild|actively exploited|active exploitation|under (active )?attack|"
    r"zero-day|0-day|exploitation (attempts|activity)|being exploited|hackers exploit|exploit(ed|ing) ",
    re.IGNORECASE)
# Denials such as "no evidence of active exploitation" or "not observed in the wild". Only
# evidence-type words may sit in between, so "no patch for an actively exploited flaw" still counts.
NOT_EXPLOITED_RE = re.compile(
    r"(?:\b(?:no|not|never|without|unaware of)|n['\u2019]t)"
    r"(?:\s+(?:been|be|being|aware|of|any|known|public|publicly|direct|evidence|indications?|signs?|reports?|reported|"
    r"as|that|it|is|was|were|has|have|had|active|actively|yet|observed|seen|currently|found|confirmed|listed|under|"
    r"the|successful|malicious|widespread))*"
    r"\s+(?:in[- ]the[- ]wild\s+)?(?:exploit\w*(?:\s+(?:attempts|activity))?(?:\s+in[- ]the[- ]wild)?|in[- ]the[- ]wild|attack)",
    re.IGNORECASE)


def reports_exploitation(text: str) -> bool:
    """True if the text says a flaw is being exploited, ignoring statements that it isn't."""
    return bool(EXPLOITED_RE.search(NOT_EXPLOITED_RE.sub(" ", text)))


HEADERS = {"User-Agent": USER_AGENT}


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _age_days(iso: str | None) -> float:
    if not iso:
        return 1e9
    try:
        dt = datetime.fromisoformat(iso)
    except ValueError:
        return 1e9
    return (_now() - (dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc))).total_seconds() / 86400


def load_cache() -> dict:
    if CACHE_FILE.exists():
        return json.loads(CACHE_FILE.read_text())
    return {"cves": {}, "epss_date": None}


def save_cache(cache: dict) -> None:
    CACHE_FILE.write_text(json.dumps(cache, indent=1, sort_keys=True, ensure_ascii=False))


# ---------------------------------------------------------------- fetchers --

def fetch_epss(cves: list[str]) -> dict[str, dict]:
    out: dict[str, dict] = {}
    for i in range(0, len(cves), 100):
        chunk = cves[i:i + 100]
        try:
            r = httpx.get(EPSS_URL, params={"cve": ",".join(chunk)}, headers=HEADERS, timeout=30)
            r.raise_for_status()
            for row in r.json().get("data", []):
                out[row["cve"]] = {"score": float(row["epss"]), "percentile": float(row["percentile"]),
                                   "date": row.get("date")}
        except (httpx.HTTPError, ValueError, KeyError) as exc:
            print(f"[epss] batch failed: {exc}")
    return out


def _cvss(metrics: dict) -> dict | None:
    for key, version in (("cvssMetricV40", "4.0"), ("cvssMetricV31", "3.1"),
                         ("cvssMetricV30", "3.0"), ("cvssMetricV2", "2.0")):
        rows = [m for m in metrics.get(key, []) if "cvssData" in m]
        if not rows:
            continue
        m = next((x for x in rows if x.get("type") == "Primary"), rows[0])
        data = m["cvssData"]
        return {"version": version, "score": data.get("baseScore"),
                "severity": data.get("baseSeverity") or m.get("baseSeverity"),
                "vector": data.get("vectorString")}
    return None


def _products(cve: dict) -> list[dict]:
    seen: dict[tuple, dict] = {}
    for aff in cve.get("affected", []) or []:
        for d in aff.get("affectedData", []):
            v, p = (d.get("vendor") or "").strip(), (d.get("product") or "").strip()
            if v or p:
                seen.setdefault((v.lower(), p.lower()), {"vendor": v, "product": p})
    if not seen:
        for conf in cve.get("configurations", []) or []:
            for node in conf.get("nodes", []):
                for m in node.get("cpeMatch", []):
                    if not m.get("vulnerable"):
                        continue
                    parts = m.get("criteria", "").split(":")
                    if len(parts) > 4:
                        v, p = parts[3].replace("_", " "), parts[4].replace("_", " ")
                        seen.setdefault((v.lower(), p.lower()), {"vendor": v, "product": p})
    return list(seen.values())[:12]


def fetch_nvd(cve_id: str, api_key: str | None) -> dict | None:
    """Returns parsed NVD data, {} if NVD has no record yet, None on error."""
    headers = dict(HEADERS)
    if api_key:
        headers["apiKey"] = api_key
    try:
        r = httpx.get(NVD_URL, params={"cveId": cve_id}, headers=headers, timeout=30)
        if r.status_code == 404:
            return {}
        r.raise_for_status()
        vulns = r.json().get("vulnerabilities", [])
    except (httpx.HTTPError, ValueError) as exc:
        print(f"[nvd] {cve_id}: {exc}")
        return None
    if not vulns:
        return {}
    c = vulns[0]["cve"]
    desc = next((d["value"] for d in c.get("descriptions", []) if d.get("lang") == "en"), "")
    cwes = sorted({d["value"] for w in c.get("weaknesses", []) for d in w.get("description", [])
                   if d.get("value", "").startswith("CWE-")})
    return {
        "published": c.get("published"),
        "status": c.get("vulnStatus"),
        "description": desc[:1200],
        "cvss": _cvss(c.get("metrics", {})),
        "cwes": cwes[:4],
        "products": _products(c),
    }


def fetch_exploitdb() -> dict[str, list[dict]]:
    """CVE -> public exploits from the Exploit-DB index (one ~10 MB download)."""
    try:
        r = httpx.get(EXPLOITDB_CSV, headers=HEADERS, timeout=120, follow_redirects=True)
        r.raise_for_status()
    except httpx.HTTPError as exc:
        print(f"[exploitdb] download failed: {exc}")
        return {}
    index: dict[str, list[dict]] = defaultdict(list)
    for row in csv.DictReader(io.StringIO(r.text)):
        codes = row.get("codes") or ""
        for code in codes.split(";"):
            code = code.strip().upper()
            if CVE_RE.match(code):
                index[code].append({
                    "id": row["id"], "title": (row.get("description") or "")[:200],
                    "date": row.get("date_published"), "type": row.get("type"),
                    "platform": row.get("platform"), "verified": row.get("verified") == "1",
                })
    return index


def fetch_pocs(cve_id: str) -> list[dict] | None:
    m = CVE_RE.match(cve_id)
    if not m:
        return []
    try:
        r = httpx.get(POC_URL.format(year=m.group(1), cve=cve_id), headers=HEADERS, timeout=20)
        if r.status_code == 404:
            return []
        r.raise_for_status()
        repos = r.json()
    except (httpx.HTTPError, ValueError):
        return None
    out = []
    for repo in repos:
        url = repo.get("html_url") or ""
        if not url.startswith("https://github.com/"):
            continue
        out.append({"repo": repo.get("full_name"), "url": url, "created": repo.get("created_at"),
                    "stars": repo.get("stargazers_count", 0),
                    "description": (repo.get("description") or "")[:160]})
    out.sort(key=lambda p: (-(p["stars"] or 0), p["created"] or ""))
    return out


# ------------------------------------------------------------- enrichment --

def enrich(cve_ids: list[str], cache: dict) -> dict:
    """Refresh cached EPSS/NVD/PoC data for the given CVEs. Returns stats."""
    stats = Counter()
    cves = cache.setdefault("cves", {})
    today = _now().date().isoformat()

    if cache.get("epss_date") != today or any("epss" not in cves.get(c, {}) for c in cve_ids):
        epss = fetch_epss(cve_ids)
        for c in cve_ids:
            entry = cves.setdefault(c, {})
            if c in epss:
                entry["epss"] = epss[c]
                # keep a small history for trend arrows
                hist = entry.setdefault("epss_history", {})
                hist[epss[c]["date"] or today] = epss[c]["score"]
                for old in sorted(hist)[:-14]:
                    del hist[old]
        cache["epss_date"] = today
        stats["epss"] = len(epss)

    api_key = os.environ.get("NVD_API_KEY") or None
    delay = 0.7 if api_key else 6.5  # NVD allows 50 or 5 requests per 30 s
    due = [c for c in cve_ids if _age_days(cves.get(c, {}).get("nvd_fetched")) > NVD_TTL_DAYS]
    # Newest CVE IDs first: they matter most and are least likely cached.
    due.sort(key=lambda c: tuple(int(x) for x in c.split("-")[1:]), reverse=True)
    for i, c in enumerate(due[:NVD_MAX_PER_RUN]):
        if i:
            time.sleep(delay)
        data = fetch_nvd(c, api_key)
        if data is None:
            stats["nvd_error"] += 1
            continue
        entry = cves.setdefault(c, {})
        entry["nvd"] = data
        entry["nvd_fetched"] = _now().isoformat()
        stats["nvd"] += 1
    stats["nvd_deferred"] = max(0, len(due) - NVD_MAX_PER_RUN)

    for c in cve_ids:
        entry = cves.setdefault(c, {})
        if _age_days(entry.get("pocs_fetched")) > POC_TTL_DAYS:
            pocs = fetch_pocs(c)
            if pocs is not None:
                entry["pocs"] = pocs[:15]
                entry["pocs_fetched"] = _now().isoformat()
                stats["poc_checked"] += 1

    # drop CVEs we no longer track for 60 days
    keep = set(cve_ids)
    for c in list(cves):
        if c not in keep and _age_days(cves[c].get("last_tracked")) > 60:
            del cves[c]
    for c in cve_ids:
        cves[c]["last_tracked"] = _now().isoformat()
    return dict(stats)


def _min_date(*values: str | None) -> str | None:
    dates = [v[:10] for v in values if v]
    return min(dates) if dates else None


def build_cve_view(cve_ids: list[str], cache: dict, exploitdb: dict, kev: list[dict],
                   entities: dict, articles_by_id: dict, roundup_ids: set[str]) -> dict:
    """Assemble the per-CVE intelligence records and vendor trends for the site."""
    kev_by = {k["cve"]: k for k in kev}
    now = _now()
    week_ago = (now - timedelta(days=7)).date().isoformat()
    month_ago = (now - timedelta(days=30)).date().isoformat()
    records = []
    for c in cve_ids:
        entry = cache["cves"].get(c, {})
        nvd = entry.get("nvd") or {}
        ent = entities.get(f"cve:{c}")
        # NVD returned no record (entry["nvd"] == {}) and KEV doesn't list it either:
        # possibly a typo or hallucinated ID, or simply too new for NVD.
        nvd_checked = "nvd" in entry and entry.get("nvd") is not None
        unverified = nvd_checked and not entry["nvd"] and c not in kev_by
        art_ids = ent["articles"] if ent else []
        arts = [articles_by_id[a] for a in art_ids if a in articles_by_id]

        # Who is mentioned alongside this CVE (non-roundup articles only)?
        actors, malware = Counter(), Counter()
        exploited_reported, first_exploit_report = False, None
        for a in arts:
            text = f"{a['title']} {(a.get('extraction') or {}).get('summary', '')}"
            if reports_exploitation(text):
                exploited_reported = True
                first_exploit_report = _min_date(first_exploit_report, a.get("published"))
            if a["id"] in roundup_ids:
                continue
            for key in a.get("entity_keys", []):
                kind, name = key.split(":", 1)
                if kind == "actor":
                    actors[name] += 1
                elif kind == "malware":
                    malware[name] += 1

        edb = exploitdb.get(c, [])
        pocs = entry.get("pocs") or []
        k = kev_by.get(c)
        first_poc = _min_date(*(e["date"] for e in edb), *(p["created"] for p in pocs))
        timeline = {
            "disclosed": (nvd.get("published") or "")[:10] or None,
            "first_poc": first_poc,
            "exploited": _min_date(k["added"] if k else None, first_exploit_report),
            "kev_added": k["added"] if k else None,
        }
        epss = entry.get("epss") or {}
        hist = entry.get("epss_history") or {}
        hist_vals = [hist[d] for d in sorted(hist)]
        epss_trend = round(hist_vals[-1] - hist_vals[0], 4) if len(hist_vals) > 1 else 0.0
        cvss = nvd.get("cvss") or {}
        mentions_30d = len(art_ids)
        mentions_7d = ent["count_7d"] if ent else 0

        # Ranking: exploit likelihood, confirmed exploitation, *current* activity
        # (recent KEV additions and this week's mentions), PoCs, severity.
        kev_recent = bool(k and k["added"] >= month_ago)
        score = (
            40 * (epss.get("score") or 0)
            + (25 if k else 0) + (10 if k and k.get("ransomware") else 0)
            + (20 if kev_recent else 0)
            + (6 if exploited_reported and not k else 0)
            + min(mentions_30d, 5) * 2 + min(mentions_7d, 5) * 4
            + (8 if (edb or pocs) else 0)
            + (cvss.get("score") or 0) * 0.8
            - (15 if unverified else 0)  # unknown to NVD and KEV: rank it below confirmed CVEs
        )
        records.append({
            "id": c,
            "score": round(score, 2),
            "epss": epss.get("score"), "epss_percentile": epss.get("percentile"), "epss_trend": epss_trend,
            "cvss": cvss or None,
            "description": nvd.get("description", ""),
            "cwes": nvd.get("cwes", []),
            "nvd_status": nvd.get("status"),
            "nvd_checked": nvd_checked, "unverified": unverified,
            "products": nvd.get("products", []),
            "kev": k,
            "exploited_reported": exploited_reported or bool(k),
            "exploits": [{"source": "Exploit-DB", "id": e["id"], "title": e["title"], "date": e["date"],
                          "type": e["type"], "verified": e["verified"],
                          "url": f"https://www.exploit-db.com/exploits/{int(e['id'])}"} for e in edb[:10]],
            "pocs": pocs[:8],
            "poc_count": len(pocs) + len(edb),
            "timeline": timeline,
            "mentions_30d": mentions_30d, "mentions_7d": mentions_7d,
            "sources": sorted(ent["sources"]) if ent else (["CISA KEV"] if k else []),
            "actors": [n for n, _ in actors.most_common(8)],
            "malware": [n for n, _ in malware.most_common(8)],
            "articles": art_ids[:25],
        })
    records.sort(key=lambda r: r["score"], reverse=True)

    # Trending vendors/products by exploited CVEs (KEV + articles reporting exploitation).
    vendors: dict[str, dict] = {}
    for r in records:
        if not r["exploited_reported"]:
            continue
        exploited_on = r["timeline"]["exploited"] or ""
        pairs = ([(r["kev"]["vendor"], r["kev"]["product"])] if r["kev"]
                 else [(p["vendor"], p["product"]) for p in r["products"][:2]])
        for vendor, product in pairs:
            if not vendor:
                continue
            v = vendors.setdefault(vendor.lower(), {"vendor": vendor, "products": Counter(), "cves": [],
                                                    "exploited_7d": 0, "exploited_30d": 0, "ransomware": 0})
            if r["id"] not in v["cves"]:
                v["cves"].append(r["id"])
                v["exploited_30d"] += exploited_on >= month_ago or not exploited_on
                v["exploited_7d"] += exploited_on >= week_ago
                v["ransomware"] += bool(r["kev"] and r["kev"].get("ransomware"))
            if product:
                v["products"][product] += 1
    vendor_list = sorted(
        ({**v, "products": [p for p, _ in v["products"].most_common(5)]} for v in vendors.values()),
        key=lambda v: (v["exploited_7d"], v["exploited_30d"], len(v["cves"])), reverse=True)
    return {"cves": records, "vendors": vendor_list[:25]}
