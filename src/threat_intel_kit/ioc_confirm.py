"""Confirm our indicators against outside sources (look-ups only, never imports).

- abuse.ch ThreatFox, URLhaus and MalwareBazaar: needs ABUSECH_AUTH_KEY (free).
- AlienVault OTX: optional, needs OTX_API_KEY (free).
- Vendor IOC repositories on GitHub (ESET, Unit 42): no key; GITHUB_TOKEN, if
  present, only raises GitHub's rate limit.

Only indicators already found in public reporting are looked up, a few per run,
and each answer is cached for a week. Results feed the confidence score and link
back to the source; the sources' own indicator lists are not republished.
"""

from __future__ import annotations

import json
import os
import re
import time
from datetime import datetime, timedelta, timezone
from urllib.parse import quote

import httpx

from .config import DATA_DIR, USER_AGENT

CACHE_FILE = DATA_DIR / "ioc_confirm.json"
VENDOR_FILE = DATA_DIR / "vendor_iocs.json"
TTL_DAYS = 7
MAX_LOOKUPS = int(os.environ.get("TIK_MAX_IOC_LOOKUPS", "100"))  # per source, per run
PAUSE = 0.4  # seconds between calls: polite, well inside fair use

THREATFOX = "https://threatfox-api.abuse.ch/api/v1/"
URLHAUS = "https://urlhaus-api.abuse.ch/v1/"
BAZAAR = "https://mb-api.abuse.ch/api/v1/"
OTX = "https://otx.alienvault.com/api/v1/indicators/"
VENDOR_REPOS = ["eset/malware-ioc", "PaloAltoNetworks/Unit42-timely-threat-intel"]
VENDOR_DAYS = 60

IOC_TOKEN_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9.\-\[\]:/_%?=&@]{5,}")


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _load(path, default):
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError):
        return default


# ---------------------------------------------------------------- abuse.ch ----

def _threatfox(client: httpx.Client, key: str, kind: str, value: str) -> dict | None:
    # ThreatFox stores IPs as ip:port, so IPs use a wildcard search filtered to this address.
    body = {"query": "search_ioc", "search_term": value, "exact_match": kind != "ip"}
    r = client.post(THREATFOX, json=body, headers={"Auth-Key": key})
    r.raise_for_status()
    j = r.json()
    if j.get("query_status") != "ok" or not isinstance(j.get("data"), list):
        return None
    hits = [d for d in j["data"] if d.get("ioc") == value or (kind == "ip" and str(d.get("ioc", "")).startswith(value + ":"))]
    if not hits:
        return None
    best = max(hits, key=lambda d: d.get("confidence_level") or 0)
    return {"id": best.get("id"), "confidence": best.get("confidence_level"), "malware": best.get("malware_printable"),
            "threat": best.get("threat_type"), "first_seen": best.get("first_seen"),
            "url": f"https://threatfox.abuse.ch/ioc/{best.get('id')}/"}


def _urlhaus(client: httpx.Client, key: str, kind: str, value: str) -> dict | None:
    if kind == "url":
        r = client.post(URLHAUS + "url/", data={"url": value}, headers={"Auth-Key": key})
    elif kind in ("domain", "ip"):
        r = client.post(URLHAUS + "host/", data={"host": value}, headers={"Auth-Key": key})
    else:
        return None
    r.raise_for_status()
    j = r.json()
    status = j.get("query_status") or j.get("query_staus")
    if status != "ok":
        return None
    return {"url": j.get("urlhaus_reference"), "threat": j.get("threat"), "status": j.get("url_status"),
            "url_count": j.get("url_count"), "first_seen": j.get("date_added") or j.get("firstseen")}


def _bazaar(client: httpx.Client, key: str, kind: str, value: str) -> dict | None:
    if kind != "hash":
        return None
    r = client.post(BAZAAR, data={"query": "get_info", "hash": value}, headers={"Auth-Key": key})
    r.raise_for_status()
    j = r.json()
    if j.get("query_status") != "ok" or not j.get("data"):
        return None
    d = j["data"][0]
    return {"signature": d.get("signature"), "first_seen": d.get("first_seen"), "file_type": d.get("file_type"),
            "url": f"https://bazaar.abuse.ch/sample/{d.get('sha256_hash')}/"}


# --------------------------------------------------------------------- OTX ----

def _otx_type(rec: dict) -> str | None:
    return {"ip": "IPv6" if rec["subtype"] == "IPv6" else "IPv4", "domain": "domain",
            "url": "url", "hash": "file"}.get(rec["kind"])


def _otx(client: httpx.Client, key: str, rec: dict) -> dict | None:
    t = _otx_type(rec)
    if not t:
        return None
    r = client.get(OTX + f"{t}/{quote(rec['value'], safe='')}/general", headers={"X-OTX-API-KEY": key})
    if r.status_code == 404:
        return None
    r.raise_for_status()
    count = ((r.json().get("pulse_info") or {}).get("count")) or 0
    if not count:
        return None
    return {"pulses": count, "url": f"https://otx.alienvault.com/indicator/{t.lower()}/{quote(rec['value'], safe='')}"}


# ----------------------------------------------------------- vendor repos ----

def refresh_vendor_index(client: httpx.Client) -> dict:
    """Index indicator-like tokens from files changed in the last ~60 days of each vendor repo."""
    idx = _load(VENDOR_FILE, {})
    if "refs" not in idx:  # compact format: each value points at an index into refs
        idx = {"repos": {}, "refs": [], "values": {}}
    headers = {"Accept": "application/vnd.github+json", "User-Agent": USER_AGENT}
    if os.environ.get("GITHUB_TOKEN"):
        headers["Authorization"] = f"Bearer {os.environ['GITHUB_TOKEN']}"
    since = (_now() - timedelta(days=VENDOR_DAYS)).strftime("%Y-%m-%dT%H:%M:%SZ")
    for repo in VENDOR_REPOS:
        state = idx["repos"].setdefault(repo, {"commits": []})
        try:
            r = client.get(f"https://api.github.com/repos/{repo}/commits", params={"since": since, "per_page": 40},
                           headers=headers)
            r.raise_for_status()
            new = [c["sha"] for c in r.json() if c["sha"] not in state["commits"]][:25]
            for sha in new:
                c = client.get(f"https://api.github.com/repos/{repo}/commits/{sha}", headers=headers)
                c.raise_for_status()
                for f in c.json().get("files", [])[:30]:
                    if f.get("status") == "removed" or not f.get("raw_url") or f.get("changes", 0) > 20000:
                        continue
                    raw = client.get(f["raw_url"], headers={"User-Agent": USER_AGENT})
                    if raw.status_code != 200 or len(raw.content) > 2_000_000:
                        continue
                    idx["refs"].append(f"{repo}/blob/{sha}/{f['filename']}")
                    ref = len(idx["refs"]) - 1
                    for tok in IOC_TOKEN_RE.findall(raw.text):
                        v = tok.replace("[.]", ".").replace("[:]", ":").replace("hxxp", "http").strip(".,;:").lower()
                        if len(v) >= 6:
                            idx["values"][v] = ref
                state["commits"].append(sha)
            state["commits"] = state["commits"][-500:]
        except (httpx.HTTPError, ValueError, KeyError) as exc:
            print(f"[iocs] vendor repo {repo}: {exc}")
    # Keep the index bounded (newest entries win).
    if len(idx["values"]) > 60_000:
        idx["values"] = dict(list(idx["values"].items())[-60_000:])
    VENDOR_FILE.write_text(json.dumps(idx, separators=(",", ":")))
    return idx


# ---------------------------------------------------------------- confirm ----

def _log_error(source: str, rec: dict, exc: Exception, stats: dict) -> None:
    """Print the first few look-up errors with their cause (never the key)."""
    if stats["errors"] > 5:
        return
    code = getattr(getattr(exc, "response", None), "status_code", None)
    print(f"[iocs] {source} look-up failed for a {rec['kind']} ({'HTTP ' + str(code) if code else type(exc).__name__})")


def make_confirmer():
    """Returns confirm(iocs) -> {key: confirmation}, using whichever sources are configured."""
    abuse_key = os.environ.get("ABUSECH_AUTH_KEY", "").strip()
    otx_key = os.environ.get("OTX_API_KEY", "").strip()

    def confirm(iocs: list[dict]) -> dict:
        cache = _load(CACHE_FILE, {})
        fresh_after = (_now() - timedelta(days=TTL_DAYS)).isoformat()
        stats = {"threatfox": 0, "urlhaus": 0, "bazaar": 0, "otx": 0, "vendor": 0, "errors": 0}
        with httpx.Client(timeout=30, headers={"User-Agent": USER_AGENT}, follow_redirects=True) as client:
            vidx = refresh_vendor_index(client)
            refs = vidx["refs"]
            vendor = {v: f"https://github.com/{refs[i]}" for v, i in vidx["values"].items() if i < len(refs)}
            budget = {"abuse": MAX_LOOKUPS if abuse_key else 0, "otx": MAX_LOOKUPS if otx_key else 0}
            # Newest and most-mentioned first, so a capped run checks what matters.
            for rec in sorted(iocs, key=lambda r: (r["last_seen"], len(r["sources"])), reverse=True):
                key = f"{rec['kind']}:{rec['value']}"
                entry = cache.setdefault(key, {})
                hit = vendor.get(rec["value"].lower())
                entry["vendor"] = {"url": hit} if hit else None
                if hit:
                    stats["vendor"] += 1
                if abuse_key and budget["abuse"] > 0 and entry.get("abuse_checked", "") < fresh_after:
                    budget["abuse"] -= 1
                    try:
                        entry["threatfox"] = _threatfox(client, abuse_key, rec["kind"], rec["value"])
                        time.sleep(PAUSE)
                        entry["urlhaus"] = _urlhaus(client, abuse_key, rec["kind"], rec["value"])
                        time.sleep(PAUSE)
                        entry["bazaar"] = _bazaar(client, abuse_key, rec["kind"], rec["value"])
                        entry["abuse_checked"] = _now().isoformat()
                    except (httpx.HTTPError, ValueError) as exc:
                        stats["errors"] += 1
                        _log_error("abuse.ch", rec, exc, stats)
                        if getattr(getattr(exc, "response", None), "status_code", None) in (401, 403):
                            print("[iocs] abuse.ch rejected the Auth-Key; skipping abuse.ch this run")
                            budget["abuse"] = 0
                if otx_key and budget["otx"] > 0 and entry.get("otx_checked", "") < fresh_after:
                    budget["otx"] -= 1
                    try:
                        entry["otx"] = _otx(client, otx_key, rec)
                        entry["otx_checked"] = _now().isoformat()
                        time.sleep(PAUSE)
                    except (httpx.HTTPError, ValueError) as exc:
                        stats["errors"] += 1
                        _log_error("OTX", rec, exc, stats)
                        if getattr(getattr(exc, "response", None), "status_code", None) in (401, 403):
                            print("[iocs] OTX rejected the API key; skipping OTX this run")
                            budget["otx"] = 0
                for s in ("threatfox", "urlhaus", "bazaar", "otx"):
                    if entry.get(s):
                        stats[s] += 1
        # Drop cache entries for indicators we no longer publish.
        live = {f"{r['kind']}:{r['value']}" for r in iocs}
        cache = {k: v for k, v in cache.items() if k in live}
        CACHE_FILE.write_text(json.dumps(cache, indent=0, ensure_ascii=False))
        sources = ["vendor repos"] + (["abuse.ch"] if abuse_key else []) + (["OTX"] if otx_key else [])
        print(f"[iocs] confirmation via {', '.join(sources)}: {stats}")
        return {k: {s: v.get(s) for s in ("threatfox", "urlhaus", "bazaar", "otx", "vendor") if v.get(s)}
                for k, v in cache.items()}

    return confirm
