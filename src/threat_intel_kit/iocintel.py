"""Indicator quality: shared-infrastructure allowlist, confidence, expiry, roles.

Everything here is rule-based and explainable: each indicator carries the
reasons behind its confidence score. Outside sources (abuse.ch, OTX, vendor
GitHub repos) only *confirm* indicators we already found in public reporting;
their own indicator lists are never imported or republished.
"""

from __future__ import annotations

import io
import ipaddress
import json
import os
import time
import zipfile
from collections import Counter
from datetime import datetime, timedelta, timezone

import httpx

from .config import DATA_DIR, USER_AGENT

ALLOWLIST_FILE = DATA_DIR / "allowlist.json"
TLD_FILE = DATA_DIR / "tlds.txt"
TLD_URL = "https://data.iana.org/TLD/tlds-alpha-by-domain.txt"
# Used only if the IANA list can't be fetched: common file extensions that are not TLDs.
FILE_EXTENSIONS = {"exe", "dll", "bat", "cmd", "ps1", "vbs", "txt", "doc", "docx", "xls", "xlsx", "msi", "conf",
                   "cfg", "ini", "log", "dat", "bin", "tmp", "lnk", "hta", "jar", "py", "sh", "iso", "img", "json",
                   "xml", "html", "htm", "php", "aspx", "jsp", "pdf", "rar", "7z", "gz", "tar", "sys", "scr", "pif"}
_tlds: set[str] | None = None


def valid_tld(host: str) -> bool:
    """True if the host ends in a real top-level domain (IANA list, refreshed monthly)."""
    global _tlds
    if _tlds is None:
        text = ""
        if TLD_FILE.exists() and time.time() - TLD_FILE.stat().st_mtime < 30 * 24 * 3600:
            text = TLD_FILE.read_text()
        else:
            try:
                r = httpx.get(TLD_URL, headers={"User-Agent": USER_AGENT}, timeout=30, follow_redirects=True)
                r.raise_for_status()
                text = r.text
                TLD_FILE.parent.mkdir(parents=True, exist_ok=True)
                TLD_FILE.write_text(text)
            except httpx.HTTPError as exc:
                print(f"[iocs] IANA TLD list unavailable ({exc}); using the file-extension fallback")
                text = TLD_FILE.read_text() if TLD_FILE.exists() else ""
        _tlds = {l.strip().lower() for l in text.splitlines() if l.strip() and not l.startswith("#")}
    tld = host.lower().rstrip(".").rsplit(".", 1)[-1]
    return tld in _tlds if _tlds else tld not in FILE_EXTENSIONS
ALLOWLIST_MAX_AGE = 7 * 24 * 3600
TOP_DOMAINS = 10_000
MIN_CONFIDENCE = int(os.environ.get("TIK_IOC_MIN_CONFIDENCE", "60"))

# Days an indicator stays valid after it was last reported.
EXPIRY_DAYS = {"ip": 14, "url": 30, "domain": 60, "email": 60, "hash": 180}
BASE_SCORE = {"hash": 50, "url": 40, "domain": 35, "email": 35, "ip": 30}
MALICIOUS_ROLES = {"c2", "payload_delivery", "phishing", "exfiltration"}
ROLE_LABEL = {"c2": "C2", "payload_delivery": "Payload / download", "phishing": "Phishing",
              "exfiltration": "Exfiltration", "scanner_or_bruteforce": "Scanner / brute force",
              "compromised_or_legitimate": "Compromised or legitimate", "sinkhole": "Sinkhole", "unknown": "Unknown"}

CLOUD_SOURCES = {
    "AWS": "https://ip-ranges.amazonaws.com/ip-ranges.json",
    "Google": "https://www.gstatic.com/ipranges/goog.json",
    "Google Cloud": "https://www.gstatic.com/ipranges/cloud.json",
    "Cloudflare v4": "https://www.cloudflare.com/ips-v4",
    "Cloudflare v6": "https://www.cloudflare.com/ips-v6",
}
TRANCO_URL = "https://tranco-list.eu/top-1m.csv.zip"
# Second-level labels under which registrable domains have three labels.
MULTI_SLD = {"co", "com", "net", "org", "gov", "ac", "edu", "ne", "or", "go"}
SINKHOLE_HINTS = ("sinkhole", "sinkdns", "shadowserver")


def _registrable(host: str) -> str:
    parts = host.lower().strip(".").split(".")
    if len(parts) >= 3 and parts[-2] in MULTI_SLD and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _fetch_allowlist() -> dict:
    headers = {"User-Agent": USER_AGENT}
    cidrs: dict[str, list[str]] = {}
    for name, url in CLOUD_SOURCES.items():
        try:
            r = httpx.get(url, headers=headers, timeout=60, follow_redirects=True)
            r.raise_for_status()
            if url.endswith(".json"):
                j = r.json()
                nets = [p.get("ip_prefix") or p.get("ipv4Prefix") or p.get("ipv6Prefix")
                        for p in j.get("prefixes", [])] + [p.get("ipv6_prefix") for p in j.get("ipv6_prefixes", [])]
            else:
                nets = r.text.split()
            cidrs[name.split(" v")[0]] = sorted({n for n in nets if n})
        except (httpx.HTTPError, ValueError) as exc:
            print(f"[iocs] allowlist source {name} failed: {exc}")
    domains: list[str] = []
    try:
        r = httpx.get(TRANCO_URL, headers=headers, timeout=120, follow_redirects=True)
        r.raise_for_status()
        with zipfile.ZipFile(io.BytesIO(r.content)) as z:
            name = z.namelist()[0]
            with z.open(name) as f:
                for i, line in enumerate(io.TextIOWrapper(f, encoding="utf-8")):
                    if i >= TOP_DOMAINS:
                        break
                    domains.append(line.strip().split(",", 1)[1].lower())
    except (httpx.HTTPError, ValueError, zipfile.BadZipFile, IndexError) as exc:
        print(f"[iocs] Tranco top-sites list failed: {exc}")
    return {"built": int(time.time()), "cidrs": cidrs, "domains": domains}


class Allowlist:
    """Cloud/CDN address ranges and the most popular domains: shared infrastructure."""

    def __init__(self, refresh: bool = False):
        data = None
        if ALLOWLIST_FILE.exists() and not refresh:
            data = json.loads(ALLOWLIST_FILE.read_text())
            if time.time() - data.get("built", 0) > ALLOWLIST_MAX_AGE:
                data = None
        if data is None:
            fresh = _fetch_allowlist()
            if fresh["cidrs"] or fresh["domains"] or not ALLOWLIST_FILE.exists():
                data = fresh
                ALLOWLIST_FILE.parent.mkdir(parents=True, exist_ok=True)
                ALLOWLIST_FILE.write_text(json.dumps(data, separators=(",", ":")))
            else:
                data = json.loads(ALLOWLIST_FILE.read_text())  # keep the old one if every source failed
        self.networks = [(owner, ipaddress.ip_network(c, strict=False))
                         for owner, cs in data.get("cidrs", {}).items() for c in cs]
        self.domains = set(data.get("domains", []))

    def check(self, kind: str, value: str) -> str | None:
        """Why this indicator is shared infrastructure, or None."""
        if kind == "ip":
            try:
                ip = ipaddress.ip_address(value)
            except ValueError:
                return None
            for owner, net in self.networks:
                if ip.version == net.version and ip in net:
                    return f"{owner} address range"
            return None
        host = value
        if kind == "url":
            host = value.split("://", 1)[-1].split("/", 1)[0].split(":", 1)[0]
        elif kind == "email":
            host = value.rsplit("@", 1)[-1]
        elif kind != "domain":
            return None
        host = host.lower()
        if any(h in host for h in SINKHOLE_HINTS):
            return "sinkhole"
        reg = _registrable(host)
        bare = host in (reg, "www." + reg)
        if bare and reg in self.domains:
            # A URL path on a popular site (e.g. a file on a file-sharing site) can still be malicious.
            return None if kind == "url" and "/" in value.split("://", 1)[-1].rstrip("/") else f"popular domain ({reg})"
        return None

    def hosted_on(self, kind: str, value: str) -> str | None:
        """A specific subdomain on a popular service (e.g. a tunnel on trycloudflare.com)."""
        if kind not in ("domain", "url"):
            return None
        host = value.split("://", 1)[-1].split("/", 1)[0].split(":", 1)[0].lower() if kind == "url" else value.lower()
        reg = _registrable(host)
        return reg if host not in (reg, "www." + reg) and reg in self.domains else None


def score(rec: dict, research_sources: set[str], confirm: dict | None, verdict: dict | None,
          shared: str | None, now: datetime, hosted: str | None = None) -> tuple[int, list[str]]:
    """Rule-based confidence 0-100 with the reasons behind it."""
    pts = BASE_SCORE.get(rec["kind"], 30)
    why = [f"{rec['subtype']} base {pts}"]
    extra = len(rec["sources"]) - 1
    if extra > 0:
        add = min(20, 10 * extra)
        pts += add
        why.append(f"+{add} reported by {len(rec['sources'])} sources")
    if any(s in research_sources for s in rec["sources"]):
        pts += 10
        why.append("+10 in vendor research or an advisory")
    if rec["actors"] or rec["malware"]:
        pts += 10
        why.append("+10 tied to " + ", ".join((rec["actors"] + rec["malware"])[:3]))
    role = rec.get("role", "unknown")
    if role in MALICIOUS_ROLES:
        pts += 5
        why.append(f"+5 role: {ROLE_LABEL[role]}")
    elif role == "compromised_or_legitimate":
        pts -= 15
        why.append("-15 legitimate or compromised site")
    elif role == "sinkhole":
        pts -= 40
        why.append("-40 sinkhole")
    if confirm:
        add, names = 0, []
        tf = confirm.get("threatfox")
        if tf:
            add += 20 if (tf.get("confidence") or 0) >= 50 else 10
            names.append("ThreatFox")
        for key, label, w in (("urlhaus", "URLhaus", 15), ("bazaar", "MalwareBazaar", 15), ("vendor", "vendor IOC repo", 15)):
            if confirm.get(key):
                add += w
                names.append(label)
        otx = confirm.get("otx")
        if otx and otx.get("pulses"):
            add += 15 if otx["pulses"] >= 5 else 10
            names.append(f"OTX ({otx['pulses']} pulses)")
        if add:
            add = min(35, add)
            pts += add
            why.append(f"+{add} confirmed by {', '.join(names)}")
    if verdict:
        if verdict.get("verdict") == "likely_benign":
            pts -= 40
            why.append("-40 Claude check: likely benign")
        elif verdict.get("verdict") == "malicious":
            pts += 10
            why.append("+10 Claude check: malicious")
    if shared:
        pts -= 30
        why.append(f"-30 shared infrastructure: {shared}")
    elif hosted:
        pts -= 10
        why.append(f"-10 subdomain of a popular service ({hosted}); still specific")
    age = (now - datetime.fromisoformat(rec["last_seen"])).days
    if age > 30:
        pts -= 10
        why.append(f"-10 last reported {age} days ago")
    return max(0, min(100, pts)), why


def enrich(iocs: list[dict], research_sources: set[str], allowlist: Allowlist,
           confirmations: dict | None = None, verdicts: dict | None = None) -> list[dict]:
    now = datetime.now(timezone.utc)
    confirmations, verdicts = confirmations or {}, verdicts or {}
    for rec in iocs:
        key = f"{rec['kind']}:{rec['value']}"
        roles = Counter(r for r in rec.pop("roles", []) if r and r != "unknown")
        rec["role"] = roles.most_common(1)[0][0] if roles else "unknown"
        rec["role_label"] = ROLE_LABEL.get(rec["role"], "Unknown")
        shared = allowlist.check(rec["kind"], rec["value"])
        if rec["role"] == "sinkhole" and not shared:
            shared = "sinkhole"
        rec["shared"] = shared
        rec["confirm"] = confirmations.get(key) or {}
        rec["verdict"] = verdicts.get(key)
        hosted = allowlist.hosted_on(rec["kind"], rec["value"])
        rec["confidence"], rec["confidence_why"] = score(rec, research_sources, rec["confirm"], rec["verdict"],
                                                         shared, now, hosted)
        last = datetime.fromisoformat(rec["last_seen"])
        expires = last + timedelta(days=EXPIRY_DAYS.get(rec["kind"], 30))
        rec["expires"] = expires.date().isoformat()
        rec["expired"] = expires < now
        rec["watchlist"] = (not rec["expired"] and not shared and rec["confidence"] >= MIN_CONFIDENCE
                            and rec["role"] not in ("compromised_or_legitimate", "sinkhole"))
    iocs.sort(key=lambda r: (r["watchlist"], r["confidence"], r["last_seen"]), reverse=True)
    return iocs
