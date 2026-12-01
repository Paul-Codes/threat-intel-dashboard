"""Vendor security advisories (PSIRT feeds): early warning, parsed without Claude.

Two modes, decided per vendor after reading its terms (2026-12-01):
- "full"  (Cisco PSIRT, Google Chrome Releases): the advisory title is shown, with credit
  and a link back.
- "facts" (Microsoft MSRC, Fortinet, Palo Alto Networks, Ivanti): their website terms
  restrict republishing content, so only facts are kept: CVE IDs, product, impact type,
  severity, date, advisory ID and the link. None of their text is stored or shown; CVE
  descriptions come from NVD / CVE.org instead.

Only advisories from the last 30 days are kept.
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone

import feedparser
import httpx

from .config import SITE_DIR, USER_AGENT

OUT_FILE = SITE_DIR / "data" / "advisories.json"
DAYS = 30
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}")
SEV_WORDS = ("critical", "high", "medium", "low", "informational")
IMPACTS = [  # Microsoft-style impact phrases -> short fact label
    ("remote code execution", "Remote code execution"), ("elevation of privilege", "Elevation of privilege"),
    ("security feature bypass", "Security feature bypass"), ("information disclosure", "Information disclosure"),
    ("denial of service", "Denial of service"), ("spoofing", "Spoofing"), ("tampering", "Tampering"),
]


def _when(e) -> datetime | None:
    t = e.get("published_parsed") or e.get("updated_parsed")
    if t:
        return datetime(*t[:6], tzinfo=timezone.utc)
    raw = (e.get("published") or "").strip()
    for fmt in ("%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S"):
        try:
            return datetime.strptime(raw, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            pass
    return None


def _text(e) -> str:
    html = (e.get("content") or [{}])[0].get("value", "") if e.get("content") else e.get("summary", "")
    return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", html or "")).replace("&nbsp;", " ")


def _sev_from_cvss(score: float | None) -> str | None:
    if score is None:
        return None
    return "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low"


def _impact(text: str) -> str | None:
    low = text.lower()
    return next((label for phrase, label in IMPACTS if phrase in low), None)


# ---------------------------------------------------------------- parsers ----
# Each returns a dict of facts (and, for "full" vendors, a title) or None to skip.

def _msrc(e) -> dict | None:
    title = e.get("title", "")
    cves = CVE_RE.findall(title)
    if not cves:
        return None
    note = _text(e).strip().lower()
    # Skip revisions ("Updated an acknowledgement ..."), third-party CVEs Microsoft only tracks
    # (Chromium is covered by the Chrome feed; MITRE-assigned open-source CVEs), and old CVE years.
    if note.startswith("updated") or "assigned by chrome" in note or "MITRE" in title or title.startswith("Chromium"):
        return None
    if int(cves[0][4:8]) < datetime.now(timezone.utc).year - 1:
        return None
    # Product: the words before the CVE ID ("Chromium CVE-..."), or before the impact phrase
    # ("CVE-... Windows Kernel Elevation of Privilege Vulnerability").
    before = title.split(cves[0])[0].strip()
    after = title.split(cves[0], 1)[1].lstrip(" :")
    product = before or re.split(r"\b(?:" + "|".join(p for p, _ in IMPACTS) + r")\b", after, flags=re.I)[0].strip()
    product = re.sub(r"\s*(?:Vulnerability|MITRE:?|CVE-\S+)\s*$", "", product).strip()
    return {"id": cves[0], "cves": [cves[0]], "product": product[:60] or None, "impact": _impact(title)}


def _fortinet(e) -> dict | None:
    text = _text(e)
    cves = sorted(set(CVE_RE.findall(e.get("title", "") + " " + text)))
    m = re.search(r"CVSSv3 Score:\s*([\d.]+)", text)
    score = float(m.group(1)) if m else None
    adv_id = (e.get("link") or "").rstrip("/").rsplit("/", 1)[-1]  # FG-IR-26-278
    return {"id": adv_id, "cves": cves, "cvss": score, "severity": _sev_from_cvss(score), "impact": _impact(text)}


def _paloalto(e) -> dict | None:
    title = e.get("title", "")
    m = re.search(r"\(Severity:\s*(\w+)\)", title, re.I)
    sev = m.group(1).lower() if m else None
    cves = sorted(set(CVE_RE.findall(title)))
    pm = re.search(r"(?:CVE-\S+|PAN-SA-\S+)\s+([A-Za-z][\w .-]{1,30}?):", title)
    product = pm.group(1).strip() if pm else None
    if product and re.search(r"status|bulletin", product, re.I):
        product = None  # "Portfolio Status:" / "Security Bulletin:" are document types, not products
    adv_id = (e.get("link") or "").rstrip("/").rsplit("/", 1)[-1]
    return {"id": adv_id, "cves": cves, "product": product,
            "severity": sev if sev in SEV_WORDS else None, "impact": _impact(title)}


def _ivanti(e) -> dict | None:
    cves = sorted(set(CVE_RE.findall(e.get("title", "") + " " + _text(e))))
    month = re.search(r"(January|February|March|April|May|June|July|August|September|October|November|December) \d{4}",
                      e.get("title", ""))
    # The feed lists only the monthly post (CVEs are on the page itself, which we don't fetch).
    return {"id": f"Monthly security update, {month.group(0)}" if month else "Security update", "cves": cves,
            "allow_empty": True}


def _cisco(e) -> dict | None:
    text = _text(e)
    adv_id = (e.get("link") or "").split("?", 1)[0].rstrip("/").rsplit("/", 1)[-1]  # drop tracking parameters
    return {"id": adv_id, "cves": sorted(set(CVE_RE.findall(e.get("title", "") + " " + text))),
            "title": e.get("title", "")[:160], "impact": _impact(text)}


def _chrome(e) -> dict | None:
    text = _text(e)
    pairs = re.findall(r"\b(Critical|High|Medium|Low)\s+(CVE-\d{4}-\d{4,7})", text)
    if not pairs:
        return None  # release without security fixes
    rank = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    top = max((p[0].lower() for p in pairs), key=lambda s: rank[s])
    tags = [t.get("term", "") for t in e.get("tags", [])]
    product = "ChromeOS" if any("ChromeOS" in t for t in tags) or "ChromeOS" in e.get("title", "") else "Chrome"
    return {"id": e.get("title", "")[:80], "cves": sorted({c for _, c in pairs}), "severity": top,
            "cve_severity": {c: s.lower() for s, c in pairs}, "product": product, "title": e.get("title", "")[:160]}


SOURCES = [
    {"vendor": "Microsoft", "mode": "facts", "url": "https://api.msrc.microsoft.com/update-guide/rss", "parse": _msrc},
    {"vendor": "Fortinet", "mode": "facts", "url": "https://filestore.fortinet.com/fortiguard/rss/ir.xml", "parse": _fortinet},
    {"vendor": "Palo Alto Networks", "mode": "facts", "url": "https://security.paloaltonetworks.com/rss.xml", "parse": _paloalto},
    {"vendor": "Ivanti", "mode": "facts", "url": "https://www.ivanti.com/blog/topics/security-advisory/rss", "parse": _ivanti},
    {"vendor": "Cisco", "mode": "full",
     "url": "https://sec.cloudapps.cisco.com/security/center/psirtrss20/CiscoSecurityAdvisory.xml", "parse": _cisco},
    {"vendor": "Google", "mode": "full", "url": "https://chromereleases.googleblog.com/feeds/posts/default", "parse": _chrome},
]


def collect() -> dict:
    since = datetime.now(timezone.utc) - timedelta(days=DAYS)
    items, status = [], {}
    with httpx.Client(timeout=60, headers={"User-Agent": USER_AGENT}, follow_redirects=True) as client:
        for src in SOURCES:
            try:
                r = client.get(src["url"])
                r.raise_for_status()
                parsed = feedparser.parse(r.content)
            except httpx.HTTPError as exc:
                status[src["vendor"]] = {"ok": False, "error": type(exc).__name__}
                continue
            n = 0
            for e in parsed.entries:
                when = _when(e)
                if not when or when < since or not e.get("link"):
                    continue
                facts = src["parse"](e)
                if not facts or not (facts.get("cves") or facts.pop("allow_empty", False)):
                    continue
                facts.pop("allow_empty", None)
                item = {"vendor": src["vendor"], "mode": src["mode"], "url": e["link"].split("?", 1)[0],
                        "published": when.isoformat(timespec="seconds"), **facts}
                if src["mode"] == "facts":
                    item.pop("title", None)  # never keep restricted vendors' wording
                item["cves"] = item["cves"][:60]
                items.append(item)
                n += 1
            status[src["vendor"]] = {"ok": True, "items": n}
    items.sort(key=lambda a: a["published"], reverse=True)
    by_cve: dict[str, list[int]] = {}
    for i, a in enumerate(items):
        for c in a["cves"]:
            by_cve.setdefault(c, []).append(i)
    print(f"[advisories] {len(items)} advisories in {DAYS}d: "
          + ", ".join(f"{v}: {s.get('items', s.get('error'))}" for v, s in status.items()))
    # CVEs worth full CVE intelligence (EPSS, NVD, exploits): critical/high or remote code
    # execution, newest first, capped so a big Patch Tuesday doesn't flood the CVE page.
    important = []
    # Other vendors' critical/high first, then Microsoft (whose monthly release is huge).
    for a in sorted(items, key=lambda x: x["vendor"] == "Microsoft"):
        sev = a.get("severity")
        for c in a["cves"]:
            csev = (a.get("cve_severity") or {}).get(c, sev)
            if (csev in ("critical", "high") or a.get("impact") == "Remote code execution") and c not in important:
                important.append(c)
    return {"items": items, "status": status, "cves": sorted(by_cve), "important_cves": important[:150]}


def write(view: dict, generated_at: str) -> None:
    OUT_FILE.parent.mkdir(parents=True, exist_ok=True)
    OUT_FILE.write_text(json.dumps({"generated_at": generated_at, "days": DAYS, "items": view["items"],
                                    "status": view["status"]}, ensure_ascii=False, separators=(",", ":")))
