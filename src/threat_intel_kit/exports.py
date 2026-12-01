"""IOC normalisation and Microsoft Sentinel-friendly exports.

- iocs.json: every validated IOC with the articles, actors and malware it came from
- ThreatIntelKit_IOCs.csv: Sentinel watchlist (search key: Indicator)
- threat-intel-kit.stix.json: STIX 2.1 bundle for Sentinel Threat Intelligence
  ("Import from file"), which lands in the ThreatIntelIndicators table

IOCs are stored refanged (usable in queries) plus a defanged form for display.
Everything here comes from public reporting and is marked TLP:CLEAR.
"""

from __future__ import annotations

import csv
import io
import ipaddress
import json
import re
import uuid
from collections import defaultdict
from datetime import datetime, timedelta, timezone

from .config import FEEDS, SITE_DIR
from .correlate import attributed_actors
from .iocintel import Allowlist, enrich, valid_tld

EXPORT_DIR = SITE_DIR / "exports"
NAMESPACE = uuid.UUID("6f0e3a8c-5f3b-4d61-9b8c-2b8f1b7e4a10")  # stable STIX ids
# TLP:WHITE predefined marking (STIX 2.1 spec), equivalent to TLP 2.0 CLEAR.
TLP_CLEAR = "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9"
VALID_DAYS = 90

# Domains far too common to hunt on (they'd match everything in your logs).
NOISY_DOMAINS = {
    "google.com", "microsoft.com", "github.com", "githubusercontent.com", "windows.net",
    "office.com", "live.com", "outlook.com", "amazonaws.com", "cloudflare.com", "apple.com",
    "youtube.com", "facebook.com", "twitter.com", "x.com", "linkedin.com", "dropbox.com",
    "example.com", "example.org", "localhost", "w3.org", "mozilla.org", "azure.com",
}

HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
DOMAIN_RE = re.compile(r"^(?=.{4,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[a-z0-9.-]+\.[a-z]{2,63}$")
URL_RE = re.compile(r"^https?://[^\s/$.?#][^\s]*$", re.IGNORECASE)


def refang(value: str) -> str:
    v = value.strip().strip("'\"<>")
    v = re.sub(r"^hxxp", "http", v, flags=re.IGNORECASE)
    v = re.sub(r"^fxp", "ftp", v, flags=re.IGNORECASE)
    for a, b in (("[.]", "."), ("(.)", "."), ("{.}", "."), ("[dot]", "."), ("(dot)", "."),
                 ("[:]", ":"), ("[://]", "://"), ("[@]", "@"), ("[at]", "@"), ("(at)", "@"),
                 ("[/]", "/"), (" . ", ".")):
        v = v.replace(a, b)
    return v.strip().rstrip(".,;")


def defang(value: str, kind: str) -> str:
    if kind == "hash":
        return value
    v = re.sub(r"^http", "hxxp", value, flags=re.IGNORECASE)
    if kind == "ip":
        return v.replace(".", "[.]", 1) if ":" not in v else v
    if kind == "email":
        return v.replace("@", "[@]").replace(".", "[.]")
    # domain / url: defang the last dot of the host
    host_end = v.find("/", v.find("://") + 3) if "://" in v else -1
    host = v[:host_end] if host_end != -1 else v
    i = host.rfind(".")
    return (v[:i] + "[.]" + v[i + 1:]) if i != -1 else v


def classify(raw_type: str, raw_value: str) -> tuple[str, str, str] | None:
    """Return (kind, subtype, refanged value) or None if invalid / not huntable."""
    v = refang(raw_value)
    if not v or len(v) > 2048:
        return None
    # hashes
    if HEX_RE.match(v) and len(v) in (32, 40, 64):
        return "hash", {32: "MD5", 40: "SHA-1", 64: "SHA-256"}[len(v)], v.lower()
    # IPs (optionally with :port)
    ip_part = v.rsplit(":", 1)[0] if v.count(":") == 1 and "." in v else v
    try:
        ip = ipaddress.ip_address(ip_part)
        if ip.is_private or ip.is_loopback or ip.is_reserved or ip.is_multicast or ip.is_unspecified or ip.is_link_local:
            return None
        return "ip", "IPv6" if ip.version == 6 else "IPv4", str(ip)
    except ValueError:
        pass
    if URL_RE.match(v):
        host = re.sub(r"^https?://", "", v, flags=re.IGNORECASE).split("/")[0].split(":")[0].lower()
        if _noisy(host) or not valid_tld(host):
            return None
        return "url", "URL", v
    lv = v.lower()
    if EMAIL_RE.match(lv):
        return ("email", "Email", lv) if valid_tld(lv.rsplit("@", 1)[-1]) else None
    # "sync.bat" or "7zr.exe" look like domains but are file names: require a real top-level domain.
    if DOMAIN_RE.match(lv) and not _noisy(lv) and valid_tld(lv):
        return "domain", "Domain", lv
    return None


def _noisy(host: str) -> bool:
    return any(host == d or host.endswith("." + d) for d in NOISY_DOMAINS)


def collect_iocs(items: list) -> list[dict]:
    """items: correlate() items [(article, extraction, published, normalised_entities)]."""
    found: dict[str, dict] = {}
    for art, ext, published, norm in items:
        for raw in ext.get("iocs", []) or []:
            c = classify(raw.get("type", ""), raw.get("value", ""))
            if not c:
                continue
            kind, subtype, value = c
            key = f"{kind}:{value}"
            rec = found.setdefault(key, {
                "value": value, "display": defang(value, kind), "kind": kind, "subtype": subtype,
                "first_seen": published, "last_seen": published, "articles": [], "sources": set(),
                "actors": set(), "malware": set(), "source_url": art["url"], "roles": [],
            })
            rec["roles"].append(raw.get("role") or "unknown")
            rec["first_seen"] = min(rec["first_seen"], published)
            rec["last_seen"] = max(rec["last_seen"], published)
            if art["id"] not in rec["articles"]:
                rec["articles"].append(art["id"])
            rec["sources"].add(art["source"])
            rec["actors"].update(attributed_actors(norm))
            rec["malware"].update(norm["malware"].keys())
    out = []
    for rec in found.values():
        out.append({**rec, "first_seen": rec["first_seen"].isoformat(), "last_seen": rec["last_seen"].isoformat(),
                    "sources": sorted(rec["sources"]), "actors": sorted(rec["actors"]),
                    "malware": sorted(rec["malware"])})
    out.sort(key=lambda r: r["last_seen"], reverse=True)
    return out


# ------------------------------------------------------------------ CSV ----

def _csv_safe(value: str) -> str:
    # Stop spreadsheet formula injection when the CSV is opened in Excel.
    return "'" + value if value[:1] in ("=", "+", "-", "@", "\t", "\r") else value


def watchlist_csv(iocs: list[dict]) -> str:
    """Watchlist-ready indicators only: not expired, not shared infrastructure, confident enough."""
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(["Indicator", "Type", "Confidence", "Role", "FirstSeen", "LastSeen", "ExpiresOn",
                "Actor", "Malware", "Sources", "SourceUrl"])
    for r in iocs:
        if not r.get("watchlist"):
            continue
        w.writerow([_csv_safe(str(x)) for x in (
            r["value"], r["subtype"], r["confidence"], r["role_label"], r["first_seen"][:10], r["last_seen"][:10],
            r["expires"], "; ".join(r["actors"]), "; ".join(r["malware"]), "; ".join(r["sources"]), r["source_url"])])
    return buf.getvalue()


# ----------------------------------------------------------------- STIX ----

def _sid(kind: str, key: str) -> str:
    return f"{kind}--{uuid.uuid5(NAMESPACE, kind + ':' + key)}"


def _q(value: str) -> str:
    return value.replace("\\", "\\\\").replace("'", "\\'")


def stix_pattern(r: dict) -> str:
    v = _q(r["value"])
    if r["kind"] == "ip":
        return f"[{'ipv6-addr' if r['subtype'] == 'IPv6' else 'ipv4-addr'}:value = '{v}']"
    if r["kind"] == "domain":
        return f"[domain-name:value = '{v}']"
    if r["kind"] == "url":
        return f"[url:value = '{v}']"
    if r["kind"] == "email":
        return f"[email-addr:value = '{v}']"
    return f"[file:hashes.'{r['subtype']}' = '{v}']"


def stix_bundle(iocs: list[dict], actors: dict, now: datetime) -> dict:
    ts = now.strftime("%Y-%m-%dT%H:%M:%S.000Z")
    until = (now + timedelta(days=VALID_DAYS)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    identity = _sid("identity", "threat-intel-kit")
    objects = [{
        "type": "identity", "spec_version": "2.1", "id": identity, "created": ts, "modified": ts,
        "name": "Threat Intel Kit", "identity_class": "system",
        "description": "Automated correlation of public threat reporting (github.com/Paul-Codes/threat-intel-dashboard).",
    }, {
        "type": "marking-definition", "spec_version": "2.1", "id": TLP_CLEAR,
        "created": "2017-01-20T00:00:00.000Z", "definition_type": "tlp", "name": "TLP:WHITE",
        "definition": {"tlp": "white"},
    }]
    common = {"spec_version": "2.1", "created": ts, "modified": ts, "created_by_ref": identity,
              "object_marking_refs": [TLP_CLEAR]}
    actor_ids, malware_ids = {}, {}
    rels = set()
    for r in iocs:
        if r.get("expired") or r.get("shared"):
            continue  # expired or shared infrastructure: not shared as an indicator
        for name in r["actors"]:
            if name not in actor_ids:
                actor_ids[name] = _sid("threat-actor", name)
                info = actors.get(name, {})
                objects.append({**common, "type": "threat-actor", "id": actor_ids[name], "name": name,
                                "aliases": info.get("aliases", [])[:10], "threat_actor_types": ["unknown"]})
        for name in r["malware"]:
            if name not in malware_ids:
                malware_ids[name] = _sid("malware", name)
                objects.append({**common, "type": "malware", "id": malware_ids[name], "name": name,
                                "is_family": True})
        ind_id = _sid("indicator", f"{r['kind']}:{r['value']}")
        first = r["first_seen"][:19] + ".000Z"
        objects.append({
            **common, "type": "indicator", "id": ind_id,
            "name": f"{r['subtype']}: {r['display']}",
            "description": ("Indicator published in public threat reporting"
                            + (f" linked to {', '.join(r['actors'] + r['malware'])}" if r["actors"] or r["malware"] else "")
                            + f". Sources: {', '.join(r['sources'])}."),
            "indicator_types": ["malicious-activity"],
            "pattern": stix_pattern(r), "pattern_type": "stix", "pattern_version": "2.1",
            "valid_from": first,
            "valid_until": (r["expires"] + "T00:00:00.000Z") if r.get("expires") else until,
            "confidence": r.get("confidence", 40),
            "labels": ["threat-intel-kit", f"role:{r.get('role', 'unknown')}"]
                      + [f"actor:{a}" for a in r["actors"][:3]] + [f"malware:{m}" for m in r["malware"][:3]],
            "external_references": [{"source_name": r["sources"][0] if r["sources"] else "report", "url": r["source_url"]}],
        })
        for target in [actor_ids[a] for a in r["actors"]] + [malware_ids[m] for m in r["malware"]]:
            rels.add((ind_id, "indicates", target))
        for a in r["actors"]:
            for m in r["malware"]:
                rels.add((actor_ids[a], "uses", malware_ids[m]))
    for src, rtype, tgt in sorted(rels):
        objects.append({**common, "type": "relationship", "id": _sid("relationship", f"{src}|{rtype}|{tgt}"),
                        "relationship_type": rtype, "source_ref": src, "target_ref": tgt})
    return {"type": "bundle", "id": f"bundle--{uuid.uuid4()}", "objects": objects}


RESEARCH_SOURCES = {f.name for f in FEEDS if f.kind != "news"}


def write_exports(items: list, actor_entities: dict, confirmer=None, verdicts: dict | None = None) -> dict:
    """Build iocs.json, the watchlist CSV and the STIX bundle. Returns a summary.

    confirmer(iocs) -> {key: confirmation}: optional outside confirmation (abuse.ch, OTX, vendor repos).
    """
    now = datetime.now(timezone.utc)
    iocs = collect_iocs(items)
    confirmations = {}
    if confirmer is not None:
        try:
            confirmations = confirmer(iocs)
        except Exception as exc:  # confirmation is a bonus; never fail the run for it
            print(f"[iocs] confirmation failed: {exc}")
    iocs = enrich(iocs, RESEARCH_SOURCES, Allowlist(), confirmations, verdicts)
    EXPORT_DIR.mkdir(parents=True, exist_ok=True)
    (EXPORT_DIR / "ThreatIntelKit_IOCs.csv").write_text(watchlist_csv(iocs))
    actors = {e["name"]: {"aliases": sorted(e["aliases"])} for e in actor_entities.values() if e["type"] == "actor"}
    bundle = stix_bundle(iocs, actors, now)
    (EXPORT_DIR / "threat-intel-kit.stix.json").write_text(json.dumps(bundle, indent=1, ensure_ascii=False))
    by_kind = defaultdict(int)
    for r in iocs:
        by_kind[r["kind"]] += 1
    return {"iocs": iocs, "summary": {"total": len(iocs), "by_kind": dict(by_kind),
                                      "watchlist": sum(1 for r in iocs if r["watchlist"]),
                                      "shared": sum(1 for r in iocs if r["shared"]),
                                      "expired": sum(1 for r in iocs if r["expired"]),
                                      "confirmed": sum(1 for r in iocs if r["confirm"]),
                                      "stix_objects": len(bundle["objects"]), "generated_at": now.isoformat()}}
