"""Fetch new articles from RSS feeds and the CISA KEV catalogue."""

from __future__ import annotations

import hashlib
import json
import time
from calendar import timegm
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

import feedparser
import httpx
import trafilatura

from .config import ARTICLE_TEXT_LIMIT, FEEDS, KEV_URL, USER_AGENT, Feed

HEADERS = {"User-Agent": USER_AGENT}


def article_id(url: str) -> str:
    return hashlib.sha1(url.strip().encode()).hexdigest()[:16]


def _iso(struct_time) -> str | None:
    if not struct_time:
        return None
    return datetime.fromtimestamp(timegm(struct_time), tz=timezone.utc).isoformat()


def _clean(html: str) -> str:
    text = trafilatura.extract(f"<html><body>{html}</body></html>") if html else None
    return (text or "").strip()


def fetch_feed(feed: Feed) -> tuple[Feed, list[dict], str | None]:
    """Return (feed, entries, error)."""
    try:
        resp = httpx.get(feed.url, headers=HEADERS, timeout=30, follow_redirects=True)
        resp.raise_for_status()
    except httpx.HTTPError as exc:
        return feed, [], f"{type(exc).__name__}: {exc}"[:200]
    parsed = feedparser.parse(resp.content)
    entries = []
    for e in parsed.entries:
        url = e.get("link")
        title = (e.get("title") or "").strip()
        if not url or not title:
            continue
        content = ""
        if e.get("content"):
            content = e.content[0].get("value", "")
        summary_html = e.get("summary", "")
        entries.append({
            "id": article_id(url),
            "url": url,
            "title": title,
            "source": feed.name,
            "kind": feed.kind,
            "published": _iso(e.get("published_parsed") or e.get("updated_parsed")),
            "feed_text": _clean(content or summary_html)[:ARTICLE_TEXT_LIMIT],
        })
    return feed, entries, None


def fetch_all_feeds() -> tuple[list[dict], dict[str, dict]]:
    """Fetch every feed in parallel. Returns (entries, feed_status)."""
    entries: list[dict] = []
    status: dict[str, dict] = {}
    with ThreadPoolExecutor(max_workers=8) as pool:
        for feed, items, err in pool.map(fetch_feed, FEEDS):
            entries.extend(items)
            status[feed.name] = {
                "ok": err is None,
                "items": len(items),
                "error": err,
                "checked": datetime.now(timezone.utc).isoformat(),
            }
    return entries, status


def fetch_full_text(url: str) -> str:
    """Best-effort article body download. Returns '' on any failure."""
    try:
        resp = httpx.get(url, headers=HEADERS, timeout=20, follow_redirects=True)
        resp.raise_for_status()
    except httpx.HTTPError:
        return ""
    text = trafilatura.extract(resp.text, include_comments=False, include_tables=False) or ""
    return text[:ARTICLE_TEXT_LIMIT]


def fetch_kev(days: int | None = 30) -> list[dict]:
    """CISA Known Exploited Vulnerabilities added in the last `days` days (None = all)."""
    try:
        resp = httpx.get(KEV_URL, headers=HEADERS, timeout=60, follow_redirects=True)
        resp.raise_for_status()
        catalog = resp.json()
    except (httpx.HTTPError, json.JSONDecodeError) as exc:
        print(f"[kev] fetch failed: {exc}")
        return []
    cutoff = time.time() - days * 86400 if days is not None else 0
    recent = []
    for v in catalog.get("vulnerabilities", []):
        added = datetime.fromisoformat(v["dateAdded"]).replace(tzinfo=timezone.utc)
        if added.timestamp() >= cutoff:
            recent.append({
                "cve": v["cveID"],
                "vendor": v.get("vendorProject"),
                "product": v.get("product"),
                "name": v.get("vulnerabilityName"),
                "added": v["dateAdded"],
                "due": v.get("dueDate"),
                "ransomware": v.get("knownRansomwareCampaignUse") == "Known",
            })
    recent.sort(key=lambda v: v["added"], reverse=True)
    return recent
