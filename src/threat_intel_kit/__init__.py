"""Threat Intel Kit: collect, extract, correlate and publish threat intelligence."""

from __future__ import annotations

import argparse
import json
import os
import sys
import warnings
from collections import Counter
from datetime import datetime, timedelta, timezone

warnings.filterwarnings("ignore", category=Warning, module="urllib3")

from . import config  # noqa: E402
from .attack import Resolver, load_index  # noqa: E402
from .collect import fetch_all_feeds, fetch_full_text, fetch_kev  # noqa: E402
from . import actors, changes, cve_intel, exports, ransomware, techniques
from .products import ProductNames
from . import verify
from . import advisories as advisories_mod
from .catalog import write_catalog
from .ioc_confirm import make_confirmer  # noqa: E402
from .correlate import ROUNDUP_RE, correlate  # noqa: E402
from .heuristic import HeuristicExtractor  # noqa: E402

MAX_ENTITIES = 80
MAX_ARTICLES = 400


def _now() -> datetime:
    return datetime.now(timezone.utc)


def load_store() -> dict:
    if config.STORE_FILE.exists():
        return json.loads(config.STORE_FILE.read_text())
    return {"articles": {}, "briefing": None, "runs": []}


def save_store(store: dict) -> None:
    config.STORE_FILE.parent.mkdir(parents=True, exist_ok=True)
    config.STORE_FILE.write_text(json.dumps(store, indent=1, sort_keys=True, ensure_ascii=False))


def prune(store: dict) -> None:
    cutoff = (_now() - timedelta(days=config.KEEP_DAYS)).isoformat()
    # Also drop articles from sources that are no longer configured (e.g. removed after a
    # terms review), so their summaries, indicators and stories leave the site straight away.
    sources = {f.name for f in config.FEEDS}
    before = len(store["articles"])
    store["articles"] = {
        k: v for k, v in store["articles"].items()
        if (v.get("published") or v["collected"]) >= cutoff and v.get("source") in sources
    }
    removed = before - len(store["articles"])
    if removed:
        print(f"[prune] removed {removed} article(s) that are too old or from removed sources")
    store["runs"] = store["runs"][-50:]


def ai_calls_today(store: dict) -> int:
    today = _now().date().isoformat()
    return sum((r.get("usage") or {}).get("calls", 0) for r in store["runs"] if r["at"].startswith(today))


def account_problem(exc: Exception) -> str | None:
    """Why Claude can't be used for the rest of this run, or None for a one-article failure.

    Out of credit, a bad or revoked key, rate limits, outages and network failures are
    not the article's fault: stop calling Claude, mark nothing, and retry next run.
    """
    try:
        import anthropic
    except ImportError:
        return None
    msg = str(exc).lower()
    if isinstance(exc, anthropic.BadRequestError) and ("credit balance" in msg or "billing" in msg):
        return "Claude credit exhausted"
    if isinstance(exc, (anthropic.AuthenticationError, anthropic.PermissionDeniedError)):
        return "Claude account or key problem"
    if isinstance(exc, anthropic.RateLimitError):
        return "Claude rate or spend limit reached"
    if isinstance(exc, (anthropic.InternalServerError, anthropic.APIConnectionError)):
        return "Claude unavailable"
    if isinstance(exc, anthropic.APIStatusError) and exc.status_code in (402, 529):
        return "Claude credit exhausted" if exc.status_code == 402 else "Claude unavailable"
    return None


def process_new(store: dict, entries: list[dict], heuristic: HeuristicExtractor, ai) -> dict:
    """Extract intel from new articles; with AI on, also upgrade keyword-only ones.

    The run and daily limits count Claude calls, not articles. New articles
    beyond the Claude budget are still read by the keyword engine (free) so
    they show up now, and Claude upgrades them on a later run. Articles whose
    text is too short for Claude are marked so they are never retried.
    """
    stats = Counter()
    # Feeds still list posts older than our retention window; skip those, or
    # they would be re-processed (and pruned again) on every run.
    cutoff = (_now() - timedelta(days=config.KEEP_DAYS)).isoformat()
    entries = [e for e in entries if (e.get("published") or "9999") >= cutoff]
    new = [e for e in entries if e["id"] not in store["articles"]]
    upgrades = []
    if ai is not None:
        # Articles first seen in keyword-only mode get re-read by Claude when budget allows.
        by_id = {e["id"]: e for e in entries}
        upgrades = [by_id[k] for k, v in store["articles"].items()
                    if v.get("method") == "heuristic" and not v.get("ai_failed") and not v.get("too_short")
                    and k in by_id]
        budget_left = max(0, config.MAX_AI_CALLS_PER_DAY - ai_calls_today(store))
        ai_budget = min(config.MAX_NEW_ARTICLES_PER_RUN, budget_left)
        if budget_left == 0:
            print(f"[budget] daily cap of {config.MAX_AI_CALLS_PER_DAY} Claude calls reached; keyword-only this run")
    else:
        ai_budget = 0
    # Newest first, so a capped run always covers the latest news.
    queue = sorted(new + upgrades, key=lambda e: e.get("published") or "", reverse=True)
    for entry in queue:
        is_new = entry["id"] not in store["articles"]
        if not is_new and ai_budget <= 0:
            stats["left_for_next_run"] += 1  # keep the keyword version until Claude has budget
            continue
        text = entry["feed_text"]
        if len(text) < 800:
            text = fetch_full_text(entry["url"]) or text
        previous = store["articles"].get(entry["id"], {})
        record = {k: entry[k] for k in ("url", "title", "source", "kind", "published")}
        record["collected"] = previous.get("collected") or _now().isoformat()
        extraction, method = None, "heuristic"
        if ai is not None and len(text) <= 200:
            record["too_short"] = True  # nothing for Claude to read; don't retry it every run
            stats["too_short"] += 1
        elif ai is not None and ai_budget > 0:
            ai_budget -= 1
            try:
                extraction, method = ai.extract(entry, text), "ai"
            except Exception as exc:  # one bad article must not stop the run
                reason = account_problem(exc)
                if reason:
                    # Not this article's fault: stop using Claude for the rest of the run and
                    # mark nothing, so the backlog is picked up once credit/access is back.
                    print(f"[ai] {reason}: stopping Claude for this run (keyword-only). {type(exc).__name__}: {exc}")
                    stats["ai_stopped"] = reason
                    ai_budget = 0
                else:
                    stats["ai_failed"] += 1
                    record["ai_failed"] = True  # don't retry it on every run
                    print(f"[ai] {entry['source']}: {entry['title'][:60]!r}: {exc}")
        elif ai is not None:
            stats["left_for_next_run"] += 1  # new, keyword-only for now; Claude upgrades it later
        if extraction is None:
            if not is_new and previous.get("extraction") is not None:
                extraction = previous["extraction"]  # an upgrade that didn't happen: keep what we had
            else:
                extraction = heuristic.extract(entry["title"], text)
        record["extraction"] = extraction
        record["method"] = method
        store["articles"][entry["id"]] = record
        stats[method] += 1
    return dict(stats)


def build_cve_intel(result: dict, kev: list[dict], kev_all: list[dict], extra_cves: list[str] | None = None) -> dict:
    """EPSS / NVD / exploit enrichment for every CVE we track (no Claude calls).

    Tracks CVEs mentioned in articles plus KEV additions from the last 30 days;
    `kev_all` (the whole catalogue) flags older KEV entries that are in the news.
    """
    entities = result["entities"]
    cve_ids = sorted({e["name"] for e in entities.values() if e["type"] == "cve"} | {k["cve"] for k in kev}
                     | set(extra_cves or []))  # + important CVEs from vendor advisories
    cache = cve_intel.load_cache()
    estats = cve_intel.enrich(cve_ids, cache)
    exploitdb = cve_intel.fetch_exploitdb()
    articles_by_id = {
        art["id"]: {"id": art["id"], "title": art["title"], "published": published.isoformat(),
                    "extraction": ext, "entity_keys": [f"{t}:{n}" for t, found in norm.items() for n in found
                                    if t != "actor" or found[n].get("attributed")]}
        for art, ext, published, norm in result["items"]
    }
    roundups = {art["id"] for art, *_ in result["items"] if ROUNDUP_RE.search(art["title"])}
    view = cve_intel.build_cve_view(cve_ids, cache, exploitdb, kev_all, entities, articles_by_id, roundups)
    cve_intel.save_cache(cache)
    print(f"[cve] {len(view['cves'])} CVEs, {estats}, exploit-db index {len(exploitdb)} CVEs")
    return view


def build_dashboard(store: dict, feed_status: dict, kev: list[dict], resolver: Resolver,
                    kev_all: list[dict] | None = None, with_cve_intel: bool = True,
                    products: ProductNames | None = None, verify_state: dict | None = None,
                    confirm_iocs: bool = False, advisories: dict | None = None) -> tuple[dict, dict]:
    """Returns (dashboard, extras). extras holds the side files: cves, iocs, actors."""
    articles = [{"id": k, **v} for k, v in store["articles"].items()]
    result = correlate(articles, resolver, kev)
    products = products or ProductNames(kev_all or kev)
    verify_state = verify_state if verify_state is not None else verify.load_state()
    result["stories"] = verify.apply_stories(result["stories"], {a["id"]: a["source"] for a in articles}, verify_state)
    entities = result["entities"]
    now = _now()

    cve_view = (build_cve_intel(result, kev, kev_all or kev, (advisories or {}).get("important_cves"))
                if with_cve_intel else None)
    ioc_export = exports.write_exports(result["items"], entities,
                                       confirmer=make_confirmer() if confirm_iocs else None,
                                       verdicts=verify_state.get("iocs"))
    print(f"[exports] {ioc_export['summary']}")
    profiles = actors.build_profiles(result, resolver, (cve_view or {}).get("cves", []))
    print(f"[actors] {len(profiles)} profiles")
    tech_view = techniques.build_techniques(result, resolver, resolver.index)
    techniques.write_layer(tech_view)
    print(f"[techniques] {len(tech_view['techniques'])} techniques, Navigator layer written")
    rw_view = ransomware.build_view(result, resolver, (cve_view or {}).get("cves", []))
    if cve_view:
        # Rank CVE cards by the CVE-intel score (EPSS + KEV + mentions + PoCs + CVSS)
        # and give the cards the headline numbers.
        by_id = {r["id"]: r for r in cve_view["cves"]}
        for e in entities.values():
            r = by_id.get(e["name"]) if e["type"] == "cve" else None
            if r:
                e["score"] = round(r["score"] / 3, 2)
                e["detail"].update({
                    "epss": r["epss"], "epss_percentile": r["epss_percentile"],
                    "cvss": (r["cvss"] or {}).get("score"), "cvss_severity": (r["cvss"] or {}).get("severity"),
                    "poc_count": r["poc_count"], "exploited": r["exploited_reported"],
                    "ransomware": bool(r["kev"] and r["kev"].get("ransomware")),
                    "product": (f"{r['kev']['vendor']} {r['kev']['product']}" if r["kev"]
                                else (f"{r['products'][0]['vendor']} {r['products'][0]['product']}".strip()
                                      if r["products"] else "")),
                })

    ranked = sorted(entities.values(), key=lambda e: e["score"], reverse=True)
    top: dict[str, dict] = {}
    for etype, quota in (("actor", 25), ("malware", 25), ("cve", 20), ("technique", 20)):
        for e in [x for x in ranked if x["type"] == etype][:quota]:
            top[e["key"]] = e
    # Everything a top story points at should be clickable too.
    for s in result["stories"][:30]:
        for k in s["entities"]:
            if k in entities and len(top) < MAX_ENTITIES * 2:
                top.setdefault(k, entities[k])

    def entity_out(e: dict) -> dict:
        detail = dict(e["detail"])
        if "countries" in detail:
            detail["countries"] = [c for c, _ in detail["countries"].most_common(3)]
        return {
            "key": e["key"], "type": e["type"], "name": e["name"], "score": e["score"],
            "attack_id": e["attack_id"], "aliases": sorted(e["aliases"])[:12],
            "count_30d": len(e["articles"]), "count_7d": e["count_7d"],
            "sources": sorted(e["sources"]), "articles": e["articles"][:40],
            "first_seen": e["first_seen"].isoformat(), "last_seen": e["last_seen"].isoformat(),
            "detail": detail,
        }

    article_ids = set()
    for e in top.values():
        article_ids.update(e["articles"][:40])
    for s in result["stories"][:30]:
        article_ids.update(s["articles"])
    recent = [a for a, *_ in result["items"]][:150]
    article_ids.update(a["id"] for a in recent)

    articles_out = []
    for art, ext, published, norm in result["items"]:
        if art["id"] not in article_ids:
            continue
        articles_out.append({
            "id": art["id"], "title": art["title"], "url": art["url"], "source": art["source"],
            "kind": art["kind"], "published": published.isoformat(), "method": art.get("method"),
            "summary": ext.get("summary", ""), "severity": ext.get("severity", "low"),
            "entities": [f"{t}:{n}" for t, found in norm.items() for n in found],
            "sectors": ext.get("sectors", []), "countries": ext.get("countries", []),
            "iocs": ext.get("iocs", [])[:25],
            "affected": products.canonical(ext.get("affected", []))[:12],
            "platforms": ext.get("platforms", [])[:8], "regions": ext.get("regions", [])[:6],
            "preconditions": ext.get("preconditions"),
            "attribution": {n: info.get("attribution") for n, info in norm["actor"].items()},
            # Weekly roundups mention many unrelated sectors and countries; the site keeps them out of combined filters.
            "roundup": bool(ROUNDUP_RE.search(art["title"])),
            # Victims of this incident as (organisation, sector, country) pairs; None = not extracted yet.
            "victims": [{"o": (v.get("organisation") or "")[:80], "s": (v.get("sector") or "")[:40], "c": (v.get("country") or "")[:40]}
                        for v in ext["victims"][:10]] if isinstance(ext.get("victims"), list) else None,
        })
        if len(articles_out) >= MAX_ARTICLES:
            break

    product_counts: Counter = Counter()
    for art, ext, published, norm in result["items"]:
        for a in products.canonical(ext.get("affected", [])):
            product_counts[(a["vendor"], a["product"])] += 1

    tech_counts = Counter()
    tactic_counts = Counter()
    sector_counts, country_counts = Counter(), Counter()
    for art, ext, published, norm in result["items"]:
        for tid, info in norm["technique"].items():
            tech_counts[tid] += 1
            for tac in info["tactics"]:
                tactic_counts[tac] += 1
        sector_counts.update(ext.get("sectors", []))
        country_counts.update(ext.get("countries", []))

    day_ago = now - timedelta(days=1)
    edges = [e for e in result["edges"] if e["a"] in top and e["b"] in top]
    methods = Counter(a.get("method") for a in store["articles"].values())
    return {
        "generated_at": now.isoformat(),
        "mode": "ai" if methods.get("ai") else "heuristic",
        "vendors": (cve_view or {}).get("vendors", [])[:15],
        "exports": ioc_export["summary"],
        "stats": {
            "feeds_total": len(feed_status),
            "feeds_ok": sum(1 for f in feed_status.values() if f["ok"]),
            "articles_30d": len(result["items"]),
            "articles_24h": sum(1 for _, _, p, _ in result["items"] if p >= day_ago),
            "actors_7d": sum(1 for e in entities.values() if e["type"] == "actor" and e["count_7d"]),
            "malware_7d": sum(1 for e in entities.values() if e["type"] == "malware" and e["count_7d"]),
            "kev_7d": sum(1 for k in kev if k["added"] >= (now - timedelta(days=7)).date().isoformat()),
            "stories": len(result["stories"]),
            "ai_articles": methods.get("ai", 0),
        },
        "feeds": feed_status,
        "briefing": store.get("briefing"),
        "entities": [entity_out(e) for e in sorted(top.values(), key=lambda e: e["score"], reverse=True)],
        "edges": sorted(edges, key=lambda e: e["w"], reverse=True)[:400],
        "stories": result["stories"][:30],
        "articles": articles_out,
        "kev": kev[:30],
        "techniques_top": [
            {"id": t, "name": resolver.technique(t)["name"], "count": n} for t, n in tech_counts.most_common(15)
        ],
        "tactics": dict(tactic_counts.most_common()),
        "sectors": dict(sector_counts.most_common(12)),
        "countries": dict(country_counts.most_common(12)),
        "products": [{"vendor": v, "product": p, "count": n} for (v, p), n in product_counts.most_common(40)],
    }, {"cves": cve_view, "iocs": ioc_export["iocs"], "actors": profiles, "techniques": tech_view,
         "ransomware": rw_view, "result": result}


def run(use_ai: bool, refresh_attack: bool = False) -> None:
    started = _now()
    resolver = Resolver(load_index(refresh=refresh_attack))
    heuristic = HeuristicExtractor(resolver)
    ai = None
    if use_ai:
        from .extract_ai import AIExtractor
        ai = AIExtractor()

    store = load_store()
    entries, feed_status = fetch_all_feeds()
    kev_all = fetch_kev(days=None)
    month_ago = (started - timedelta(days=30)).date().isoformat()
    kev = [k for k in kev_all if k["added"] >= month_ago]
    print(f"[collect] {len(entries)} feed entries, {len(kev)} KEV entries (30d) of {len(kev_all)}")

    stats = process_new(store, entries, heuristic, ai)
    print(f"[extract] {stats}")
    usage = ai.usage if ai else None
    if stats.get("ai_stopped"):
        ai = None  # skip the product look-up, quality checks and briefing too; next run retries
    prune(store)

    products = ProductNames(kev_all)
    # The product-name lookup is a Claude call too, so it respects the same daily limit.
    if ai is not None and ai_calls_today(store) + ai.usage["calls"] < config.MAX_AI_CALLS_PER_DAY:
        pairs = [(a.get("vendor", ""), a.get("product", "")) for v in store["articles"].values()
                 for a in (v.get("extraction") or {}).get("affected", [])]
        n = products.resolve_unknown(pairs, ai.client)
        ai.usage["calls"] += products.calls
        if n:
            print(f"[products] {n} new product names normalised in {products.calls} call(s)")
    products.save()

    # Quality checks: apply finished batch results before correlating.
    vstate = verify.load_state()
    if ai is not None:
        try:
            verify.collect(ai.client, vstate)
        except Exception as exc:  # checks are a bonus; never fail the run for them
            print(f"[verify] collecting results failed: {exc}")
    downgraded = verify.apply_attribution(store, vstate)
    filled = verify.apply_victims(store, vstate)
    if filled:
        print(f"[verify] victims backfilled for {filled} earlier report(s)")
    if downgraded:
        print(f"[verify] {downgraded} actor link(s) downgraded to mentions after Claude checks")
    try:
        advisories = advisories_mod.collect()
    except Exception as exc:  # advisories are a bonus; never fail the run for them
        print(f"[advisories] failed: {exc}")
        advisories = None
    dashboard, extras = build_dashboard(store, feed_status, kev, resolver, kev_all=kev_all, products=products,
                                        verify_state=vstate, confirm_iocs=True, advisories=advisories)
    if ai is not None and not vstate["pending"]:
        try:
            reqs, meta = verify.plan_requests(vstate, extras["result"]["stories"], extras["result"]["items"],
                                              {e["id"]: e["feed_text"] for e in entries}, store["articles"],
                                              extras["iocs"])
            verify.submit(ai.client, vstate, reqs, meta)
        except Exception as exc:
            print(f"[verify] submitting checks failed: {exc}")
    verify.save_state(vstate)
    dashboard["source_weights"] = config.SOURCE_WEIGHT
    dashboard["quality"] = verify.quality(
        vstate, sum(1 for c in ((extras["cves"] or {}).get("cves") or []) if c.get("unverified")))

    # One AI briefing per day (cheap, and the picture rarely changes faster).
    today = started.date().isoformat()
    current = store.get("briefing") or {}
    if ai is not None and dashboard["stories"] and (current.get("date") != today or "plain_headline" not in current):
        from .brief import write_briefing
        try:
            briefing = write_briefing(dashboard["stories"], {e["key"]: e for e in dashboard["entities"]}, kev,
                                      client=ai.client)  # reuse the run's Claude connection; no second sign-in
            briefing["date"] = today
            briefing["generated_at"] = _now().isoformat()
            store["briefing"] = briefing
            dashboard["briefing"] = briefing
            print("[brief] new briefing written")
        except Exception as exc:
            print(f"[brief] failed: {exc}")
    if dashboard.get("briefing"):
        from .brief import rate
        rate(dashboard["briefing"], extras["cves"], started.date())  # every run: the facts can change during the day

    store["runs"].append({
        "at": started.isoformat(), "seconds": round((_now() - started).total_seconds(), 1),
        "stats": stats, "usage": usage,
    })
    dashboard["last_run"] = store["runs"][-1]
    save_store(store)
    config.SITE_DATA_FILE.parent.mkdir(parents=True, exist_ok=True)
    changes.build(started, dashboard, extras["result"], extras["cves"], extras["actors"], extras["ransomware"],
                  {tid: t["name"] for tid, t in resolver.techniques.items()}, advisories)
    config.SITE_DATA_FILE.write_text(json.dumps(dashboard, ensure_ascii=False, separators=(",", ":")))
    def side_file(name: str, payload: dict) -> None:
        (config.SITE_DATA_FILE.parent / name).write_text(
            json.dumps({"generated_at": dashboard["generated_at"], **payload}, ensure_ascii=False, separators=(",", ":")))

    side_file("iocs.json", {"iocs": extras["iocs"]})
    side_file("actors.json", {"actors": extras["actors"]})
    side_file("techniques.json", extras["techniques"])
    ransomware.write(extras["ransomware"], dashboard["generated_at"])
    if advisories is not None:
        advisories_mod.write(advisories, dashboard["generated_at"])
    write_catalog(kev_all, resolver.index, products.cache, dashboard, store)
    if extras["cves"] is not None:
        side_file("cves.json", extras["cves"])
    s = dashboard["stats"]
    print(f"[publish] {s['articles_30d']} articles, {len(dashboard['entities'])} entities, "
          f"{s['stories']} stories -> {config.SITE_DATA_FILE.relative_to(config.ROOT)}")
    if usage:
        print(f"[usage] {usage}")


def main() -> None:
    parser = argparse.ArgumentParser(prog="threat-intel-kit", description=__doc__)
    parser.add_argument("--no-ai", action="store_true",
                        help="Keyword extraction only (no Claude API calls).")
    parser.add_argument("--refresh-attack", action="store_true", help="Rebuild the MITRE ATT&CK index.")
    args = parser.parse_args()
    use_ai = not args.no_ai
    federated = os.environ.get("ANTHROPIC_FEDERATION_RULE_ID") and (
        os.environ.get("ANTHROPIC_IDENTITY_TOKEN_FILE") or os.environ.get("ANTHROPIC_IDENTITY_TOKEN"))
    has_key = os.environ.get("ANTHROPIC_API_KEY") or os.environ.get("ANTHROPIC_AUTH_TOKEN")
    if use_ai and not (federated or has_key):
        print("No Claude credentials (API key or workload identity federation): "
              "running in keyword-only mode (use --no-ai to silence this).")
        use_ai = False
    elif use_ai:
        print(f"[auth] using {'workload identity federation' if federated and not has_key else 'API key'}; "
              f"model {config.MODEL}")
    try:
        run(use_ai=use_ai, refresh_attack=args.refresh_attack)
    except KeyboardInterrupt:
        sys.exit(130)
