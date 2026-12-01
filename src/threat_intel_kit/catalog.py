"""Public reference lists for the organisation-profile form and its matching.

Written to site/data/catalog.json: vendor and product names (CISA KEV, normalised
product names, products seen in reports), ATT&CK groups with aliases, and small
fixed taxonomies for sectors, platforms, countries and regions. Nothing here is
about any particular organisation; profiles stay in the viewer's browser.
"""

from __future__ import annotations

import json
from collections import Counter

from .config import SITE_DIR

OUT_FILE = SITE_DIR / "data" / "catalog.json"

# Canonical sector -> words that mean it in reports, extraction and ransomware.live.
SECTORS = {
    "Healthcare": ["healthcare", "health", "hospital", "hospitals", "medical", "pharmaceutical", "pharma", "biotech"],
    "Finance": ["finance", "financial", "financial services", "banking", "bank", "banks", "insurance", "fintech",
                "cryptocurrency", "crypto"],
    "Government": ["government", "public sector", "law enforcement", "municipal", "government & defense", "legislative"],
    "Defence": ["defense", "defence", "military", "government & defense", "defense industrial base"],
    "Manufacturing": ["manufacturing", "industrial", "automotive"],
    "Technology": ["technology", "software", "information technology", "it services", "high technology",
                   "software development", "cloud services", "managed service providers", "msp",
                   "internet infrastructure", "web hosting", "saas", "semiconductors"],
    "Education": ["education", "higher education", "universities", "university", "schools", "academia", "research"],
    "Energy & utilities": ["energy", "energy & utilities", "utilities", "oil and gas", "power", "water", "nuclear"],
    "Transportation & logistics": ["transportation", "logistics", "aviation", "airlines", "maritime", "shipping", "rail"],
    "Retail & e-commerce": ["retail", "e-commerce", "ecommerce", "retail & e-commerce", "consumer goods"],
    "Telecommunications": ["telecommunications", "telecom", "telecoms", "isp", "internet service providers"],
    "Hospitality": ["hospitality", "hotels", "travel", "tourism", "restaurants"],
    "Professional services": ["professional services", "legal services", "legal", "law firms", "consulting",
                              "accounting"],
    "Agriculture & food": ["agriculture", "agriculture and food production", "food", "food and beverage"],
    "Media & entertainment": ["media", "entertainment", "gaming", "publishing", "news media"],
    "Construction & real estate": ["construction", "real estate", "engineering"],
    "Non-profit": ["non-profit", "nonprofit", "ngo", "ngos", "charities", "think tanks"],
    "Critical infrastructure": ["critical infrastructure", "industrial control systems", "ics", "ot"],
}

PLATFORMS = ["Windows", "macOS", "Linux", "Android", "iOS", "network appliance", "ICS/OT", "web application",
             "Microsoft 365", "Azure", "AWS", "Google Cloud", "SaaS"]

REGIONS = ["Europe", "North America", "Latin America", "Middle East", "Asia-Pacific", "Africa"]

# (name, ISO 3166 alpha-2, region, extra aliases)
COUNTRIES = [
    ("United States", "US", "North America", ["USA", "U.S.", "America"]),
    ("Canada", "CA", "North America", []), ("Mexico", "MX", "Latin America", []),
    ("Brazil", "BR", "Latin America", []), ("Argentina", "AR", "Latin America", []),
    ("Chile", "CL", "Latin America", []), ("Colombia", "CO", "Latin America", []), ("Peru", "PE", "Latin America", []),
    ("United Kingdom", "GB", "Europe", ["UK", "Britain", "Great Britain", "England", "Scotland", "Wales"]),
    ("Ireland", "IE", "Europe", []), ("France", "FR", "Europe", []), ("Germany", "DE", "Europe", []),
    ("Italy", "IT", "Europe", []), ("Spain", "ES", "Europe", []), ("Portugal", "PT", "Europe", []),
    ("Netherlands", "NL", "Europe", ["Holland"]), ("Belgium", "BE", "Europe", []),
    ("Switzerland", "CH", "Europe", []), ("Austria", "AT", "Europe", []), ("Poland", "PL", "Europe", []),
    ("Czechia", "CZ", "Europe", ["Czech Republic"]), ("Sweden", "SE", "Europe", []), ("Norway", "NO", "Europe", []),
    ("Denmark", "DK", "Europe", []), ("Finland", "FI", "Europe", []), ("Greece", "GR", "Europe", []),
    ("Romania", "RO", "Europe", []), ("Ukraine", "UA", "Europe", []), ("Russia", "RU", "Europe", []),
    ("Turkey", "TR", "Middle East", ["Türkiye"]), ("Israel", "IL", "Middle East", []),
    ("Saudi Arabia", "SA", "Middle East", []), ("United Arab Emirates", "AE", "Middle East", ["UAE"]),
    ("Iran", "IR", "Middle East", []), ("Qatar", "QA", "Middle East", []), ("Cyprus", "CY", "Europe", []),
    ("Egypt", "EG", "Africa", []), ("South Africa", "ZA", "Africa", []), ("Nigeria", "NG", "Africa", []),
    ("Kenya", "KE", "Africa", []), ("Morocco", "MA", "Africa", []), ("Ghana", "GH", "Africa", []),
    ("India", "IN", "Asia-Pacific", []), ("Pakistan", "PK", "Asia-Pacific", []), ("China", "CN", "Asia-Pacific", []),
    ("Hong Kong", "HK", "Asia-Pacific", []), ("Taiwan", "TW", "Asia-Pacific", []),
    ("Japan", "JP", "Asia-Pacific", []), ("South Korea", "KR", "Asia-Pacific", ["Korea", "Republic of Korea"]),
    ("North Korea", "KP", "Asia-Pacific", ["DPRK"]), ("Singapore", "SG", "Asia-Pacific", []),
    ("Malaysia", "MY", "Asia-Pacific", []), ("Indonesia", "ID", "Asia-Pacific", []),
    ("Thailand", "TH", "Asia-Pacific", []), ("Vietnam", "VN", "Asia-Pacific", ["Viet Nam"]),
    ("Philippines", "PH", "Asia-Pacific", []), ("Australia", "AU", "Asia-Pacific", []),
    ("New Zealand", "NZ", "Asia-Pacific", []),
]


def write_catalog(kev_all: list[dict], index: dict, product_cache: dict, dashboard: dict, store: dict) -> None:
    products: Counter = Counter()
    for k in kev_all:
        if k.get("vendor") and k.get("product"):
            products[(k["vendor"], k["product"])] += 1
    for v in product_cache.values():
        products[(v["vendor"], v["product"])] += 1
    for p in dashboard.get("products", []):
        products[(p["vendor"], p["product"])] += p["count"]
    vendors = Counter(v for v, _ in products.elements())
    payload = {
        "generated_at": dashboard["generated_at"],
        "vendors": [v for v, _ in vendors.most_common()],
        "products": [{"vendor": v, "product": p} for (v, p), _ in sorted(products.items(), key=lambda x: -x[1])][:3000],
        "actors": [{"name": g["name"], "aliases": g["aliases"][:12]} for g in index.get("groups", [])],
        "sectors": SECTORS,
        "platforms": PLATFORMS,
        "regions": REGIONS,
        "countries": [{"name": n, "code": c, "region": r, "aliases": a} for n, c, r, a in COUNTRIES],
    }
    OUT_FILE.parent.mkdir(parents=True, exist_ok=True)
    OUT_FILE.write_text(json.dumps(payload, ensure_ascii=False, separators=(",", ":")))
