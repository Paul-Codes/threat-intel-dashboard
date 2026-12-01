"""Settings and the list of sources the pipeline reads.

Everything here can be overridden with environment variables so the same code
runs locally and in GitHub Actions.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DATA_DIR = ROOT / "data"            # pipeline state, committed to the repo
STORE_FILE = DATA_DIR / "articles.json"
ATTACK_INDEX_FILE = DATA_DIR / "attack_index.json"
SITE_DIR = ROOT / "site"
SITE_DATA_FILE = SITE_DIR / "data" / "dashboard.json"

# Claude settings. Sonnet 5.5 by default (about half the price of Opus 5.5);
# set TIK_MODEL to change it.
MODEL = os.environ.get("TIK_MODEL", "claude-sonnet-5-5")
EXTRACT_EFFORT = os.environ.get("TIK_EXTRACT_EFFORT", "low")
BRIEF_EFFORT = os.environ.get("TIK_BRIEF_EFFORT", "medium")

# How much work one run may do (keeps cost predictable). Values typed into the
# Run workflow form are clamped, so a typo can't run up a large bill.
HARD_CEILING = 300


def _limit(name: str, default: int) -> int:
    try:
        value = int(str(os.environ.get(name, default)).strip())
    except ValueError:
        return default
    return max(0, min(value, HARD_CEILING))


MAX_NEW_ARTICLES_PER_RUN = _limit("TIK_MAX_NEW", 40)
# Ceiling on Claude extraction calls per UTC day, across all runs.
MAX_AI_CALLS_PER_DAY = _limit("TIK_MAX_AI_PER_DAY", 120)
# Source reliability, used to weight entity and story scores. Original research
# and government advisories count more than news that re-reports it.
SOURCE_WEIGHT = {
    "CISA Advisories": 1.3, "CISA KEV": 1.3, "NCSC (UK)": 1.3, "CERT-EU": 1.25, "Bitdefender Labs": 1.2,
    "Unit 42": 1.25, "Cisco Talos": 1.25, "Microsoft Security": 1.25, "Securelist": 1.25,
    "Google Threat Intelligence": 1.25, "Proofpoint Threat Insight": 1.2, "Sekoia": 1.2, "Check Point Research": 1.2, "ESET WeLiveSecurity": 1.2,
    "The Record": 1.0, "BleepingComputer": 1.0, "SecurityWeek": 1.0, "Krebs on Security": 1.0,
    "The Hacker News": 0.9, "Dark Reading": 0.9,
}
DEFAULT_SOURCE_WEIGHT = 1.0
# Claude quality checks (story, attribution, spot checks) per UTC day, batched at half price.
MAX_VERIFY_PER_DAY = _limit("TIK_MAX_VERIFY_PER_DAY", 40)
KEEP_DAYS = int(os.environ.get("TIK_KEEP_DAYS", "45"))
ARTICLE_TEXT_LIMIT = 12_000         # characters of article body sent to Claude

USER_AGENT = (
    "threat-intel-kit/0.1 (+https://github.com/Paul-Codes/threat-intel-dashboard)"
)

KEV_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
)
ATTACK_URL = (
    "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json"
)


@dataclass(frozen=True)
class Feed:
    name: str
    url: str
    kind: str  # "news" or "research"


FEEDS: list[Feed] = [
    # Security news
    Feed("The Hacker News", "https://feeds.feedburner.com/TheHackersNews", "news"),
    Feed("BleepingComputer", "https://www.bleepingcomputer.com/feed/", "news"),
    Feed("Krebs on Security", "https://krebsonsecurity.com/feed/", "news"),
    Feed("SecurityWeek", "https://www.securityweek.com/feed/", "news"),
    Feed("The Record", "https://therecord.media/feed", "news"),
    Feed("Dark Reading", "https://www.darkreading.com/rss.xml", "news"),
    Feed("CISA Advisories", "https://www.cisa.gov/cybersecurity-advisories/all.xml", "news"),
    # Vendor threat research
    Feed("Unit 42", "https://unit42.paloaltonetworks.com/feed/", "research"),
    Feed("Cisco Talos", "https://blog.talosintelligence.com/rss/", "research"),
    Feed("Microsoft Security", "https://www.microsoft.com/en-us/security/blog/feed/", "research"),
    Feed("Securelist", "https://securelist.com/feed/", "research"),
    Feed("Google Threat Intelligence", "https://feeds.feedburner.com/threatintelligence/pvexyqv7v0v", "research"),
    Feed("Proofpoint Threat Insight", "https://www.proofpoint.com/us/threat-insight-blog.xml", "research"),
    Feed("Sekoia", "https://blog.sekoia.io/feed/", "research"),
    Feed("Check Point Research", "https://research.checkpoint.com/feed/", "research"),
    Feed("ESET WeLiveSecurity", "https://www.welivesecurity.com/en/rss/feed/", "research"),
    # UK and EU sources (terms checked 2026-12-01):
    #   NCSC: Open Government Licence v3.0 (credit + link to the OGL, on the About page).
    #   CERT-EU: CC BY 4.0 (credit, on the About page).
    #   Bitdefender Labs: robots.txt opts in to AI input ("ai-input=yes").
    Feed("NCSC (UK)", "https://www.ncsc.gov.uk/api/1/services/v1/all-rss-feed.xml", "research"),
    Feed("CERT-EU", "https://cert.europa.eu/publications/security-advisories-rss", "research"),
    Feed("Bitdefender Labs", "https://www.bitdefender.com/blog/api/rss/labs/", "research"),
]
