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
]
