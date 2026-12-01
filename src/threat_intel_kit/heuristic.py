"""Deterministic extraction, no AI needed.

Finds CVE IDs, ATT&CK technique IDs, and ATT&CK group / software names (with
aliases) by pattern matching. It is the baseline every article gets, and the
whole pipeline still works without an API key using only this.
"""

from __future__ import annotations

import re

from .attack import Resolver

CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
TECH_RE = re.compile(r"\bT1\d{3}(?:\.\d{3})?\b")

# ATT&CK software / group names that are also everyday words or generic
# utilities. Matching these in prose produces false positives.
STOPWORDS = {
    "at", "net", "ping", "reg", "tor", "cmd", "expand", "ftp", "route", "tasklist",
    "systeminfo", "ipconfig", "netstat", "whoami", "arp", "nltest", "schtasks",
    "esentutl", "certutil", "msiexec", "rundll32", "regsvr32", "wevtutil", "xcopy",
    "attrib", "forfiles", "sdelete", "ngrok", "rclone", "mimikatz", "psexec",
    "impacket", "adfind", "cobalt strike", "metasploit", "empire", "pupy", "koadic",
    "page", "zox", "agent", "remote", "shell", "spark", "carbon", "hammer", "venom",
    "lizar", "black basta", "kevin", "chaes", "comrat", "doki", "egregor", "flame",
    "gold dragon", "hikit", "industroyer", "jaff", "matryoshka", "naikon", "orz",
    "p.a.s. webshell", "pony", "prestige", "rocke", "seasalt", "shimrat", "skidmap",
    "squirrelwaffle", "ursnif", "valak", "winnti", "xagent", "zebrocy", "dust storm",
    "tempest", "storm", "ocean", "typhoon", "blizzard", "sandstorm", "sleet",
    "patchwork", "leviathan", "machete", "moonstone", "silence", "tropic trooper",
    "evilnum", "molerats", "sharpshooter", "operation wocao",
}
# Some of the stopwords above are real, important families. We still want
# them, but only when written with their exact capitalisation.
CASE_SENSITIVE_OK = {
    "Mimikatz", "PsExec", "Impacket", "AdFind", "Cobalt Strike", "Metasploit",
    "Rclone", "Ngrok", "Black Basta", "Winnti", "Ursnif", "Egregor", "Industroyer",
    "Sandworm", "Silence", "Patchwork", "Leviathan", "Machete", "Evilnum", "Molerats",
    "Zebrocy", "XAgent", "Prestige", "Squirrelwaffle", "Lizar", "Chaes", "ComRAT",
}

# Canonical ATT&CK entries that are legitimate products or everyday words far
# more often than they are threats.
DENY = {"cmd", "ConnectWise", "Milan", "PowerShell", "Net", "Windows Credential Editor",
        "Ping", "Systeminfo", "Tor", "Reg", "at", "BITSAdmin", "AnyDesk", "TeamViewer"}

THREAT_CONTEXT_RE = re.compile(
    r"ransomware|malware|backdoor|loader|stealer|trojan|\brat\b|botnet|implant|"
    r"\bgroup\b|\bgang\b|\bapt\b|threat actor|hackers?|operators?|campaign|affiliate|"
    r"wiper|dropper|c2|command-and-control|exploit"
)

SECTORS = {
    "healthcare": ["hospital", "healthcare", "health care", "medical", "pharma"],
    "finance": ["bank", "financial", "fintech", "insurance", "cryptocurrency", "crypto exchange"],
    "government": ["government", "ministry", "federal agency", "municipal", "public sector"],
    "defense": ["defense", "defence", "military"],
    "energy": ["energy sector", "energy company", "oil and gas", "utility company", "power grid", "nuclear"],
    "telecommunications": ["telecom", "telecommunications", "telco", "isp"],
    "education": ["university", "universities", "school", "education"],
    "technology": ["software vendor", "saas", "cloud provider", "tech company", "technology sector"],
    "manufacturing": ["manufacturing", "manufacturer", "industrial"],
    "retail": ["retail", "e-commerce", "ecommerce"],
    "transportation": ["airline", "airport", "shipping company", "logistics", "railway"],
}


SECTOR_RES = {s: re.compile(r"\b(?:" + "|".join(re.escape(w.strip()) for w in words) + r")s?\b")
              for s, words in SECTORS.items()}


def _build_name_patterns(resolver: Resolver):
    """Compile one regex per entity type covering every name and alias."""
    def patterns(entries: dict) -> tuple[re.Pattern | None, re.Pattern | None]:
        loose, strict = set(), set()
        for alias in {e["name"] for e in entries.values()} | {
            a for e in entries.values() for a in e.get("aliases", [])
        }:
            if len(alias) < 4:
                continue
            if alias.lower() in STOPWORDS:
                if alias in CASE_SENSITIVE_OK:
                    strict.add(alias)
                continue
            loose.add(alias)
        def compile_(names, flags):
            if not names:
                return None
            alt = "|".join(re.escape(n) for n in sorted(names, key=len, reverse=True))
            return re.compile(rf"(?<![\w-])(?:{alt})(?![\w-])", flags)
        return compile_(loose, re.IGNORECASE), compile_(strict, 0)

    groups = {id(g): g for g in resolver.groups.values()}
    software = {id(s): s for s in resolver.software.values()}
    return patterns(groups), patterns(software)


class HeuristicExtractor:
    def __init__(self, resolver: Resolver):
        self.resolver = resolver
        (self.group_loose, self.group_strict), (self.sw_loose, self.sw_strict) = _build_name_patterns(resolver)

    @staticmethod
    def _plausible(text: str, m: re.Match) -> bool:
        """Short single-word names ('Play', 'Havoc', 'Milan') are often ordinary
        words. Accept them only when written capitalised and next to a word
        that signals a threat (ransomware, group, backdoor...)."""
        word = m.group(0)
        if any(ch.isdigit() for ch in word) or " " in word or len(word) >= 9:
            return True
        if word[0].islower():
            return False
        window = text[max(0, m.start() - 60): m.end() + 60].lower()
        return bool(THREAT_CONTEXT_RE.search(window))

    def _find(self, text: str, loose, strict, lookup) -> list[str]:
        found: dict[str, None] = {}
        for pattern in (loose, strict):
            if pattern is None:
                continue
            for m in pattern.finditer(text):
                entry = lookup(m.group(0))
                if entry and entry["name"] not in DENY and self._plausible(text, m):
                    found[entry["name"]] = None
        return list(found)

    def extract(self, title: str, text: str) -> dict:
        body = f"{title}\n{text}"
        lower = body.lower()
        techniques = []
        for tid in dict.fromkeys(TECH_RE.findall(body)):
            t = self.resolver.technique(tid)
            if t:
                techniques.append({"attack_id": tid, "behaviour": t["name"]})
        return {
            "relevant": True,
            "summary": "",
            "severity": "medium" if CVE_RE.search(body) else "low",
            "actors": [
                {"name": n, "aliases": [], "motivation": "unknown", "attributed_country": None, "evidence": ""}
                for n in self._find(body, self.group_loose, self.group_strict, self.resolver.group)
            ],
            "malware": self._find(body, self.sw_loose, self.sw_strict, self.resolver.software_entry),
            "cves": sorted({c.upper() for c in CVE_RE.findall(body)}),
            "techniques": techniques,
            "sectors": sorted(s for s, rx in SECTOR_RES.items() if rx.search(lower)),
            "countries": [],
            "iocs": [],
        }
