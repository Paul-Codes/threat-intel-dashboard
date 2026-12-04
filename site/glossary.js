// Plain-English explanations of the acronyms and labels used on the site.
// Each entry: the labels it explains (matched case-insensitively against a
// heading, badge or column name, or one part of it split on "·" or "/"),
// a short title and the explanation. Also listed on the About page.

export const GLOSSARY = [
  // ---- vulnerability terms
  { terms: ["cve", "cves"], title: "CVE", group: "Vulnerabilities",
    text: "Common Vulnerabilities and Exposures: the public ID for a specific software flaw, e.g. CVE-2026-12345." },
  { terms: ["kev", "added to kev", "kev 7d", "kev 30d", "cisa kev", "exploited cves · 7d", "exploited vulnerabilities", "recently exploited vulnerabilities",
    "cisa known exploited vulnerability", "added to cisa kev"], title: "KEV (CISA Known Exploited Vulnerabilities)", group: "Vulnerabilities",
    text: "The US cyber agency's list of flaws confirmed to be exploited in real attacks. If you run an affected product, treat it as patch now." },
  { terms: ["epss"], title: "EPSS (Exploit Prediction Scoring System)", group: "Vulnerabilities",
    text: "FIRST.org's estimate of how likely a flaw is to be exploited in the next 30 days. Most flaws score under 1%; 10% or more is high." },
  { terms: ["cvss"], title: "CVSS (Common Vulnerability Scoring System)", group: "Vulnerabilities",
    text: "Severity from 0 to 10 based on how the flaw works (9+ critical). It says how bad exploitation would be, not whether it's happening." },
  { terms: ["itw", "in the wild", "exploited"], title: "Exploited in the wild", group: "Vulnerabilities",
    text: "News or vendor reports say attackers are using it. ITW on its own means it isn't (yet) on CISA's KEV list." },
  { terms: ["poc", "public poc", "first public exploit or poc", "public exploits & pocs", "public exploits"], title: "PoC (proof of concept)", group: "Vulnerabilities",
    text: "Public exploit code exists (Exploit-DB or GitHub). That makes attacks easier and usually faster." },
  { terms: ["ransomware"], title: "Used by ransomware", group: "Vulnerabilities",
    text: "On a CVE: CISA says ransomware groups use this flaw. Elsewhere: victims that ransomware groups claim on their leak sites." },
  { terms: ["not in nvd"], title: "Not in NVD", group: "Vulnerabilities",
    text: "Neither the NVD nor CISA's KEV list knows this CVE ID. It may be a typo in a report, or too new for the NVD yet. Ranked lower until confirmed." },
  { terms: ["nvd", "description (nvd)"], title: "NVD (National Vulnerability Database)", group: "Vulnerabilities",
    text: "NIST's database of CVEs with severity scores and affected products." },
  { terms: ["cwe"], title: "CWE (Common Weakness Enumeration)", group: "Vulnerabilities",
    text: "The type of coding mistake behind a flaw, e.g. CWE-79 cross-site scripting." },
  { terms: ["exploitation timeline"], title: "Exploitation timeline", group: "Vulnerabilities",
    text: "Key dates for a CVE: disclosed, first public exploit, first report of exploitation, added to CISA KEV. A short gap means attackers moved fast." },
  { terms: ["affected products", "affected scope", "product"], title: "Affected products", group: "Vulnerabilities",
    text: "Vendors, products and versions the flaw or attack affects, from NVD and from the reports. Check these against what you run." },
  { terms: ["vendor advisories", "vendor advisory", "advisory", "advisories", "psirt"], title: "Vendor advisory (PSIRT)", group: "Vulnerabilities",
    text: "A vendor's own security notice about flaws in its products, usually with fixes. Often published hours before news coverage. PSIRT = product security incident response team." },
  { terms: ["exposure", "exposure query"], title: "Exposure query", group: "Vulnerabilities",
    text: "A KQL query for Microsoft Defender that lists your devices with these CVEs, using Defender's vulnerability management data." },

  // ---- threats and techniques
  { terms: ["actor", "actors", "threat actor", "actors 7d"], title: "Threat actor", group: "Threats",
    text: "A group behind attacks, named by MITRE ATT&CK or the reporting vendor. Aliases from different vendors are merged, e.g. APT29 = Cozy Bear = Midnight Blizzard." },
  { terms: ["apt"], title: "APT (advanced persistent threat)", group: "Threats",
    text: "A well-resourced, usually state-backed group that stays inside networks for a long time." },
  { terms: ["malware", "malware 7d", "malware & tools", "malware & tools in these reports"], title: "Malware & tools", group: "Threats",
    text: "Malicious software families and attacker tools named in reports, including legitimate tools abused by attackers (e.g. Cobalt Strike)." },
  { terms: ["att&ck", "attack", "mitre att&ck", "att&ck heatmap"], title: "MITRE ATT&CK", group: "Threats",
    text: "A public catalogue of attacker behaviour, organised into tactics (the goal) and techniques (how it's done). Used to compare and hunt for attacks." },
  { terms: ["technique", "techniques", "ttp", "ttps"], title: "Technique (TTP)", group: "Threats",
    text: "How an attacker achieves a goal, with an ATT&CK ID such as T1190 (exploit a public-facing application). TTP = tactics, techniques and procedures." },
  { terms: ["tactic", "tactics"], title: "Tactic", group: "Threats",
    text: "The attacker's goal at a stage of an attack in ATT&CK, e.g. initial access, persistence or exfiltration." },
  { terms: ["navigator layer", "att&ck navigator"], title: "ATT&CK Navigator layer", group: "Threats",
    text: "A file you can open in MITRE's ATT&CK Navigator to see these techniques highlighted on the full ATT&CK matrix." },
  { terms: ["leak site"], title: "Leak site", group: "Threats",
    text: "A ransomware group's website where it names victims and threatens to publish stolen data. Claims there are unverified." },
  { terms: ["raas"], title: "RaaS (ransomware as a service)", group: "Threats",
    text: "Ransomware run as a business: developers rent it to affiliates who carry out the attacks and share the ransom." },
  { terms: ["suspected"], title: "Suspected attribution", group: "Threats",
    text: "The report hedges ('likely', 'overlaps with'), so this link between actor and activity is less certain." },

  // ---- indicators
  { terms: ["ioc", "iocs", "indicator", "indicators"], title: "IOC (indicator of compromise)", group: "Indicators",
    text: "A concrete trace of an attack, such as an IP address, domain, URL or file hash, that you can search your logs for." },
  { terms: ["confidence"], title: "Confidence (0–100)", group: "Indicators",
    text: "How much to trust an indicator: type, number of sources, vendor research, links to named threats, outside confirmation and age. Hover a score for its reasons. 60+ goes in the watchlist." },
  { terms: ["role"], title: "Indicator role", group: "Indicators",
    text: "What the indicator is used for according to the report: C2, payload delivery, phishing, exfiltration, scanning, or a legitimate site that was abused." },
  { terms: ["c2", "command and control"], title: "C2 (command and control)", group: "Indicators",
    text: "A server attackers use to control infected machines. Traffic to it is a strong sign of compromise." },
  { terms: ["shared"], title: "Shared infrastructure", group: "Indicators",
    text: "Belongs to a big cloud, CDN or popular service, or is a sinkhole. Matching it would flood you with false alarms, so it's kept out of the watchlist." },
  { terms: ["expired", "expires"], title: "Expiry", group: "Indicators",
    text: "Indicators go stale: IPs after 14 days, URLs 30, domains 60 and hashes 180 days after they were last reported. Expired ones drop out of exports." },
  { terms: ["confirmed", "confirmed by", "confirmed · sources"], title: "Confirmed by outside sources", group: "Indicators",
    text: "Also listed by abuse.ch (ThreatFox, URLhaus, MalwareBazaar), AlienVault OTX or a vendor's IOC repository. Raises the confidence score." },
  { terms: ["hash", "sha-256", "sha-1", "md5"], title: "File hash", group: "Indicators",
    text: "A fingerprint of a file (SHA-256, SHA-1 or MD5). The same file always has the same hash." },
  { terms: ["defanged", "copy (defanged)"], title: "Defanged", group: "Indicators",
    text: "Written so it can't be clicked by accident, e.g. evil[.]com or hxxp://. Queries and exports use the real value." },

  // ---- Microsoft Sentinel and sharing
  { terms: ["kql"], title: "KQL (Kusto Query Language)", group: "Microsoft Sentinel",
    text: "The query language of Microsoft Sentinel and Defender XDR. The KQL here are starting templates for hunting: review before use." },
  { terms: ["sentinel", "microsoft sentinel"], title: "Microsoft Sentinel", group: "Microsoft Sentinel",
    text: "Microsoft's cloud SIEM. The exports here load into it as a watchlist, threat intelligence (STIX) or hunting queries." },
  { terms: ["watchlist", "watchlist csv"], title: "Watchlist", group: "Microsoft Sentinel",
    text: "A list you upload to Sentinel and join against your logs. This one holds indicators with confidence 60+ that haven't expired." },
  { terms: ["stix", "stix 2.1 bundle", "stix bundle"], title: "STIX 2.1", group: "Microsoft Sentinel",
    text: "The standard format for sharing threat intelligence. Sentinel imports it into the ThreatIntelIndicators table." },
  { terms: ["externaldata", "live-feed kql"], title: "Live feed (externaldata)", group: "Microsoft Sentinel",
    text: "A KQL query that reads this site's indicator CSV directly each time it runs, so you always hunt on the current list without uploading anything." },
  { terms: ["tlp", "tlp:clear"], title: "TLP:CLEAR", group: "Microsoft Sentinel",
    text: "Traffic Light Protocol: CLEAR means the information is public and can be shared freely." },

  // ---- site panels and numbers
  { terms: ["updated", "data"], title: "Data freshness", group: "This site",
    text: "When the data was last refreshed. Green when current, amber after 12 hours, red after 2 days. Runs at 08:00, 13:00 and 18:00 UK time." },
  { terms: ["feeds", "sources"], title: "Feeds", group: "This site",
    text: "News and vendor research sources read on the last run, and how many responded." },
  { terms: ["items 24h", "items 30d", "reports"], title: "Reports", group: "This site",
    text: "Articles collected from the feeds in that period. Each is read by Claude (or the keyword engine) for actors, malware, CVEs and indicators." },
  { terms: ["stories", "story", "correlated story", "top stories now"], title: "Story", group: "This site",
    text: "Reports from at least two independent sources linked by the same actor, malware or CVE, i.e. the same event seen by several outlets. Claude double-checks they belong together." },
  { terms: ["engine"], title: "Engine", group: "This site",
    text: "Claude reads articles in detail; the free keyword engine is used when the daily Claude budget is spent, and Claude upgrades those articles later." },
  { terms: ["board briefing"], title: "Board briefing", group: "This site",
    text: "The day's most important threats in plain English for leadership: how urgent each one is, what to ask, and what to ask for." },
  { terms: ["briefing", "technical briefing"], title: "Technical briefing", group: "This site",
    text: "Claude's daily summary of the most important stories with a suggested action for each, written by the 08:00 run. Verify against the sources." },
  { terms: ["what's new", "since yesterday"], title: "What's new", group: "This site",
    text: "What changed compared with the previous morning's run: new reports, stories, CVEs added to KEV, EPSS jumps, new ransomware victims." },
  { terms: ["vendors"], title: "Vendors", group: "This site",
    text: "Software vendors ranked by how many of their CVEs are being exploited." },
  { terms: ["wire"], title: "Wire", group: "This site",
    text: "The latest reports as they arrive, newest first." },
  { terms: ["targets", "sectors", "countries"], title: "Targets", group: "This site",
    text: "Sectors and countries named as targeted in reports. Click one to see its stories, actors and victims, then narrow by another." },
  { terms: ["new"], title: "NEW", group: "This site",
    text: "Appeared since the previous day's 08:00 run." },
  { terms: ["relevant", "relevant?", "relevant to us", "relevant only"], title: "Relevant", group: "This site",
    text: "Matches your organisation profile. Solid badge: strong match (a product you run, a priority actor). Dashed: possible match (vendor, sector, country). Hover for the reasons." },
  { terms: ["in news"], title: "In the news", group: "This site",
    text: "This ransomware group also appears in news or vendor reports collected here." },
  { terms: ["critical", "high", "medium", "low", "severity"], title: "Severity", group: "This site",
    text: "Impact for defenders, judged per report: critical = active mass exploitation or a major breach; high = active exploitation or a serious campaign; medium and low = lesser or theoretical risk." },
  { terms: ["signals"], title: "Signals", group: "This site",
    text: "Badges showing why a CVE matters: on KEV, exploited in the wild, used by ransomware, public exploit code." },
  { terms: ["rank", "score"], title: "Rank", group: "This site",
    text: "Combines EPSS, KEV, ransomware use, recent news mentions, public exploits and CVSS. Higher = look at it first." },
  { terms: ["mentions 7d/30d", "mentions"], title: "Mentions", group: "This site",
    text: "How many collected reports mention it in the last 7 and 30 days." },
];

const index = new Map();
for (const g of GLOSSARY) for (const t of g.terms) index.set(t, g);

const norm = (s) => String(s || "").toLowerCase().replace(/[“”"]/g, "").replace(/\s+/g, " ")
  .replace(/\s*\(\d+\)\s*$/, "").replace(/\s*\d+\s*$/, "").trim();

// Finds the entry for a label like "KEV / Exploited", "Exploited vulnerabilities · 7 days" or "POC 15".
export function lookup(label) {
  const full = norm(label);
  if (!full || full.length > 60) return null;
  if (index.has(full)) return index.get(full);
  for (const part of full.split(/\s*[·/|:]\s*/)) {
    const p = norm(part);
    if (index.has(p)) return index.get(p);
  }
  const first = full.split(" ")[0];
  return index.get(first) || null;
}
