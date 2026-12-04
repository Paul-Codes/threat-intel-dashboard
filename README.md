# Threat Intel Kit

**AI-correlated threat intelligence, as a live HUD.** Threat Intel Kit reads public security news and vendor threat research every few hours, uses Claude to extract threat actors, malware, CVEs and MITRE ATT&CK techniques from each report, and links reports about the same activity into correlated stories.

![Threat Intel Kit dashboard](docs/screenshot.png)

**Live dashboard:** https://paul-codes.github.io/threat-intel-dashboard/

## What it does

- **Collects** ~400 items from 16 sources: The Hacker News, Krebs on Security, SecurityWeek, The Record, CISA advisories, and threat research from Unit 42, Cisco Talos, Microsoft, Securelist, Google Threat Intelligence, ESET, Proofpoint and Sekoia, plus UK and EU sources: the NCSC (Open Government Licence v3.0), CERT-EU advisories (CC BY 4.0) and Bitdefender Labs. It also pulls the CISA Known Exploited Vulnerabilities (KEV) catalogue. Feeds are chosen after reading each publisher's terms; sources whose terms restrict automated collection (BleepingComputer, Dark Reading, Check Point Research) aren't used.
- **Extracts** structured intel from each article with Claude (structured outputs): actors with aliases and motivation, malware, CVEs, ATT&CK techniques, targeted sectors and countries, IOCs, severity and a two-line summary.
- **Normalises** names against MITRE ATT&CK, so *Cozy Bear*, *Midnight Blizzard* and *NOBELIUM* all become **APT29**. Technique IDs that don't exist in ATT&CK are dropped, which guards against AI mistakes.
- **Correlates** reports that share an actor, malware family or CVE across **independent sources** into stories, scores what's trending, and builds a co-occurrence graph. Roundup posts ("Weekly Recap") are excluded from linking so they don't chain unrelated stories together.
- **CVE intelligence** (no AI cost): EPSS exploit probability (FIRST), CVSS, CWE and affected products (NVD), public exploits (Exploit-DB) and proof-of-concept repos (PoC-in-GitHub), CISA KEV and ransomware use, plus the actors and malware reported alongside each CVE. Each CVE gets an exploitation timeline (disclosed → first PoC → exploited in the wild → added to KEV) and a rank combining EPSS, KEV, ransomware, mentions, PoCs and CVSS. Vendors are ranked by exploited CVEs.
- **Microsoft Sentinel exports**: "Copy KQL" on every story, actor, malware and CVE: a `DeviceTvmSoftwareVulnerabilities` exposure query, and IOC hunts across `DeviceNetworkEvents`, `DnsEvents`, `CommonSecurityLog`, `DeviceFileEvents`, `EmailEvents`/`EmailUrlInfo` and `SigninLogs`. Indicators are refanged in queries and defanged on screen. Also a watchlist CSV for `_GetWatchlist('ThreatIntelKit_IOCs')` and a STIX 2.1 bundle for Sentinel Threat Intelligence (`ThreatIntelIndicators`). **All KQL is a starting template to review, not a validated detection.**
- **Actor profiles**: aliases, attributed country and motivation, targeted sectors and countries, favourite ATT&CK techniques (with a "new" flag for behaviour MITRE hasn't documented for the group), linked CVEs and malware, related actors, a 30-day activity chart, and MITRE's description and documented techniques and software.
- **ATT&CK heatmap**: an ATT&CK-style matrix (tactics as columns, in MITRE's current order) coloured by how many reports mention each technique in the last 30 or 7 days, with 7-day trend arrows and optional sub-techniques. Overlay any actor to see which techniques were seen in recent reporting versus documented by MITRE. Each technique opens a drawer with its description, actors, malware and source reports.
- **ATT&CK Navigator layers**: `exports/attack-navigator-layer.json` (layer format 4.5, score = reports in 30 days) and a per-actor layer from each actor profile (seen in reports vs MITRE documented). Open them at [mitre-attack.github.io/attack-navigator](https://mitre-attack.github.io/attack-navigator/) via **Open Existing Layer → Upload from local**.
- **Ransomware victims** (no AI cost): victims claimed on ransomware leak sites in the last 30 days, from [ransomware.live](https://www.ransomware.live/) (fallback: [RansomLook](https://www.ransomlook.io/)). Victims per day by group, most active groups with trends, sector and country breakdowns, a filterable victim table, and a drawer per group that links to the matching actor or malware in the news. Claims are unverified, and leak-site (.onion) links are never published.
- **What's new** (no AI cost): each run saves a small daily snapshot (`data/snapshots/`, 14 kept) and compares with the previous day's run and with about a week ago: new reports, new stories and stories picking up sources, actors/malware/CVEs seen for the first time, CVEs added to KEV or flagged for ransomware, EPSS jumps, first public exploits, actors using techniques not seen for them before, and new ransomware victims with surging groups. New items get a NEW badge across the site.
- **Search** (built in, no server, no third-party code): press `/` anywhere to search reports, stories, actors (names, aliases, MITRE descriptions), malware, CVEs (IDs, vendors, products), ATT&CK techniques, ransomware groups and victims, and indicators (defanged or not). Filter by kind with `actor:`, `malware:`, `cve:`, `ttp:`, `story:`, `report:`, `group:`, `victim:` or `ioc:`, and use "quoted phrases". Enter opens a full results page you can share. Overview panels (actors, malware, stories, KEV, vendors, wire) and long drawer lists (reports, victims) have their own filter boxes.
- **Affected scope**: Claude also records which vendors, products and versions are affected, the platforms and regions, and preconditions (internet-facing, needs authentication, needs user interaction), in the same call. Product names are normalised against CISA KEV, with one small cached Claude lookup per run for names KEV doesn't know.
- **Data quality**: actors only count as attributed when a report quotes evidence (passing mentions don't shape profiles); CVE IDs unknown to both NVD and KEV are marked "NOT IN NVD" and ranked lower; sector keywords match whole words; sources are weighted by reliability. Each day Claude double-checks a sample through the Message Batches API at half price: multi-source stories ("same event?"), hedged actor attributions, and 10 keyword-only articles, which gives the keyword engine's precision on the About page.
- **Organisation profile** (optional, browser only): describe the vendors and products you run (and which are internet-facing), your sectors, countries, regions, platforms and priority actors on the Profile page. The dashboard then marks matching reports, stories, CVEs, actors and ransomware victims as RELEVANT with the reasons, ranks them first, adds a "Relevant to you" section to What's new, a `rel:` search filter, a "Relevant only" switch, and relevant-only KQL, watchlist CSV and STIX exports. The profile stays in the browser's local storage: it is never uploaded or sent to Claude, and matching is plain code in the page. Export and import it as JSON.
- **Indicators (IOCs)**: every indicator gets a role (C2, payload, phishing, exfiltration, scanner, legitimate/compromised, sinkhole), a rule-based **confidence score 0–100** with the reasons shown, and an **expiry** by type (IPs 14 days, URLs 30, domains 60, hashes 180 after last reported). Cloud and CDN address ranges (AWS, Google, Cloudflare), the 10,000 most popular domains (Tranco) and sinkholes are marked as shared infrastructure and kept out of exports. Indicators are **confirmed, never imported**, by look-ups in abuse.ch ThreatFox / URLhaus / MalwareBazaar (`ABUSECH_AUTH_KEY`), AlienVault OTX (`OTX_API_KEY`) and the ESET and Unit 42 IOC repositories on GitHub; unclear ones get a batched Claude check. The watchlist CSV and STIX bundle hold only watchlist-ready indicators (confidence ≥ `TIK_IOC_MIN_CONFIDENCE`, default 60), and a ready-made `externaldata()` KQL query reads the CSV straight from the site, so Sentinel always hunts on the current list. Browse and filter them on the IOCs page.
- **Vendor security advisories** (early warning, no AI cost): PSIRT feeds from Microsoft, Fortinet, Cisco, Palo Alto Networks, Ivanti and Google Chrome, parsed by code. Cisco and Chrome are shown with titles; for Microsoft, Fortinet, Palo Alto Networks and Ivanti only facts are used (CVE IDs, product, severity, dates) with links back, because their website terms restrict republishing. Advisories appear in a 7-day panel (Microsoft's monthly release grouped by day), on each CVE (with an ADVISORY badge), in What's new and in search, and are matched against your profile; important advisory CVEs get full CVE intelligence.
- **Briefs**: once a day Claude writes two briefings from the top correlated stories: a technical one with a defensive action for each, and a plain-English one for leadership that says how urgent it is, what to ask and what to ask for. Fixed rules set the urgency, not Claude.
- **Publishes** a static site to GitHub Pages. The dashboard needs no server or database of its own; sign-in is an optional extra.

Without an API key it still works, using a deterministic keyword engine (CVE and ATT&CK ID patterns, plus the ATT&CK group and software catalogue with aliases). Claude adds the depth on top.

## How it works

```mermaid
flowchart LR
  A[RSS feeds x16] --> C[collect]
  K[CISA KEV] --> C
  M[MITRE ATT&CK] --> N
  C --> E{Claude extraction<br/>structured output}
  C -.no API key.-> H[keyword extractor]
  E --> N[normalise to ATT&CK]
  H --> N
  N --> R[correlate: entities,<br/>graph, stories]
  R --> B[Claude daily briefing]
  R --> J[site/data/dashboard.json]
  B --> J
  J --> P[GitHub Pages HUD]
```

A GitHub Action runs the pipeline three times a day on UK time, adjusting for GMT/BST automatically: a main run at about 08:00 (the day's Claude budget and the daily briefing, after overnight US news and morning European research) and light top-ups at 13:00 and 18:00. It can also be run on demand via Run workflow. Each run commits the refreshed data and redeploys the site.

| Path | What |
|---|---|
| `src/threat_intel_kit/collect.py` | Feeds, article text, CISA KEV |
| `src/threat_intel_kit/extract_ai.py` | Claude extraction (structured outputs, refusal fallback) |
| `src/threat_intel_kit/heuristic.py` | No-AI keyword extractor |
| `src/threat_intel_kit/attack.py` | MITRE ATT&CK index and alias resolver |
| `src/threat_intel_kit/correlate.py` | Entities, links, stories, scoring |
| `src/threat_intel_kit/brief.py` | Daily briefing |
| `src/threat_intel_kit/cve_intel.py` | EPSS, NVD, Exploit-DB, PoC-in-GitHub, timelines, vendor trends |
| `src/threat_intel_kit/actors.py` | Actor profiles |
| `src/threat_intel_kit/exports.py` | IOC normalisation, Sentinel watchlist CSV, STIX 2.1 bundle |
| `site/kql.js` | KQL templates built in the browser |
| `site/` | The dashboard: plain HTML/CSS/JS, three.js for the core, no build step |

## Run it locally

Requires [uv](https://docs.astral.sh/uv/).

```bash
uv run threat-intel-kit --no-ai          # keyword engine, no API key needed
export ANTHROPIC_API_KEY=sk-ant-...      # optional: enable Claude
uv run threat-intel-kit
python3 -m http.server 8765 --directory site   # open http://localhost:8765
```

Optional: a free [NVD API key](https://nvd.nist.gov/developers/request-an-api-key) as the `NVD_API_KEY` secret speeds up NVD lookups 10x (without it, about 60 new CVEs are enriched per run).

Settings (environment variables): `TIK_MODEL` (default `claude-sonnet-5-5`), `TIK_MAX_NEW` (Claude calls per run, default 40), `TIK_MAX_AI_PER_DAY` (default 120), `TIK_MAX_VERIFY_PER_DAY` (batched quality checks per day, default 40); all limits are capped at 300, `TIK_EXTRACT_EFFORT` (default `low`), `TIK_BRIEF_EFFORT` (default `medium`), `TIK_KEEP_DAYS` (default 45).

## Deploy your own

You need a GitHub account. Everything below is free except Claude, which is optional. Steps 1 to 3 give you a working dashboard.

### 1. Copy the code

[Fork this repository](https://github.com/Paul-Codes/threat-intel-dashboard/fork) and keep it **public**, so GitHub's machines and website hosting are free. In your fork, open **Actions** and click the button to enable workflows.

### 2. Turn on the website

Go to **Settings → Pages** and set **Source** to **GitHub Actions**.

### 3. Run the first update

Go to **Actions → Update threat intel → Run workflow**. When it finishes, your dashboard is at `https://YOUR-NAME.github.io/REPO-NAME/`. Without Claude it uses keyword matching, which finds less detail and writes no daily briefing.

Your copy starts with this project's existing articles. They drop off after 45 days.

### 4. Add Claude (optional, paid)

In the [Claude Console](https://platform.claude.com/), buy a small amount of credit and leave auto-reload off, so you can't spend more than you've added. Then choose one:

- **API key (simplest):** create a key, then in your repository go to **Settings → Secrets and variables → Actions → Secrets** and save it as `ANTHROPIC_API_KEY`.
- **Workload Identity Federation (no stored key):** in the Console, go to **Workload identity → Connect workload → GitHub Actions**. Use the subject `repo:OWNER@<owner-id>/REPO@<repo-id>:ref:refs/heads/main`. You can find both IDs with `gh api repos/OWNER/REPO --jq '.owner.id, .id'`. Then save these four IDs under **Settings → Secrets and variables → Actions → Variables**: `ANTHROPIC_FEDERATION_RULE_ID`, `ANTHROPIC_ORGANIZATION_ID`, `ANTHROPIC_SERVICE_ACCOUNT_ID` and `ANTHROPIC_WORKSPACE_ID`.

The next update uses Claude automatically. You don't need to edit the workflow.

### 5. Choose what starts the updates

- **GitHub's timer** is already in the workflow: 08:23, 13:23 and 18:23 UK time. In a fork, you may need to enable the workflow on its page under **Actions**. To change the times, edit the `cron` lines in `.github/workflows/update.yml` and the hours in the `gate` job.
- **A Supabase timer** is the alternative if GitHub's doesn't start, which happened on this project. Change the repository name in [`supabase/schedule.sql`](supabase/schedule.sql), follow the steps at the top of that file, then add a repository variable `BUILT_IN_TIMER` set to `off` so updates can't run twice.

### 6. Optional extras

- **Sign-in and team profiles:** follow [docs/ACCOUNTS-SETUP.md](docs/ACCOUNTS-SETUP.md). Until you do, sign-in is hidden on your copy.
- **More data:** add any of these free keys as repository secrets: `NVD_API_KEY` (faster CVE details), `ABUSECH_AUTH_KEY` and `OTX_API_KEY` (double-check indicators).

## Cost

Each run processes only articles it hasn't seen, capped at 120 Claude calls per day (the 08:00 run may use all of them; top-ups and manual runs default to 40) (`TIK_MAX_AI_PER_DAY`). Code pushes never call Claude; only the schedule and manual runs do. Quality checks are separate (`TIK_MAX_VERIFY_PER_DAY`, default 40 small low-effort requests a day, batched at half price); a batch submitted by one run is applied by the next. With Claude Sonnet 5.5 at low effort that's roughly a penny per article. Lower `TIK_MAX_NEW` or point `TIK_MODEL` at a smaller model to spend less.

## Using the Sentinel exports

1. **Watchlist:** download `exports/ThreatIntelKit_IOCs.csv` from the dashboard (Sentinel / Exports panel). In Sentinel, go to **Watchlists → New**, name it `ThreatIntelKit_IOCs`, set the search key to `Indicator`, and upload the file. Then use "Copy watchlist KQL".
2. **STIX:** download `exports/threat-intel-kit.stix.json`. In Sentinel, go to **Threat intelligence → Import → Import from a file** (STIX format). The indicators appear in `ThreatIntelIndicators`; "Copy STIX check KQL" lists them.
3. **Per item:** open any story, actor or CVE and use **Copy KQL**. Each block is a separate query, so click into one and press Run. CVE exposure queries use Defender TVM tables, so run them in Defender XDR advanced hunting or Sentinel in the Defender portal.

## Security notes

- Article text is untrusted. The extraction prompt tells Claude to treat it as data, and the output is constrained to a JSON schema.
- The front end inserts every string with `textContent` (never `innerHTML`), only renders `http(s)` links, and ships a strict Content Security Policy.
- This project stores no Claude API key. The workflow authenticates with **Workload Identity Federation**: GitHub's short-lived OIDC token is exchanged for a ~10 minute Claude token. The Anthropic rule only accepts this repository's `main` branch, matched by immutable repository and owner IDs, so forks, pull requests and other branches can't get a token. The token is scoped to a dedicated workspace with its own spend limit.
- The public site never calls Claude, so visitors can't spend your credit. On top of that, the pipeline caps Claude at 120 calls per day.
- IOCs are shown as published (usually defanged). Verify before blocking anything.

## Disclaimer

For situational awareness and research. AI extraction can be wrong or incomplete; every item links to its original source, which is the authority. Not affiliated with MITRE, CISA or any listed publisher. ATT&CK® is a registered trademark of The MITRE Corporation.

## Licence

MIT

## Accounts and teams (optional)

Sign in with GitHub to share an organisation profile with your team. Sign-in asks GitHub only for the `user:email` scope (no repository or organisation access), and no third-party scripts run on the site: three.js is served from `site/vendor/` (integrity-checked against npm), so the content security policy allows scripts from the site itself only. Teams have owners, editors and viewers, invite links (expiring, limited uses, stored hashed), and an audit log of every change. Settings (theme: dark, light or high contrast; lite mode; start page; panel layout; density) follow your account. It runs on a free Supabase project with row-level security; all writes go through checked database functions. Setup: [docs/ACCOUNTS-SETUP.md](docs/ACCOUNTS-SETUP.md). The site works exactly as before when accounts aren't configured.
