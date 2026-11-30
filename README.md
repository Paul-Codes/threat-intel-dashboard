# Threat Intel Kit

**AI-correlated threat intelligence, as a live HUD.** Threat Intel Kit reads public security news and vendor threat research every few hours, uses Claude to extract threat actors, malware, CVEs and MITRE ATT&CK techniques from each report, and links reports about the same activity into correlated stories.

![Threat Intel Kit dashboard](docs/screenshot.png)

**Live dashboard:** https://paul-codes.github.io/threat-intel-dashboard/

## What it does

- **Collects** ~450 items from 16 sources: The Hacker News, BleepingComputer, Krebs on Security, SecurityWeek, The Record, Dark Reading, CISA advisories, and threat research from Unit 42, Cisco Talos, Microsoft, Securelist, Google Threat Intelligence, Check Point, ESET, Proofpoint and Sekoia. It also pulls the CISA Known Exploited Vulnerabilities (KEV) catalogue.
- **Extracts** structured intel from each article with Claude (structured outputs): actors with aliases and motivation, malware, CVEs, ATT&CK techniques, targeted sectors and countries, IOCs, severity and a two-line summary.
- **Normalises** names against MITRE ATT&CK, so *Cozy Bear*, *Midnight Blizzard* and *NOBELIUM* all become **APT29**. Technique IDs that don't exist in ATT&CK are dropped, which guards against AI mistakes.
- **Correlates** reports that share an actor, malware family or CVE across **independent sources** into stories, scores what's trending, and builds a co-occurrence graph. Roundup posts ("Weekly Recap") are excluded from linking so they don't chain unrelated stories together.
- **Briefs**: once a day Claude writes an analyst briefing from the top correlated stories, with a concrete defensive action for each.
- **Publishes** a static site to GitHub Pages. There's no server, no database and nothing to attack.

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

A GitHub Action runs the pipeline (every 6 hours when the schedule is enabled, or on demand via Run workflow), commits the refreshed data, and redeploys the site.

| Path | What |
|---|---|
| `src/threat_intel_kit/collect.py` | Feeds, article text, CISA KEV |
| `src/threat_intel_kit/extract_ai.py` | Claude extraction (structured outputs, refusal fallback) |
| `src/threat_intel_kit/heuristic.py` | No-AI keyword extractor |
| `src/threat_intel_kit/attack.py` | MITRE ATT&CK index and alias resolver |
| `src/threat_intel_kit/correlate.py` | Entities, links, stories, scoring |
| `src/threat_intel_kit/brief.py` | Daily briefing |
| `site/` | The dashboard: plain HTML/CSS/JS, three.js for the core, no build step |

## Run it locally

Requires [uv](https://docs.astral.sh/uv/).

```bash
uv run threat-intel-kit --no-ai          # keyword engine, no API key needed
export ANTHROPIC_API_KEY=sk-ant-...      # optional: enable Claude
uv run threat-intel-kit
python3 -m http.server 8765 --directory site   # open http://localhost:8765
```

Settings (environment variables): `TIK_MODEL` (default `claude-sonnet-5-5`), `TIK_MAX_NEW` (new articles per run, default 40), `TIK_EXTRACT_EFFORT` (default `low`), `TIK_BRIEF_EFFORT` (default `medium`), `TIK_KEEP_DAYS` (default 45).

## Deploy your own

1. Fork or clone this repo.
2. Give the workflow Claude access. Either:
   - **Workload Identity Federation (recommended, no stored key):** in the Claude Console, go to Workload identity → Connect workload → GitHub Actions. Create a rule whose subject is your repo and `main` branch, using GitHub's immutable-ID format, e.g. `repo:OWNER@<owner-id>/REPO@<repo-id>:ref:refs/heads/main`. Add the service account to a dedicated workspace with a spend limit, then put your rule, organisation, service account and workspace IDs in `.github/workflows/update.yml`.
   - **Or an API key:** add a repository secret `ANTHROPIC_API_KEY` and pass it to the pipeline step instead.
   - Skip both to run keyword-only.
3. **Settings → Pages → Source: GitHub Actions.**
4. **Actions → Update threat intel → Run workflow.**

## Cost

Each run processes only articles it hasn't seen, capped at 40 per run and 120 Claude calls per day (`TIK_MAX_AI_PER_DAY`). Code pushes never call Claude; only the schedule and manual runs do. With Claude Sonnet 5.5 at low effort that's roughly a penny per article. Lower `TIK_MAX_NEW` or point `TIK_MODEL` at a smaller model to spend less.

## Security notes

- Article text is untrusted. The extraction prompt tells Claude to treat it as data, and the output is constrained to a JSON schema.
- The front end inserts every string with `textContent` (never `innerHTML`), only renders `http(s)` links, and ships a strict Content Security Policy.
- No API key exists. The workflow authenticates with **Workload Identity Federation**: GitHub's short-lived OIDC token is exchanged for a ~10 minute Claude token. The Anthropic rule only accepts this repository's `main` branch, matched by immutable repository and owner IDs, so forks, pull requests and other branches can't get a token. The token is scoped to a dedicated workspace with its own spend limit.
- The public site makes no API calls, so visitors can't spend your credit. On top of that, the pipeline caps Claude at 120 calls per day.
- IOCs are shown as published (usually defanged). Verify before blocking anything.

## Disclaimer

For situational awareness and research. AI extraction can be wrong or incomplete; every item links to its original source, which is the authority. Not affiliated with MITRE, CISA or any listed publisher. ATT&CK® is a registered trademark of The MITRE Corporation.

## Licence

MIT
