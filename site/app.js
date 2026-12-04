// Threat Intel Kit front end. Plain ES modules, no build step.
// Security note: every string from the data file came from the internet, so it
// is only ever inserted with textContent (never innerHTML), and links are
// restricted to http(s).
// The ?v= query keeps these modules in step with app.js after a deploy (Pages caches for 10 minutes).
import { startStreams } from "./streams.js?v=20261204g";
import { initTips } from "./tips.js?v=20261204g";
import { GLOSSARY } from "./glossary.js?v=20261204g";
import { authEnabled, initAuth, signIn, signOut, currentUser, onAuthChange, api, rpc } from "./auth.js?v=20261204g";
import { bundleKql, iocCsv, watchlistKql, stixImportedKql, cveExposureKql, externaldataKql } from "./kql.js?v=20261204g";

const TYPE_COLOR = { actor: "#ff4fb0", malware: "#a184ff", cve: "#ffc46b", technique: "#6fd6ff" };
const TYPE_LABEL = { actor: "Actor", malware: "Malware", cve: "CVE", technique: "Technique" };
const reduced = matchMedia("(prefers-reduced-motion: reduce)").matches;

const state = { data: null, ents: {}, arts: {}, stories: {}, related: {}, cves: {}, cveList: [], iocs: [], iocsByArticle: {}, actors: {}, actorList: [], techs: {}, techView: null, iocByKey: {}, rw: null, rwGroups: {}, rwByEntity: {}, changes: null, isNew: new Set(), profile: null, relOnly: false, rel: new Map(), catalog: null, adv: [], advByCve: {}, me: null, teams: [], team: null, settings: null };
const $ = (id) => document.getElementById(id);

// ---------- tiny DOM helpers ----------
function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v == null || v === false) continue;
    if (k === "class") node.className = v;
    else if (k === "style") {
      for (const [prop, val] of Object.entries(v)) {
        if (prop.startsWith("--")) node.style.setProperty(prop, val);
        else node.style[prop] = val;
      }
    }
    else if (k.startsWith("on")) node.addEventListener(k.slice(2), v);
    else if (k === "href") node.setAttribute("href", safeUrl(v));
    else node.setAttribute(k, v);
  }
  for (const c of children.flat()) {
    if (c == null || c === false) continue;
    node.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  // Clickable rows (div/tr/span with onclick) are reachable with Tab and open with Enter or Space.
  if (attrs.onclick && !["A", "BUTTON", "INPUT", "SELECT", "TEXTAREA"].includes(node.tagName)) {
    if (!node.hasAttribute("tabindex")) node.tabIndex = 0;
    if (!node.hasAttribute("role")) node.setAttribute("role", "button");
    node.addEventListener("keydown", (e) => {
      if ((e.key === "Enter" || e.key === " ") && e.target === node) { e.preventDefault(); node.click(); }
    });
  }
  return node;
}
function safeUrl(u) {
  if (typeof u !== "string") return "#";
  if (u.startsWith("#")) return u;
  try {
    const p = new URL(u, location.href);  // relative paths resolve to this site
    return p.protocol === "https:" || p.protocol === "http:" ? p.href : "#";
  } catch { return "#"; }
}
function ago(iso) {
  const s = (Date.now() - new Date(iso).getTime()) / 1000;
  if (!isFinite(s)) return "";
  if (s < 3600) return `${Math.max(1, Math.round(s / 60))}m ago`;
  if (s < 86400) return `${Math.round(s / 3600)}h ago`;
  return `${Math.round(s / 86400)}d ago`;
}
const fmtDate = (iso) => new Date(iso).toLocaleDateString(undefined, { day: "numeric", month: "short" });
const tc = (type) => ({ "--tc": TYPE_COLOR[type] || "#a184ff" });
function chip(key) {
  const e = state.ents[key];
  const [type, name] = key.split(":", 2).length === 2 ? [key.slice(0, key.indexOf(":")), key.slice(key.indexOf(":") + 1)] : ["", key];
  return el("a", { class: "chip", style: tc(type), href: e ? `#/e/${encodeURIComponent(key)}` : null, title: TYPE_LABEL[type] || "" },
    e ? e.name : name);
}
function sev(level) { return el("span", { class: `sev ${level}` }, level); }

// ---------- data ----------
const getJson = (path) => fetch(path, { cache: "no-cache" }).then((r) => (r.ok ? r.json() : null)).catch(() => null);

// All data files download in parallel. The overview draws as soon as
// dashboard.json arrives; the rest (CVEs, actors, ransomware...) fill in after.
async function load() {
  const pending = {
    cves: getJson("data/cves.json"), iocs: getJson("data/iocs.json"), actors: getJson("data/actors.json"),
    techniques: getJson("data/techniques.json"), ransomware: getJson("data/ransomware.json"),
    changes: getJson("data/changes.json"), catalog: getJson("data/catalog.json"),
    advisories: getJson("data/advisories.json"),
  };
  const res = await fetch("data/dashboard.json", { cache: "no-cache" });
  if (!res.ok) throw new Error(`data/dashboard.json: HTTP ${res.status}`);
  const data = await res.json();
  state.data = data;
  for (const e of data.entities) state.ents[e.key] = e;
  for (const a of data.articles) state.arts[a.id] = a;
  for (const s of data.stories) state.stories[s.id] = s;
  for (const { a, b, w } of data.edges) {
    (state.related[a] ||= []).push({ key: b, w });
    (state.related[b] ||= []).push({ key: a, w });
  }
  for (const k in state.related) state.related[k].sort((x, y) => y.w - x.w);
  // Wrapped in an object so the caller can draw before these arrive.
  return { rest: Promise.all(Object.values(pending)).then(([cv, io, ac, te, rw, ch, ca, ad]) => ({ cv, io, ac, te, rw, ch, ca, ad })) };
}

// The victim list (~130 KB compressed) loads only when a page needs it, or in the background after first paint.
let victimsPromise = null;
function ensureVictims() {
  if (!state.rw || state.rw.victimsLoaded) return Promise.resolve();
  victimsPromise ||= getJson("data/ransomware_victims.json").then((v) => {
    state.rw.victims = (v && v.victims) || [];
    state.rw.victimsLoaded = true;
    searchDocs = null;
    computeRelevance();
  });
  return victimsPromise;
}
const needsVictims = (h) => /^#\/(ransomware|search|t\/|e\/ransomware)/.test(h) || h.startsWith("#/e/ransomware");

function applyExtras({ cv, io, ac, te, rw, ch, ca, ad }) {
  if (ad) {
    state.adv = ad.items || [];
    for (const a of state.adv) {
      a.key = `adv:${a.vendor}|${a.id}`;
      for (const c of a.cves) (state.advByCve[c] ||= []).push(a);
    }
  }
  if (cv) {
    state.cveList = cv.cves || [];
    for (const c of state.cveList) state.cves[c.id] = c;
  }
  if (io) {
    state.iocs = io.iocs || [];
    for (const i of state.iocs) {
      state.iocByKey[`${i.kind}:${i.value}`] = i;
      for (const a of i.articles) (state.iocsByArticle[a] ||= []).push(i);
    }
  }
  if (ac) {
    state.actorList = ac.actors || [];
    for (const a of state.actorList) state.actors[a.name] = a;
  }
  if (te) {
    state.techView = te;
    for (const t of te.techniques) state.techs[t.id] = t;
  }
  if (rw) {
    state.rw = rw;
    // Older data had the victims inline; newer data keeps them in ransomware_victims.json.
    rw.victimsLoaded = Array.isArray(rw.victims) && rw.victims.length > 0;
    rw.victims = rw.victims || [];
    for (const g of rw.groups) {
      state.rwGroups[g.name] = g;
      for (const k of g.entities) (state.rwByEntity[k] ||= []).push(g.name);
    }
  }
  if (ch) {
    state.changes = ch;
    const w = ch.windows["1d"];
    if (w) {
      const add = (x) => state.isNew.add(x);
      w.articles.forEach((a) => add(`a:${a}`));
      w.stories_new.forEach((x) => add(`s:${x.id}`));
      w.stories_grown.forEach((x) => add(`s:${x.id}`));
      w.entities_new.forEach((x) => add(x.key));
      [...w.cves.kev_added, ...w.cves.ransomware, ...w.cves.epss_jumps.map((x) => x.id), ...w.cves.poc_new.map((x) => x.id)]
        .forEach((id) => add(`cve:${id}`));
      if (w.ransomware) {
        w.ransomware.victims.forEach((v) => add(`v:${v.g}|${v.t}`));
        [...w.ransomware.groups_new, ...w.ransomware.surges.map((x) => x.name)].forEach((g) => add(`rw:${g}`));
      }
    }
  }
  if (ca) state.catalog = ca;
}

// ---------- search ----------
// Built in the browser from data already loaded: no server, no third-party code.
const KIND_LABEL = { actor: "Actors", malware: "Malware & tools", cve: "CVEs", technique: "ATT&CK techniques",
  story: "Stories", report: "Reports", group: "Ransomware groups", victim: "Ransomware victims", ioc: "Indicators",
  advisory: "Vendor advisories" };
const KIND_ONE = { actor: "Actor", malware: "Malware", cve: "CVE", technique: "Technique", story: "Story",
  report: "Report", group: "Group", victim: "Victim", ioc: "IOC", advisory: "Advisory" };
const KIND_ALIASES = { actor: "actor", actors: "actor", apt: "actor", malware: "malware", tool: "malware", cve: "cve",
  ttp: "technique", technique: "technique", tech: "technique", attack: "technique", story: "story", stories: "story",
  report: "report", article: "report", news: "report", group: "group", ransomware: "group", gang: "group",
  victim: "victim", victims: "victim", ioc: "ioc", indicator: "ioc", advisory: "advisory", psirt: "advisory", patch: "advisory" };
const refangText = (t) => String(t || "").replace(/\[\.\]|\(\.\)|\{\.\}/g, ".").replace(/hxxp/gi, "http").replace(/\[:\]/g, ":");
const normText = (t) => refangText(t).toLowerCase().normalize("NFKD").replace(/[̀-ͯ]/g, "");
const tokens = (t) => normText(t).split(/[^a-z0-9.@_-]+/).flatMap((w) => [w, ...(/[.@_-]/.test(w) ? w.split(/[.@_-]+/) : [])]).filter((w) => w.length > 0);

function editWithin1(a, b) {
  if (Math.abs(a.length - b.length) > 1) return false;
  let i = 0, j = 0, edits = 0;
  while (i < a.length && j < b.length) {
    if (a[i] === b[j]) { i++; j++; continue; }
    if (++edits > 1) return false;
    if (a.length > b.length) i++; else if (b.length > a.length) j++; else { i++; j++; }
  }
  return edits + (a.length - i) + (b.length - j) <= 1;
}

let searchDocs = null;
function buildSearchIndex() {
  const docs = [];
  const add = (kind, title, sub, fields, go, date, rk) => {
    const f = fields.map(([text, w, exact]) => ({ w, exact: !!exact, toks: [...new Set(tokens(text))], text: normText(text) }));
    docs.push({ kind, title, sub, fields: f, all: f.map((x) => x.text).join(" "), go, date, rk });
  };
  const d = state.data;
  const actorNames = new Set();
  for (const a of state.actorList) {
    actorNames.add(a.name);
    add("actor", a.name, [a.attack_id, a.attributed_country, a.motivation, `${a.count_30d} reports in 30d`].filter(Boolean).join(" · "),
      [[a.name, 6], [a.attack_id || "", 6], [a.aliases.join(" "), 5], [a.description, 1], [a.sectors.map((x) => x[0]).join(" "), 1, true]],
      `#/e/${encodeURIComponent(a.key)}`, a.last_seen, a.key);
  }
  for (const e of d.entities) {
    if (e.type === "actor" && actorNames.has(e.name)) continue;
    if (e.type === "actor" || e.type === "malware") {
      add(e.type, e.name, `${e.count_30d} reports in 30d`, [[e.name, 6], [e.attack_id || "", 6], [e.aliases.join(" "), 5]],
        `#/e/${encodeURIComponent(e.key)}`, e.last_seen, e.key);
    }
  }
  const cveSeen = new Set();
  for (const c of state.cveList) {
    cveSeen.add(c.id);
    const product = c.kev ? `${c.kev.vendor} ${c.kev.product}` : c.products.length ? `${c.products[0].vendor} ${c.products[0].product}` : "";
    add("cve", c.id, [product, c.kev ? "KEV" : "", c.epss != null ? `EPSS ${pct(c.epss)}` : ""].filter(Boolean).join(" · "),
      [[c.id, 6], [product, 4], [c.products.map((p) => `${p.vendor} ${p.product}`).join(" "), 3],
       [[...c.actors, ...c.malware].join(" "), 2], [c.description, 1]],
      `#/e/${encodeURIComponent("cve:" + c.id)}`, c.timeline && c.timeline.disclosed, `cve:${c.id}`);
  }
  for (const e of d.entities) if (e.type === "cve" && !cveSeen.has(e.name)) {
    add("cve", e.name, e.detail.product || "", [[e.name, 6], [e.detail.product || "", 4]], `#/e/${encodeURIComponent(e.key)}`, e.last_seen);
  }
  for (const t of (state.techView ? state.techView.techniques : [])) {
    add("technique", `${t.id} ${t.name}`, `${t.tactics.join(", ")} · ${t.count_30d} reports in 30d`,
      [[t.id, 6], [t.name, 5], [t.tactics.join(" "), 2], [t.description, 1]], `#/e/${encodeURIComponent("technique:" + t.id)}`);
  }
  for (const st of d.stories) {
    add("story", st.title, `${st.articles.length} reports · ${st.sources.slice(0, 3).join(", ")}`,
      [[st.title, 4], [st.summary || "", 1], [st.sources.join(" "), 1], [st.entities.map((k) => k.split(":").slice(1).join(":")).join(" "), 2]],
      `#/s/${st.id}`, st.last_seen, `s:${st.id}`);
  }
  for (const a of d.articles) {
    add("report", a.title, `${a.source} · ${fmtDate(a.published)}`,
      [[a.title, 4], [a.summary || "", 1], [a.source, 1], [(a.entities || []).map((k) => k.split(":").slice(1).join(":")).join(" "), 2],
       [(a.affected || []).map((p) => `${p.vendor} ${p.product}`).join(" "), 3]],
      () => openArticle(a.id), a.published, `a:${a.id}`);
  }
  if (state.rw) {
    for (const g of state.rw.groups) {
      add("group", g.name, `${g.count_7d} victims in 7d · ${g.count_30d} in 30d`, [[g.name, 6]], rwKey(g.name), g.last, `rw:${g.name}`);
    }
    for (const v of state.rw.victims) {
      add("victim", v.t, `${v.g} · ${v.s} · ${v.c} · ${v.d.slice(0, 10)}`,
        [[v.t, 5], [v.w, 5], [v.g, 2], [`${v.s} ${v.c}`, 1], [v.x, 1]], rwKey(v.g), v.d, `v:${v.g}|${v.t}`);
    }
  }
  for (const a of state.adv) {
    add("advisory", `${a.vendor}: ${advLabel(a)}`, `${a.cves.slice(0, 4).join(", ")}${a.cves.length > 4 ? " …" : ""} · ${fmtDate(a.published)}`,
      [[a.vendor, 4], [a.product || "", 4], [a.cves.join(" "), 6], [a.title || a.id, 3], [a.impact || "", 1]],
      () => window.open(a.url, "_blank", "noopener"), a.published, a.key);
  }
  for (const i of state.iocs) {
    add("ioc", i.display, `${i.subtype} · confidence ${i.confidence ?? "–"} · ${i.role_label || "role unknown"}`,
      [[i.value, 6], [[...i.actors, ...i.malware].join(" "), 2], [i.role_label || "", 1]],
      iocHref(i), i.last_seen, `ioc:${i.kind}:${i.value}`);
  }
  searchDocs = docs;
}

function parseQuery(raw) {
  let kind = null;
  const phrases = [];
  let rest = String(raw || "").replace(/"([^"]+)"/g, (_, p) => { phrases.push(normText(p)); return " "; });
  let rel = false;
  rest = rest.replace(/(^|\s)(rel|relevant):(?=\S|\s|$)/gi, (m, sp) => { rel = true; return sp; });
  rest = rest.replace(/(^|\s)([a-z]+):(?=\S|\s|$)/gi, (m, sp, k) => {  // "cve:x" and "cve: x" both work
    const kk = KIND_ALIASES[k.toLowerCase()];
    if (kk && !kind) { kind = kk; return sp; }
    return m;
  });
  // "cve:CVE-2026-1" style prefixes leave the id in place
  return { kind, rel, phrases, toks: tokens(rest), raw: raw.trim() };
}

function searchAll(raw, limit = 200) {
  if (!searchDocs) buildSearchIndex();
  const q = parseQuery(raw);
  if (!q.toks.length && !q.phrases.length) {
    const pool = searchDocs.filter((x) => (!q.kind || x.kind === q.kind) && (!q.rel || relOf(x.rk)));
    return { q, results: q.kind || q.rel ? pool.sort((a, b) => relRank(b.rk) - relRank(a.rk)).slice(0, limit).map((doc) => ({ doc, score: 1 })) : [] };
  }
  const results = [];
  for (const doc of searchDocs) {
    if (q.kind && doc.kind !== q.kind) continue;
    if (q.rel && !relOf(doc.rk)) continue;
    if (q.phrases.some((p) => !doc.all.includes(p))) continue;
    let score = q.phrases.length * 5, ok = true;
    for (const qt of q.toks) {
      let best = 0;
      for (const f of doc.fields) {
        for (const t of f.toks) {
          let m = 0;
          if (t === qt) m = 3;
          else if (f.exact) m = 0;  // facet words like sectors: whole words only ("hospital" ≠ "hospitality")
          else if (t.startsWith(qt)) m = 2;
          else if (qt.length >= 4 && !/\d/.test(qt) && t.includes(qt)) m = 1;
          else if (qt.length >= 5 && !/\d/.test(qt) && editWithin1(qt, t)) m = 0.8;  // typos, but never in IDs
          if (m * f.w > best) best = m * f.w;
        }
      }
      if (!best) { ok = false; break; }
      score += best;
    }
    if (ok) results.push({ doc, score: score + relRank(doc.rk) * 2 });
  }
  results.sort((a, b) => b.score - a.score || String(b.doc.date || "").localeCompare(String(a.doc.date || "")));
  return { q, results: results.slice(0, limit) };
}

function highlight(text, q) {
  const words = [...q.toks.filter((t) => t.length > 1), ...q.phrases].sort((a, b) => b.length - a.length);
  if (!words.length) return [text];
  const esc = words.map((w) => w.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"));
  const re = new RegExp(`(${esc.join("|")})`, "gi");
  return String(text).split(re).map((part, i) => (i % 2 ? el("mark", {}, part) : part));
}
function goResult(doc) {
  if (typeof doc.go === "function") doc.go(); else location.hash = doc.go;
}
function resultRow(r, q, extra = {}) {
  return el("div", { class: "sr-row", role: "option", ...extra, onclick: () => { closeSearchPop(); goResult(r.doc); } },
    el("div", { class: "t" }, el("span", { class: `sr-kind k-${r.doc.kind}` }, KIND_ONE[r.doc.kind]), " ", ...highlight(r.doc.title, q), r.doc.rk ? relBadge(r.doc.rk) : null),
    r.doc.sub ? el("div", { class: "s" }, r.doc.sub) : null);
}

let searchSel = -1;
function closeSearchPop() { const p = $("search-pop"); if (p) p.hidden = true; searchSel = -1; }
function initSearch() {
  const input = $("q"), pop = $("search-pop");
  const draw = () => {
    const v = input.value.trim();
    if (!v) { closeSearchPop(); return; }
    const { q, results } = searchAll(v, 400);
    const byKind = new Map();
    for (const r of results) { if (!byKind.has(r.doc.kind)) byKind.set(r.doc.kind, []); byKind.get(r.doc.kind).push(r); }
    const groups = [...byKind.entries()].sort((a, b) => b[1][0].score - a[1][0].score);
    let idx = 0;
    pop.replaceChildren(...(results.length ? groups.flatMap(([kind, rs]) => [
      el("div", { class: "sr-head" }, `${KIND_LABEL[kind]} (${rs.length})`),
      ...rs.slice(0, 4).map((r) => resultRow(r, q, { "data-i": String(idx++) })),
    ]) : [el("div", { class: "dim", style: { padding: "10px" } }, "No matches.")]),
    el("a", { class: "sr-all", href: `#/search?q=${encodeURIComponent(v)}`, onclick: closeSearchPop },
      `See all ${results.length >= 400 ? "400+" : results.length} results →`));
    pop.hidden = false;
    searchSel = -1;
  };
  input.addEventListener("input", draw);
  input.addEventListener("focus", () => input.value.trim() && draw());
  input.addEventListener("keydown", (e) => {
    const rows = [...pop.querySelectorAll(".sr-row")];
    if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      e.preventDefault();
      if (!rows.length) return;
      searchSel = (searchSel + (e.key === "ArrowDown" ? 1 : -1) + rows.length) % rows.length;
      rows.forEach((r, i) => r.classList.toggle("sel", i === searchSel));
      rows[searchSel].scrollIntoView({ block: "nearest" });
    } else if (e.key === "Enter") {
      e.preventDefault();
      if (searchSel >= 0 && rows[searchSel]) rows[searchSel].click();
      else if (input.value.trim()) { location.hash = `#/search?q=${encodeURIComponent(input.value.trim())}`; closeSearchPop(); input.blur(); }
    } else if (e.key === "Escape") { closeSearchPop(); input.blur(); }
  });
  document.addEventListener("keydown", (e) => {
    if (e.key === "/" && !/^(INPUT|TEXTAREA|SELECT)$/.test(document.activeElement.tagName)) { e.preventDefault(); input.focus(); input.select(); }
  });
  document.addEventListener("click", (e) => { if (!e.target.closest(".search")) closeSearchPop(); });
}

function viewSearch() {
  const params = new URLSearchParams((location.hash.split("?")[1]) || "");
  const input = el("input", { value: params.get("q") || "", placeholder: "Search everything… (try actor:, cve:, ttp:, victim:, ioc:, rel:, \"phrases\")", "aria-label": "Search" });
  const kinds = el("div", { class: "sr-kinds" });
  const list = el("div", {});
  let kindFilter = params.get("k") || "";
  const draw = () => {
    const { q, results } = searchAll(input.value, 2000);
    const counts = new Map();
    for (const r of results) counts.set(r.doc.kind, (counts.get(r.doc.kind) || 0) + 1);
    if (kindFilter && !counts.has(kindFilter)) kindFilter = "";
    kinds.replaceChildren(
      el("button", { type: "button", class: `btn ghost${kindFilter ? "" : " on"}`, onclick: () => { kindFilter = ""; draw(); } }, `All ${results.length}`),
      ...Object.keys(KIND_LABEL).filter((k) => counts.has(k)).map((k) =>
        el("button", { type: "button", class: `btn ghost${kindFilter === k ? " on" : ""}`, onclick: () => { kindFilter = k; draw(); } }, `${KIND_LABEL[k]} ${counts.get(k)}`)));
    const shown = results.filter((r) => !kindFilter || r.doc.kind === kindFilter);
    list.replaceChildren(...(input.value.trim()
      ? shown.length ? shown.slice(0, 300).map((r) => resultRow(r, q)) : [el("div", { class: "dim" }, "No matches.")]
      : [el("div", { class: "dim" }, "Type to search across reports, stories, actors, malware, CVEs, techniques, ransomware groups and victims, and indicators.")]));
    if (shown.length > 300) list.append(el("div", { class: "dim", style: { marginTop: "8px" } }, `Showing the top 300 of ${shown.length}. Narrow the search to see more.`));
    history.replaceState(null, "", `#/search?q=${encodeURIComponent(input.value)}${kindFilter ? `&k=${kindFilter}` : ""}`);
  };
  input.addEventListener("input", draw);
  draw();
  setTimeout(() => input.focus(), 0);
  return [el("h2", {}, "Search"), el("div", { class: "toolbar" }, input), kinds, list];
}

// Small inline filter for list panels: filters the panel's full data, not just the visible rows.
const matchesAll = (q, ...fields) => {
  const toks = tokens(q);
  if (!toks.length) return true;
  const hay = normText(fields.flat().filter(Boolean).join(" "));
  return toks.every((t) => hay.includes(t));
};
function panelFilter(bodyId, placeholder, draw) {
  const body = $(bodyId);
  const header = body.parentElement.querySelector("header");
  let input = header.querySelector("input.pf");
  if (!input) {
    input = el("input", { class: "pf", type: "search", placeholder, "aria-label": placeholder });
    const tail = header.children[1];
    if (tail) header.insertBefore(input, tail); else header.append(input);
    input.addEventListener("input", () => draw(input.value));
    input.addEventListener("click", (e) => e.stopPropagation());
  }
  draw(input.value);
}
function reportList(arts) {
  return arts.length > 8
    ? listFilter("Filter reports…", arts, articleRow, (a) => [a.title, a.summary, a.source])
    : arts.map(articleRow);
}
function listFilter(placeholder, items, render, hay, as = "div") {
  const box = as === "table" ? el("tbody") : el("div", {});
  const input = el("input", { class: "lf", type: "search", placeholder, "aria-label": placeholder });
  const draw = () => box.replaceChildren(...items.filter((x) => matchesAll(input.value, hay(x))).map(render));
  input.addEventListener("input", draw);
  draw();
  return [input, as === "table" ? el("table", { class: "ents" }, box) : box];
}

// ---------- organisation profile (browser only) ----------
// The profile never leaves this browser: it is kept in localStorage, never sent
// anywhere, and matching runs here as plain code (no Claude, no server).
const PROFILE_KEY = "tik.profile.v1";
const RELONLY_KEY = "tik.relevantOnly";
const EMPTY_PROFILE = () => ({ version: 1, products: [], sectors: [], countries: [], regions: [], platforms: [], actors: [] });
function loadProfile() {
  try {
    const raw = localStorage.getItem(PROFILE_KEY);
    if (!raw) return null;
    return sanitizeProfile(JSON.parse(raw));
  } catch { return null; }
}
function sanitizeProfile(p) {
  const str = (x, n = 80) => String(x == null ? "" : x).slice(0, n).trim();
  const list = (xs, n = 200) => (Array.isArray(xs) ? xs : []).map((x) => str(x)).filter(Boolean).slice(0, n);
  return {
    version: 1,
    products: (Array.isArray(p.products) ? p.products : []).slice(0, 300)
      .map((x) => ({ vendor: str(x.vendor), product: str(x.product), internet: !!x.internet }))
      .filter((x) => x.vendor || x.product),
    sectors: list(p.sectors), countries: list(p.countries), regions: list(p.regions),
    platforms: list(p.platforms), actors: list(p.actors),
  };
}
function saveProfile(p) {
  try { localStorage.setItem(PROFILE_KEY, JSON.stringify(p)); } catch { /* storage blocked: profile lasts this visit only */ }
  state.profile = p;
  computeRelevance();
  renderStage();
  renderSummary();
}
function clearProfile() {
  try { localStorage.removeItem(PROFILE_KEY); localStorage.removeItem(RELONLY_KEY); } catch { /* ignore */ }
  state.profile = null;
  state.relOnly = false;
  computeRelevance();
  renderStage();
  renderSummary();
}
const profileEmpty = (p) => !p || !(p.products.length || p.sectors.length || p.countries.length || p.regions.length || p.platforms.length || p.actors.length);

// ---- matching helpers ----
const nz = (t) => String(t || "").toLowerCase().replace(/[^a-z0-9]+/g, "");
const looseEq = (a, b) => { const x = nz(a), y = nz(b); return !!x && !!y && (x === y || (x.length >= 4 && y.includes(x)) || (y.length >= 4 && x.includes(y))); };
function sectorIds(text) {
  const words = ` ${String(text || "").toLowerCase().replace(/[^a-z0-9&+-]+/g, " ")} `;
  const out = new Set();
  for (const [canon, syns] of Object.entries((state.catalog && state.catalog.sectors) || {})) {
    if (syns.some((w) => words.includes(` ${w} `)) || words.includes(` ${canon.toLowerCase()} `)) out.add(canon);
  }
  return out;
}
let countryIdx = null;
function countryOf(text) {
  if (!state.catalog) return null;
  if (!countryIdx) {
    countryIdx = new Map();
    for (const c of state.catalog.countries) for (const n of [c.name, c.code, ...c.aliases]) countryIdx.set(nz(n), c);
  }
  return countryIdx.get(nz(text)) || null;
}

// A vendor name typed into the Product box ("JetBrains") means all of that vendor's products.
let vendorIdx = null;
function isVendorName(text) {
  if (!state.catalog) return false;
  if (!vendorIdx) vendorIdx = new Set(state.catalog.vendors.map(nz));
  return vendorIdx.has(nz(text));
}
function productReasons(p, vendor, product, internetFacing, where) {
  const out = [];
  for (const mine of p.products) {
    const asVendor = !!mine.product && isVendorName(mine.product) && (!mine.vendor || nz(mine.vendor) === nz(mine.product));
    const myVendor = mine.vendor || (asVendor ? mine.product : "");
    const vOk = myVendor && vendor && looseEq(myVendor, vendor);
    const pOk = mine.product && product && (asVendor ? nz(mine.product) === nz(product) : looseEq(mine.product, product));
    if (pOk && (vOk || !myVendor || !vendor)) {
      const exposed = mine.internet && internetFacing === "yes";
      out.push({ level: "high", w: exposed ? 6 : 4, text: exposed
        ? `Your internet-facing ${mine.vendor} ${mine.product} is affected${where}`
        : `You use ${mine.vendor ? mine.vendor + " " : ""}${mine.product}${where}` });
    } else if (vOk && (!mine.product || asVendor)) {
      out.push({ level: "medium", w: 2, text: `You use ${myVendor} products (${product || vendor})${where}` });
    }
  }
  return out;
}
function targetReasons(p, sectors, countries, regions) {
  const out = [];
  const mySectors = new Set(p.sectors);
  const hitS = [...new Set(sectors.flatMap((s) => [...sectorIds(s)]))].filter((s) => mySectors.has(s));
  if (hitS.length) out.push({ level: "medium", w: 2, text: `Targets your sector: ${hitS.join(", ")}` });
  const myC = new Set(p.countries.map((c) => (countryOf(c) || { name: c }).name));
  const hitC = [...new Set(countries.map((c) => (countryOf(c) || { name: c }).name))].filter((c) => myC.has(c));
  if (hitC.length) out.push({ level: "medium", w: 2, text: `Targets your country: ${hitC.join(", ")}` });
  if (!hitC.length && p.regions.length) {
    const reg = new Set([...regions, ...countries.map((c) => (countryOf(c) || {}).region).filter(Boolean)]);
    const hitR = p.regions.filter((r) => [...reg].some((x) => looseEq(x, r)));
    if (hitR.length) out.push({ level: "medium", w: 1, text: `Targets your region: ${hitR.join(", ")}` });
  }
  return out;
}
function actorReasons(p, names) {
  const mine = p.actors;
  const hits = names.filter((n) => mine.some((m) => looseEq(m, n) || (state.actors[n] && state.actors[n].aliases.some((al) => looseEq(m, al)))));
  return hits.length ? [{ level: "high", w: 5, text: `Priority actor: ${[...new Set(hits)].join(", ")}` }] : [];
}
function platformReasons(p, platforms) {
  const hits = (platforms || []).filter((x) => p.platforms.some((m) => looseEq(m, x)));
  return hits.length ? [{ level: "medium", w: 1, text: `Your platform: ${[...new Set(hits)].join(", ")}` }] : [];
}
function verdict(reasons) {
  if (!reasons.length) return null;
  const seen = new Set();
  const uniq = reasons.filter((r) => !seen.has(r.text) && seen.add(r.text)).sort((a, b) => b.w - a.w);
  const score = uniq.reduce((s, r) => s + r.w, 0);
  return { level: uniq.some((r) => r.level === "high") || score >= 4 ? "high" : "medium", score, reasons: uniq.slice(0, 6).map((r) => r.text) };
}

function cveRelevance(p, c) {
  const reasons = [];
  const pairs = [...(c.kev ? [[c.kev.vendor, c.kev.product]] : []), ...c.products.map((x) => [x.vendor, x.product])];
  for (const [v, pr] of pairs) reasons.push(...productReasons(p, v, pr, null, ""));
  reasons.push(...actorReasons(p, c.actors || []));
  return verdict(reasons);
}
function computeRelevance() {
  const rel = new Map();
  state.rel = rel;
  const p = state.profile;
  if (profileEmpty(p) || !state.data) { updateRelUi(); return; }
  const cveV = new Map();
  for (const c of state.cveList) { const v = cveRelevance(p, c); if (v) { cveV.set(c.id, v); rel.set(`cve:${c.id}`, v); } }
  for (const a of state.data.articles) {
    const reasons = [];
    const pre = a.preconditions || {};
    for (const x of a.affected || []) reasons.push(...productReasons(p, x.vendor, x.product, pre.internet_facing, ""));
    reasons.push(...platformReasons(p, a.platforms));
    const actorNames = a.entities.filter((k) => k.startsWith("actor:")).map((k) => k.slice(6))
      .filter((n) => !a.attribution || a.attribution[n] !== "mentioned");
    reasons.push(...actorReasons(p, actorNames));
    for (const k of a.entities.filter((k) => k.startsWith("cve:"))) {
      const v = cveV.get(k.slice(4));
      if (v) reasons.push({ level: v.level, w: v.score >= 4 ? 4 : 2, text: `${k.slice(4)}: ${v.reasons[0]}` });
    }
    reasons.push(...targetReasons(p, a.sectors || [], a.countries || [], a.regions || []));
    const v = verdict(reasons);
    if (v) rel.set(`a:${a.id}`, v);
  }
  for (const s of state.data.stories) {
    const vs = s.articles.map((id) => rel.get(`a:${id}`)).filter(Boolean);
    if (vs.length) rel.set(`s:${s.id}`, verdict(vs.flatMap((v) => v.reasons.map((t) => ({ level: v.level, w: v.score / v.reasons.length, text: t })))));
  }
  for (const a of state.actorList) {
    // Many actors hit the same big sectors and countries, so for actors a targeting
    // match needs both your sector and your country (when your profile has both).
    const t = targetReasons(p, a.sectors.map((x) => x[0]), a.countries.map((x) => x[0]), []);
    const needBoth = p.sectors.length && p.countries.length;
    const targetOk = needBoth ? t.length >= 2 : t.length >= 1;
    const reasons = [...actorReasons(p, [a.name]), ...(targetOk ? t : [])];
    const v = verdict(reasons);
    if (v) rel.set(a.key, v);
  }
  for (const e of state.data.entities) {
    if (rel.has(e.key) || e.type === "technique") continue;
    // With products in the profile, a CVE must match them itself: sharing a report isn't enough.
    if (e.type === "cve" && p.products.length) continue;
    const hits = e.articles.filter((id) => (rel.get(`a:${id}`) || {}).level === "high" && !(state.arts[id] || {}).roundup).length;
    if (hits) rel.set(e.key, { level: "medium", score: 2, reasons: [`In ${hits} report(s) highly relevant to you`] });
  }
  for (const a of state.adv) {
    const reasons = productReasons(p, a.vendor, a.product || "", null, ` (${a.vendor} advisory)`);
    for (const c of a.cves) { const v = cveV.get(c); if (v) reasons.push({ level: v.level, w: 3, text: `${c}: ${v.reasons[0]}` }); }
    const v = verdict(reasons.slice(0, 8));
    if (v) rel.set(a.key, v);
  }
  for (const i of state.iocs) {
    const vs = i.articles.map((id) => rel.get(`a:${id}`)).filter(Boolean);
    const reasons = actorReasons(p, i.actors);
    if (vs.some((v) => v.level === "high")) reasons.push({ level: "medium", w: 2, text: "Reported in a story highly relevant to you" });
    const v = verdict(reasons);
    if (v) rel.set(`ioc:${i.kind}:${i.value}`, v);
  }
  if (state.rw) {
    const myS = new Set(p.sectors);
    const myC = new Set(p.countries.map((c) => (countryOf(c) || {}).code).filter(Boolean));
    const byGroup = new Map();
    for (const v of state.rw.victims) {
      const sHit = [...sectorIds(v.s)].some((s) => myS.has(s));
      const cHit = myC.has(v.c);
      if (!sHit && !cHit) continue;
      const g = byGroup.get(v.g) || { both: 0, any: 0 };
      g.any++; if (sHit && cHit) g.both++;
      byGroup.set(v.g, g);
      if (sHit && cHit) rel.set(`v:${v.g}|${v.t}`, { level: "medium", score: 3, reasons: ["Victim in your sector and country"] });
      else if (sHit && !myC.size) rel.set(`v:${v.g}|${v.t}`, { level: "medium", score: 2, reasons: ["Victim in your sector"] });
    }
    for (const g of state.rw.groups) {
      const reasons = actorReasons(p, [g.name, ...g.entities.map((k) => k.split(":").slice(1).join(":"))]);
      const hit = byGroup.get(g.name);
      if (hit && (hit.both || (!myC.size || !myS.size))) {
        reasons.push({ level: hit.both >= 3 ? "high" : "medium", w: hit.both >= 3 ? 4 : 2,
          text: hit.both ? `${hit.both} victim(s) in your sector and country in 30 days` : `${hit.any} victim(s) matching your profile in 30 days` });
      }
      const v = verdict(reasons);
      if (v) rel.set(`rw:${g.name}`, v);
    }
  }
  updateRelUi();
}
const relOf = (key) => (state.rel ? state.rel.get(key) : null);
// The filter only applies when there is a profile to match against.
const relOn = () => state.relOnly && !profileEmpty(state.profile);
const relKeep = (key) => !relOn() || !!relOf(key);
const orNone = (rows, q) => (rows.length || !(relOn() || q) ? rows
  : [el("div", { class: "dim" }, q ? "No matches." : "Nothing here matches your profile.")]);
const relRank = (key) => { const v = relOf(key); return v ? (v.level === "high" ? 2 : 1) : 0; };
function relBadge(key) {
  const v = relOf(key);
  return v ? el("span", { class: `rel-badge ${v.level}`, title: `Relevant to you:\n• ${v.reasons.join("\n• ")}` }, v.level === "high" ? "RELEVANT" : "RELEVANT?") : null;
}
const marks = (key) => [newBadge(key), relBadge(key)];
// Keep relevant items only (when the switch is on) and rank relevant ones first (when a profile exists).
function relView(items, keyOf) {
  const kept = items.filter((x) => relKeep(keyOf(x)));
  if (profileEmpty(state.profile)) return kept;
  return kept.map((x, i) => [x, i]).sort((a, b) => relRank(keyOf(b[0])) - relRank(keyOf(a[0])) || a[1] - b[1]).map((x) => x[0]);
}
function relSection(key) {
  const v = relOf(key);
  if (!v) return null;
  return el("section", { class: "rel-sec" }, el("h4", {}, v.level === "high" ? "Why this matters to you" : "Possibly relevant to you"),
    ...v.reasons.map((r) => el("div", { class: "rel-reason" }, r)),
    el("div", { class: "dim", style: { fontSize: "11px", marginTop: "4px" } }, "Matched in your browser against your profile. ", el("a", { href: "#/profile" }, "Edit profile")));
}
function updateRelUi() {
  const btn = $("relbtn");
  if (!btn) return;
  const has = !profileEmpty(state.profile);
  btn.hidden = false;
  btn.classList.toggle("on", has && state.relOnly);
  btn.setAttribute("aria-pressed", String(has && state.relOnly));
  // One button: set up a profile first, then switch the filter on and off.
  const high = has ? [...state.rel.values()].filter((v) => v.level === "high").length : 0;
  btn.textContent = has ? `${state.relOnly ? "◉" : "○"} Relevant only · ${high}` : "Relevant to us";
  btn.title = has ? `Show only items that match your organisation profile (${high} high-relevance, ${state.rel.size} in total)`
    : "Add your products, sectors and countries to see what matters to you";
  document.body.classList.toggle("rel-on", relOn());
  searchDocs = null;  // search index carries relevance keys; rebuild lazily
}
function initProfile() {
  state.profile = loadProfile();
  try { state.relOnly = localStorage.getItem(RELONLY_KEY) === "1"; } catch { state.relOnly = false; }
  $("relbtn").addEventListener("click", () => {
    if (profileEmpty(state.profile)) { location.hash = "#/profile"; return; }
    state.relOnly = !state.relOnly;
    try { localStorage.setItem(RELONLY_KEY, state.relOnly ? "1" : "0"); } catch { /* ignore */ }
    updateRelUi();
    renderStage();
    renderPanels();
    renderSummary();
    route(false);
  });
  computeRelevance();
}

// ---- profile page ----
function chipEditor(label, values, options, hint) {
  const listId = `dl-${label.replace(/\W+/g, "")}`;
  const box = el("div", { class: "chips" });
  const input = el("input", { list: listId, placeholder: hint, "aria-label": label });
  const drawChips = () => box.replaceChildren(...values.map((v, i) => el("span", { class: "chip edit" }, v,
    el("button", { type: "button", "aria-label": `Remove ${v}`, onclick: () => { values.splice(i, 1); drawChips(); } }, "×"))));
  const add = () => {
    const v = input.value.trim();
    if (v && !values.some((x) => x.toLowerCase() === v.toLowerCase())) values.push(v.slice(0, 80));
    input.value = "";
    drawChips();
  };
  input.addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); add(); } });
  input.addEventListener("change", () => { if (options.includes(input.value)) add(); });
  drawChips();
  return el("div", { class: "pf-field" }, el("label", {}, label),
    el("div", { class: "pf-row" }, input, el("button", { class: "btn ghost", type: "button", onclick: add }, "Add")),
    el("datalist", { id: listId }, ...options.slice(0, 1500).map((o) => el("option", { value: o }))), box);
}
function viewProfile() {
  const cat = state.catalog;
  if (!cat) return [el("h2", {}, "Organisation profile"), el("div", { class: "dim" }, "The profile form appears after the next pipeline run.")];
  const p = JSON.parse(JSON.stringify(state.profile || EMPTY_PROFILE()));
  // products
  const prodBox = el("div", {});
  const vIn = el("input", { list: "dl-vendors", placeholder: "Vendor, e.g. Fortinet", "aria-label": "Vendor" });
  const pIn = el("input", { list: "dl-products", placeholder: "Product, e.g. FortiOS (blank = all products)", "aria-label": "Product" });
  const netIn = el("input", { type: "checkbox", id: "pf-net" });
  const drawProducts = () => prodBox.replaceChildren(...p.products.map((x, i) => el("div", { class: "list-row", style: { cursor: "default" } },
    el("div", { class: "t" }, `${x.vendor} ${x.product || "(all products)"}`,
      x.internet ? el("span", { class: "badge kev", style: { marginLeft: "6px" } }, "internet-facing") : null,
      el("button", { class: "btn ghost", type: "button", style: { marginLeft: "8px", padding: "0 6px" }, "aria-label": "Remove",
        onclick: () => { p.products.splice(i, 1); drawProducts(); } }, "×")))));
  const addProduct = () => {
    const vendor = vIn.value.trim().slice(0, 80), product = pIn.value.trim().slice(0, 80);
    if (!vendor && !product) return;
    let v = vendor;
    if (!v) { const hit = cat.products.find((x) => looseEq(x.product, product)); if (hit) v = hit.vendor; }
    p.products.push({ vendor: v, product, internet: netIn.checked });
    vIn.value = ""; pIn.value = ""; netIn.checked = false;
    drawProducts();
  };
  pIn.addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); addProduct(); } });
  const productsDl = el("datalist", { id: "dl-products" }, ...cat.products.slice(0, 1500).map((x) => el("option", { value: x.product }, x.vendor)));
  drawProducts();

  const status = el("div", { class: "dim", style: { margin: "8px 0" } });
  const team = activeTeam();
  const editable = canEdit();
  // Team mode saves to the shared team profile (editors and owners); otherwise to this browser.
  const persist = async (prof, msg) => {
    if (team) {
      try {
        await rpc("save_team_profile", { p_team: team.id, p_profile: prof });
        state.profile = prof; computeRelevance(); renderStage(); renderSummary();
        status.textContent = `${msg || "Saved"} to ${team.name} at ${new Date().toLocaleTimeString()}. Everyone in the team sees it.`;
      } catch (e) { status.textContent = `Not saved: ${e.message}`; return false; }
    } else {
      saveProfile(prof);
      status.textContent = `${msg || "Saved"} in this browser at ${new Date().toLocaleTimeString()}.`;
    }
    renderPanels();
    return true;
  };
  const save = () => persist(sanitizeProfile(p));
  const fileIn = el("input", { type: "file", accept: "application/json,.json", hidden: true });
  fileIn.addEventListener("change", async () => {
    const f = fileIn.files && fileIn.files[0];
    if (!f || f.size > 200000) { status.textContent = "That file is too large or missing."; return; }
    let parsed;
    try { parsed = sanitizeProfile(JSON.parse(await f.text())); } catch { status.textContent = "That file isn't a valid profile."; return; }
    if (await persist(parsed, "Imported")) route(false);
  });
  const relCount = state.rel ? state.rel.size : 0;
  const relArts = state.data.articles.filter((a) => relOf(`a:${a.id}`));
  const relCves = state.cveList.filter((c) => relOf(`cve:${c.id}`)).map((c) => c.id);
  const local = loadProfile();
  const form = el("div", { class: `pf-grid${editable ? "" : " readonly"}` },
      el("div", { class: "pf-field wide" }, el("label", {}, "Vendors and products you run"),
        el("div", { class: "pf-row" }, vIn, pIn,
          el("label", { class: "pf-check", for: "pf-net" }, netIn, " internet-facing"),
          el("button", { class: "btn ghost", type: "button", onclick: addProduct }, "Add")),
        el("datalist", { id: "dl-vendors" }, ...cat.vendors.map((v) => el("option", { value: v }))), productsDl, prodBox),
      chipEditor("Sectors", p.sectors, Object.keys(cat.sectors), "e.g. Healthcare"),
      chipEditor("Countries", p.countries, cat.countries.map((c) => c.name), "e.g. United Kingdom"),
      chipEditor("Regions", p.regions, cat.regions, "e.g. Europe"),
      chipEditor("Platforms (cloud, identity, endpoint)", p.platforms, [...cat.platforms, "Okta", "Entra ID", "Google Workspace", "Salesforce", "VMware"], "e.g. Microsoft 365"),
      chipEditor("Priority actors to watch", p.actors, cat.actors.map((a) => a.name), "e.g. Scattered Spider"));
  if (!editable) form.querySelectorAll("input, button").forEach((x) => { x.disabled = true; });
  return [el("h2", {}, "Organisation profile"),
    team
      ? el("p", { class: "dim", style: { marginTop: "-6px" } }, "Team profile for ", el("b", {}, team.name),
          editable ? ". Changes are shared with everyone in the team and recorded in its audit log." : ". You're a viewer, so it's read only.",
          " It is stored in the team's private Supabase database, never in public files or sent to Claude. Matching runs in your browser.")
      : el("p", { class: "dim", style: { marginTop: "-6px" } },
          "Describe what you run and who you are, and the dashboard highlights what's relevant to you. ",
          el("b", {}, "The profile is stored only in this browser."), " It isn't uploaded, sent to Claude or put in links. Matching runs here as plain code.",
          authEnabled() ? " Sign in to share a profile with your team." : ""),
    form,
    el("div", { class: "btnrow", style: { marginTop: "12px" } },
      editable ? el("button", { class: "btn", type: "button", onclick: save }, team ? "Save team profile" : "Save profile") : null,
      team && editable && !profileEmpty(local) ? el("button", { class: "btn ghost", type: "button", onclick: async () => {
        if (confirm(`Replace ${team.name}'s profile with the one saved in this browser?`) && await persist(sanitizeProfile(local), "Copied this browser's profile")) route(false);
      } }, "Use this browser's profile") : null,
      el("button", { class: "btn ghost", type: "button", onclick: () => download("threat-intel-kit-profile.json", JSON.stringify(sanitizeProfile(p), null, 1), "application/json") }, "Export"),
      editable ? el("button", { class: "btn ghost", type: "button", onclick: () => fileIn.click() }, "Import") : null,
      editable ? el("button", { class: "btn ghost", type: "button", onclick: async () => {
        if (team) { if (confirm(`Clear ${team.name}'s shared profile for everyone?`) && await persist(EMPTY_PROFILE(), "Cleared")) route(false); }
        else if (confirm("Delete the profile from this browser?")) { clearProfile(); route(false); renderPanels(); }
      } }, team ? "Clear team profile" : "Delete profile") : null,
      fileIn),
    status,
    profileEmpty(state.profile) ? null : el("div", {},
      el("h3", { style: { marginTop: "18px" } }, `Matches: ${relCount} item(s)`),
      el("p", { class: "dim" }, `${relArts.length} reports and ${relCves.length} CVEs match your profile. Use "Relevant only" in the top bar to filter the whole dashboard.`),
      el("div", { class: "drawer-like" }, sentinelSection("Relevant to us", { cves: relCves, iocs: iocsForArticles(relArts.map((a) => a.id)) }, "relevant"),
        iocsForArticles(relArts.map((a) => a.id)).length ? el("div", { class: "btnrow" }, el("button", { class: "btn ghost", type: "button",
          onclick: () => download("threat-intel-kit-relevant.stix.json", JSON.stringify(stixFor(iocsForArticles(relArts.map((a) => a.id))), null, 1), "application/json") },
          "Download STIX bundle")) : null))];
}
function stixFor(iocs) {
  const now = new Date().toISOString();
  const until = new Date(Date.now() + 90 * 864e5).toISOString();
  const esc = (v) => String(v).replace(/\\/g, "\\\\").replace(/'/g, "\\'");
  const pattern = (i) => {
    const v = esc(refangText(i.value));
    if (i.kind === "ip") return v.includes(":") ? `[ipv6-addr:value = '${v}']` : `[ipv4-addr:value = '${v}']`;
    if (i.kind === "domain") return `[domain-name:value = '${v}']`;
    if (i.kind === "url") return `[url:value = '${v}']`;
    if (i.kind === "hash") return `[file:hashes.'${v.length === 32 ? "MD5" : v.length === 40 ? "SHA-1" : "SHA-256"}' = '${v}']`;
    return null;
  };
  const objs = iocs.map((i) => ({ i, p: pattern(i) })).filter((x) => x.p).map(({ i, p }) => ({
    type: "indicator", spec_version: "2.1", id: `indicator--${crypto.randomUUID()}`, created: now, modified: now,
    name: `${i.kind}: ${i.display || i.value}`, pattern: p, pattern_type: "stix", valid_from: now, valid_until: until,
    labels: ["malicious-activity"], object_marking_refs: ["marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9"],
  }));
  return { type: "bundle", id: `bundle--${crypto.randomUUID()}`, objects: objs };
}

// ---------- accounts and teams (Supabase) ----------
// Signing in is optional. Team data lives in Supabase behind row-level security;
// the public dashboard data never depends on it.
const TEAM_KEY = "tik.team";
const INVITE_KEY = "tik.pendingInvite";
function toast(msg, kind = "info") {
  const t = el("div", { class: `toast ${kind}`, role: "status" }, msg);
  document.body.append(t);
  setTimeout(() => t.remove(), kind === "error" ? 8000 : 4000);
}
const roleLabel = { owner: "Owner", editor: "Editor", viewer: "Viewer" };
const activeTeam = () => (state.team && state.teams.find((t) => t.id === state.team)) || null;
const canEdit = () => { const t = activeTeam(); return !t || t.role === "owner" || t.role === "editor"; };

async function loadTeams() {
  if (!currentUser()) { state.teams = []; state.team = null; return; }
  try {
    state.me = await rpc("whoami");
    const rows = await api(`team_members?select=role,team_id,teams(id,name,briefings_enabled)&user_id=eq.${encodeURIComponent(currentUser().id)}`);
    state.teams = (rows || []).filter((r) => r.teams).map((r) => ({ id: r.teams.id, name: r.teams.name, role: r.role, briefings: r.teams.briefings_enabled }))
      .sort((a, b) => a.name.localeCompare(b.name));
  } catch (e) { toast(`Couldn't load your teams: ${e.message}`, "error"); state.teams = []; }
  let saved = null;
  try { saved = localStorage.getItem(TEAM_KEY); } catch { /* ignore */ }
  state.team = state.teams.some((t) => t.id === saved) ? saved : null;
  await loadTeamProfile();
}
async function loadTeamProfile() {
  if (!state.team) { state.profile = loadProfile(); computeRelevance(); return; }
  try {
    const rows = await api(`team_profiles?select=profile,updated_at&team_id=eq.${state.team}`);
    state.teamProfileUpdated = rows && rows[0] ? rows[0].updated_at : null;
    state.profile = sanitizeProfile((rows && rows[0] && rows[0].profile) || {});
  } catch (e) { toast(`Couldn't load the team profile: ${e.message}`, "error"); state.profile = loadProfile(); }
  computeRelevance();
}
async function switchTeam(id) {
  state.team = id || null;
  try { if (id) localStorage.setItem(TEAM_KEY, id); else localStorage.removeItem(TEAM_KEY); } catch { /* ignore */ }
  await loadTeamProfile();
  renderAccount(); renderStage(); renderPanels(); renderSummary(); route(false);
}
function renderAccount() {
  const box = $("acct");
  if (!box) return;
  if (!authEnabled()) { box.hidden = true; return; }
  box.hidden = false;
  const u = currentUser();
  if (!u) {
    box.replaceChildren(el("button", { class: "acct-btn", type: "button", "aria-label": "Sign in with GitHub", title: "Sign in with GitHub",
      onclick: () => signIn().catch((e) => toast(e.message, "error")) },
      el("img", { class: "gh-icon", src: "github.svg", alt: "", width: "14", height: "14" }), "Sign in"));
    return;
  }
  const t = activeTeam();
  const menu = el("div", { class: "acct-menu", hidden: true, role: "menu" },
    el("div", { class: "acct-h" }, `Signed in as @${u.login || "unknown"}`),
    el("div", { class: "acct-h" }, "Profile used for matching"),
    el("button", { type: "button", role: "menuitemradio", "aria-checked": String(!t), class: !t ? "on" : "", onclick: () => switchTeam(null) }, "This browser only"),
    ...state.teams.map((x) => el("button", { type: "button", role: "menuitemradio", "aria-checked": String(t && t.id === x.id), class: t && t.id === x.id ? "on" : "",
      onclick: () => switchTeam(x.id) }, `${x.name} · ${roleLabel[x.role]}`)),
    el("hr"),
    el("a", { href: "#/team", role: "menuitem" }, "Teams and invites"),
    el("a", { href: "#/settings", role: "menuitem" }, "Settings"),
    el("button", { type: "button", role: "menuitem", onclick: () => signOut().then(() => { state.teams = []; state.team = null; loadTeamProfile(); renderAccount(); route(false); toast("Signed out."); }) }, "Sign out"));
  const btn = el("button", { class: "acct-btn signed", type: "button", "aria-haspopup": "menu", "aria-expanded": "false" },
    `@${u.login || "account"}`, t ? el("span", { class: "acct-team" }, ` · ${t.name}`) : null, " ▾");
  btn.addEventListener("click", (e) => { e.stopPropagation(); menu.hidden = !menu.hidden; btn.setAttribute("aria-expanded", String(!menu.hidden)); });
  menu.addEventListener("click", () => { menu.hidden = true; btn.setAttribute("aria-expanded", "false"); });
  document.addEventListener("click", () => { menu.hidden = true; btn.setAttribute("aria-expanded", "false"); });
  box.replaceChildren(btn, menu);
}
async function initAccount() {
  if (!authEnabled()) { renderAccount(); return; }
  try { await initAuth(); } catch (e) { toast(`Sign-in failed: ${e.message}`, "error"); }
  onAuthChange(() => renderAccount());
  await loadTeams();
  await loadSettingsFromServer();
  renderAccount();
  // An invite link opened before signing in is finished now.
  let pending = null;
  try { pending = sessionStorage.getItem(INVITE_KEY); } catch { /* ignore */ }
  if (pending && currentUser()) { try { sessionStorage.removeItem(INVITE_KEY); } catch { /* ignore */ } await acceptInvite(pending); }
}
async function acceptInvite(tok) {
  try {
    const teamId = await rpc("accept_invite", { p_token: tok });
    await loadTeams();
    await switchTeam(teamId);
    toast("You've joined the team.");
    location.hash = "#/team";
  } catch (e) { toast(e.message, "error"); location.hash = "#/team"; }
}
function viewJoin(tok) {
  if (!/^[0-9a-f]{48}$/.test(tok || "")) return [el("h2", {}, "Join a team"), el("p", {}, "This invite link isn't valid.")];
  if (!authEnabled()) return [el("h2", {}, "Join a team"), el("p", {}, "Accounts aren't switched on for this site.")];
  if (!currentUser()) {
    try { sessionStorage.setItem(INVITE_KEY, tok); } catch { /* ignore */ }
    return [el("h2", {}, "Join a team"),
      el("p", {}, "You've been invited to a team on Threat Intel Kit. Sign in with GitHub to accept; you'll come straight back here."),
      el("button", { class: "btn", type: "button", onclick: () => signIn() }, "Sign in with GitHub")];
  }
  history.replaceState(null, "", "#/team");  // don't leave the token in the address bar or history
  acceptInvite(tok);
  return [el("h2", {}, "Joining…")];
}

function viewTeam() {
  if (!authEnabled()) return [el("h2", {}, "Teams"), el("p", { class: "dim" }, "Accounts aren't switched on for this site yet.")];
  if (!currentUser()) return [el("h2", {}, "Teams"),
    el("p", {}, "Sign in with GitHub to share an organisation profile with your team. Without signing in, the dashboard still works and your profile stays in this browser."),
    el("button", { class: "btn", type: "button", onclick: () => signIn() }, "Sign in with GitHub")];
  const wrap = el("div", {});
  const t = activeTeam();
  const teamList = el("div", { class: "team-list" },
    ...state.teams.map((x) => el("div", { class: `list-row${t && t.id === x.id ? " on" : ""}`, onclick: () => switchTeam(x.id) },
      el("div", { class: "t" }, x.name, el("span", { class: "badge", style: { marginLeft: "6px" } }, roleLabel[x.role]), t && t.id === x.id ? el("span", { class: "dim" }, "  (active)") : null))),
    state.teams.length ? null : el("p", { class: "dim" }, "You're not in any team yet. Create one or open an invite link."));
  const nameIn = el("input", { placeholder: "New team name", "aria-label": "New team name", maxlength: "60" });
  const create = el("div", { class: "toolbar" }, nameIn, el("button", { class: "btn", type: "button", onclick: async () => {
    try { const id = await rpc("create_team", { p_name: nameIn.value.trim() }); await loadTeams(); await switchTeam(id); toast("Team created."); }
    catch (e) { toast(e.message, "error"); }
  } }, "Create team"));
  wrap.append(el("h2", {}, "Teams"), teamList,
    state.me && state.me.can_create_teams ? create : el("p", { class: "dim", style: { fontSize: "12px" } }, "Only approved accounts can create teams. Others join with an invite link."));
  if (t) wrap.append(teamDetail(t));
  return [wrap];
}
function teamDetail(t) {
  const box = el("div", { class: "team-detail" }, el("h3", {}, `${t.name} · you are ${roleLabel[t.role].toLowerCase()}`), el("p", { class: "dim" }, "Loading…"));
  (async () => {
    try {
      const [members, audit, invites] = await Promise.all([
        api(`team_members?select=user_id,role,github_login,added_at&team_id=eq.${t.id}&order=added_at`),
        api(`audit_log?select=at,actor_login,action,detail&team_id=eq.${t.id}&order=at.desc&limit=50`),
        t.role === "owner" ? api(`invites?select=id,role,expires_at,max_uses,uses,revoked,created_at&team_id=eq.${t.id}&order=created_at.desc`) : Promise.resolve([]),
      ]);
      const me = currentUser().id;
      const act = (fn) => async () => { try { await fn(); toast("Done."); route(false); } catch (e) { toast(e.message, "error"); } };
      const memberRows = members.map((m) => el("tr", {},
        el("td", {}, `@${m.github_login || "unknown"}`, m.user_id === me ? el("span", { class: "dim" }, " (you)") : null),
        el("td", {}, t.role === "owner" && m.user_id !== me
          ? (() => { const s = el("select", { "aria-label": `Role for ${m.github_login}` }, ...["owner", "editor", "viewer"].map((r) => el("option", { value: r }, roleLabel[r])));
              s.value = m.role; s.addEventListener("change", act(() => rpc("set_member_role", { p_team: t.id, p_user: m.user_id, p_role: s.value }))); return s; })()
          : roleLabel[m.role]),
        el("td", { class: "dim" }, fmtDate(m.added_at)),
        el("td", {}, t.role === "owner" && m.user_id !== me ? el("button", { class: "btn ghost mini", type: "button",
          onclick: () => { if (confirm(`Remove @${m.github_login} from ${t.name}?`)) act(() => rpc("remove_member", { p_team: t.id, p_user: m.user_id }))(); } }, "Remove") : null)));
      const sections = [
        el("h4", {}, `Members (${members.length})`),
        el("table", { class: "ents" }, el("thead", {}, el("tr", {}, ...["Member", "Role", "Joined", ""].map((h) => el("th", {}, h)))), el("tbody", {}, ...memberRows)),
      ];
      if (t.role === "owner") {
        const role = el("select", { "aria-label": "Invite role" }, el("option", { value: "viewer" }, "Viewer (read only)"), el("option", { value: "editor" }, "Editor (can edit the profile)"));
        const days = el("select", { "aria-label": "Invite lasts" }, ...[1, 7, 14, 30].map((d) => el("option", { value: String(d) }, `${d} day${d > 1 ? "s" : ""}`)));
        days.value = "7";
        const uses = el("select", { "aria-label": "Invite uses" }, ...[1, 5, 10, 50].map((n) => el("option", { value: String(n) }, `${n} use${n > 1 ? "s" : ""}`)));
        const out = el("div", {});
        const mk = el("button", { class: "btn", type: "button", onclick: async () => {
          try {
            const tok = await rpc("create_invite", { p_team: t.id, p_role: role.value, p_days: Number(days.value), p_max_uses: Number(uses.value) });
            const link = `${location.origin}${location.pathname}#/join/${tok}`;
            out.replaceChildren(el("div", { class: "warn" }, "Copy this link now: it is shown only once. Anyone with it can join until it expires or is used up."),
              el("div", { class: "mono", style: { wordBreak: "break-all", margin: "6px 0" } }, link), copyBtn(link, "Copy invite link"));
          } catch (e) { toast(e.message, "error"); }
        } }, "Create invite link");
        const live = invites.filter((i) => !i.revoked && Date.parse(i.expires_at) > Date.now() && i.uses < i.max_uses);
        sections.push(el("h4", { style: { marginTop: "14px" } }, "Invite people"), el("div", { class: "toolbar" }, role, days, uses, mk), out,
          live.length ? el("table", { class: "ents" }, el("thead", {}, el("tr", {}, ...["Role", "Expires", "Used", ""].map((h) => el("th", {}, h)))),
            el("tbody", {}, ...live.map((i) => el("tr", {}, el("td", {}, roleLabel[i.role]), el("td", { class: "dim" }, fmtDate(i.expires_at)),
              el("td", {}, `${i.uses}/${i.max_uses}`), el("td", {}, el("button", { class: "btn ghost mini", type: "button", onclick: act(() => rpc("revoke_invite", { p_invite: i.id })) }, "Revoke")))))) : null);
      }
      sections.push(el("h4", { style: { marginTop: "14px" } }, "Audit log"),
        audit.length ? el("table", { class: "ents" }, el("tbody", {}, ...audit.map((a) => el("tr", {},
          el("td", { class: "dim", title: new Date(a.at).toUTCString() }, fmtDate(a.at)), el("td", {}, `@${a.actor_login || "?"}`),
          el("td", {}, a.action), el("td", { class: "dim mono", style: { fontSize: "11px" } }, JSON.stringify(a.detail).slice(0, 160))))))
          : el("p", { class: "dim" }, "No changes yet."));
      const leave = el("button", { class: "btn ghost", type: "button", onclick: () => { if (confirm(`Leave ${t.name}?`)) act(async () => { await rpc("remove_member", { p_team: t.id, p_user: me }); await loadTeams(); await switchTeam(null); })(); } }, "Leave team");
      const del = t.role === "owner" ? el("button", { class: "btn ghost danger", type: "button", onclick: () => {
        const n = prompt(`This permanently deletes ${t.name}, its profile, invites and audit log for everyone. Type the team name to confirm:`);
        if (n !== null) act(async () => { await rpc("delete_team", { p_team: t.id, p_confirm_name: n }); await loadTeams(); await switchTeam(null); })();
      } }, "Delete team") : null;
      sections.push(el("div", { class: "btnrow", style: { marginTop: "14px" } }, leave, del));
      box.replaceChildren(el("h3", {}, `${t.name} · you are ${roleLabel[t.role].toLowerCase()}`), ...sections.filter(Boolean));
    } catch (e) { box.replaceChildren(el("p", { class: "warn" }, `Couldn't load the team: ${e.message}`)); }
  })();
  return box;
}

// ---------- settings: look and layout (browser, synced to your account) ----------
const SETTINGS_KEY = "tik.settings";
const PANEL_NAMES = { briefing: "Briefing", "p-actors": "Actors", "p-malware": "Malware", "p-new": "What's new", "p-stories": "Stories",
  "p-kev": "KEV", "p-ransom": "Ransomware", "p-exports": "Sentinel exports", "p-vendors": "Vendors", "p-tactics": "ATT&CK heatmap",
  "p-feeds": "Sources", "p-wire": "Wire", "p-targets": "Targets" };
const DEFAULT_SETTINGS = { theme: "dark", density: "comfortable", start: "#/", panels: { order: [], hidden: [] } };
function readSettings() {
  let s = null;
  try { s = JSON.parse(localStorage.getItem(SETTINGS_KEY)); } catch { /* ignore */ }
  return cleanSettings(s || {});
}
function cleanSettings(s) {
  const ok = (v, list, d) => (list.includes(v) ? v : d);
  const ids = Object.keys(PANEL_NAMES);
  return {
    theme: ok(s.theme, ["dark", "light", "contrast"], "dark"),
    density: ok(s.density, ["comfortable", "compact"], "comfortable"),
    start: ok(s.start, ["#/", "#/new", "#/brief", "#/technical", "#/stories", "#/iocs"], "#/"),
    lite: typeof s.lite === "boolean" ? s.lite : undefined,
    panels: {
      order: ((s.panels && s.panels.order) || []).filter((x) => ids.includes(x)),
      hidden: ((s.panels && s.panels.hidden) || []).filter((x) => ids.includes(x)),
    },
  };
}
function applySettings() {
  const s = state.settings;
  document.documentElement.dataset.theme = s.theme;
  document.body.classList.toggle("compact", s.density === "compact");
  const order = [...s.panels.order, ...Object.keys(PANEL_NAMES).filter((x) => !s.panels.order.includes(x))];
  for (const art of document.querySelectorAll(".grid > .panel")) {
    const id = (art.querySelector(".body") || {}).id;
    if (!id || !(id in PANEL_NAMES)) continue;
    art.style.order = String(order.indexOf(id));
    art.hidden = s.panels.hidden.includes(id);
  }
  if (typeof s.lite === "boolean" && s.lite !== state.lite) setLite(s.lite, false);
}
let settingsTimer = null;
function saveSettings(next) {
  state.settings = cleanSettings(next);
  try { localStorage.setItem(SETTINGS_KEY, JSON.stringify(state.settings)); } catch { /* ignore */ }
  applySettings();
  if (currentUser()) {
    clearTimeout(settingsTimer);
    settingsTimer = setTimeout(() => rpc("save_settings", { p_settings: state.settings }).catch((e) => toast(`Settings not synced: ${e.message}`, "error")), 600);
  }
}
async function loadSettingsFromServer() {
  if (!currentUser()) return;
  try {
    const rows = await api(`user_settings?select=settings&user_id=eq.${encodeURIComponent(currentUser().id)}`);
    if (rows && rows[0]) { state.settings = cleanSettings(rows[0].settings); try { localStorage.setItem(SETTINGS_KEY, JSON.stringify(state.settings)); } catch { /* ignore */ } applySettings(); }
  } catch { /* keep local settings */ }
}
function viewSettings() {
  const s = JSON.parse(JSON.stringify(state.settings));
  const radio = (name, value, label, current, onPick) => el("label", { class: "pf-check" },
    (() => { const i = el("input", { type: "radio", name, value }); i.checked = current === value; i.addEventListener("change", () => onPick(value)); return i; })(), ` ${label}`);
  const panelList = el("div", {});
  const order = () => [...s.panels.order, ...Object.keys(PANEL_NAMES).filter((x) => !s.panels.order.includes(x))];
  const drawPanels = () => panelList.replaceChildren(...order().map((id, i, arr) => el("div", { class: "list-row", style: { cursor: "default", display: "flex", gap: "8px", alignItems: "center" } },
    (() => { const c = el("input", { type: "checkbox", "aria-label": `Show ${PANEL_NAMES[id]}` }); c.checked = !s.panels.hidden.includes(id);
      c.addEventListener("change", () => { s.panels.hidden = c.checked ? s.panels.hidden.filter((x) => x !== id) : [...s.panels.hidden, id]; saveSettings(s); }); return c; })(),
    el("span", { style: { flex: "1" } }, PANEL_NAMES[id]),
    el("button", { class: "btn ghost mini", type: "button", "aria-label": `Move ${PANEL_NAMES[id]} up`, disabled: i === 0 ? "" : null,
      onclick: () => { const o = arr.slice(); [o[i - 1], o[i]] = [o[i], o[i - 1]]; s.panels.order = o; saveSettings(s); drawPanels(); } }, "↑"),
    el("button", { class: "btn ghost mini", type: "button", "aria-label": `Move ${PANEL_NAMES[id]} down`, disabled: i === arr.length - 1 ? "" : null,
      onclick: () => { const o = arr.slice(); [o[i + 1], o[i]] = [o[i], o[i + 1]]; s.panels.order = o; saveSettings(s); drawPanels(); } }, "↓"))));
  drawPanels();
  const pick = (key) => (v) => { s[key] = v; saveSettings(s); };
  return [el("h2", {}, "Settings"),
    el("p", { class: "dim", style: { marginTop: "-6px" } }, currentUser() ? "Saved to your account, so they follow you to other browsers." : "Saved in this browser. Sign in to keep them across browsers."),
    el("div", { class: "pf-grid" },
      el("div", { class: "pf-field" }, el("label", {}, "Theme"),
        radio("theme", "dark", "Dark (HUD)", s.theme, pick("theme")), radio("theme", "light", "Light", s.theme, pick("theme")), radio("theme", "contrast", "High contrast", s.theme, pick("theme"))),
      el("div", { class: "pf-field" }, el("label", {}, "Layout"),
        radio("density", "comfortable", "Comfortable", s.density, pick("density")), radio("density", "compact", "Compact", s.density, pick("density")),
        el("label", { class: "pf-check", style: { marginTop: "6px" } },
          (() => { const c = el("input", { type: "checkbox" }); c.checked = state.lite; c.addEventListener("change", () => { s.lite = c.checked; saveSettings(s); }); return c; })(), " Lite mode (hide the 3D map)")),
      el("div", { class: "pf-field" }, el("label", {}, "Open on"),
        ...[["#/", "Overview"], ["#/new", "What's new"], ["#/brief", "Board briefing"], ["#/technical", "Technical briefing"], ["#/stories", "Stories"], ["#/iocs", "Indicators"]]
          .map(([v, l]) => radio("start", v, l, s.start, pick("start")))),
      el("div", { class: "pf-field wide" }, el("label", {}, "Overview panels (show, hide, reorder)"), panelList)),
    el("div", { class: "btnrow", style: { marginTop: "12px" } },
      el("button", { class: "btn ghost", type: "button", onclick: () => { saveSettings({ ...DEFAULT_SETTINGS }); route(false); } }, "Reset to defaults"),
      currentUser() ? el("button", { class: "btn ghost danger", type: "button", onclick: async () => {
        if (!confirm("Remove your team memberships and settings from the server? Teams where you're the only member are deleted.")) return;
        try { await rpc("delete_my_data"); await loadTeams(); await switchTeam(null); toast("Your data was removed. To delete the sign-in itself, ask the site owner."); }
        catch (e) { toast(e.message, "error"); }
      } }, "Delete my account data") : null)];
}

// ---------- what's new helpers ----------
const newBadge = (key) => (state.isNew.has(key) ? el("span", { class: "new-badge", title: "New since the previous day's run" }, "NEW") : null);

// ---------- ransomware helpers ----------
const RW_COLORS = ["#ff4fb0", "#a184ff", "#6fd6ff", "#ffc46b", "#7dffb3", "#ff7a6b"];
function barRows(pairs, onclick) {
  const max = Math.max(...pairs.map(([, n]) => n), 1);
  return pairs.map(([name, n]) => el("div", { class: "bar-row", onclick: onclick ? () => onclick(name) : null },
    el("span", { class: "lbl" }, name),
    el("span", { class: "track" }, el("i", { style: { width: `${(n / max) * 100}%` } })),
    el("span", { class: "n" }, n)));
}
const rwKey = (name) => `#/e/${encodeURIComponent("ransomware:" + name)}`;
function trendText(now, prev) {
  const d = now - prev;
  return `${d > 0 ? "▲" : d < 0 ? "▼" : "→"} ${Math.abs(d)} vs prior week`;
}
function ransomSection(entityKey) {
  const names = state.rwByEntity[entityKey];
  if (!names || !names.length) return null;
  return el("section", {}, el("h4", {}, "Leak-site victims (claimed)"),
    ...names.map((n) => { const g = state.rwGroups[n];
      return el("div", { class: "list-row", onclick: () => (location.hash = rwKey(n)) },
        el("div", { class: "t" }, `${n}: ${g.count_7d} victims in 7 days, ${g.count_30d} in 30`),
        el("div", { class: "s dim" }, trendText(g.count_7d, g.prev_7d))); }));
}
function victimRow(v, showGroup = true) {
  return el("tr", { title: v.x || "" },
    el("td", { class: "dim" }, v.d.slice(0, 10)),
    el("td", {}, v.t, marks(`v:${v.g}|${v.t}`), v.w ? el("div", { class: "dim", style: { fontSize: "11px" } }, v.w) : null),
    showGroup ? el("td", {}, el("a", { href: rwKey(v.g) }, v.g)) : null,
    el("td", { class: "dim" }, v.s),
    el("td", { class: "dim" }, v.c));
}
function stackedDaily(groups, days) {
  const top = groups.slice(0, 6);
  const topSet = new Set(top.map((g) => g.name));
  const other = Array(days).fill(0);
  for (const g of groups) if (!topSet.has(g.name)) g.activity.forEach((n, i) => (other[i] += n));
  const series = [...top.map((g, i) => ({ name: g.name, color: RW_COLORS[i], act: g.activity })),
    { name: "other", color: "rgba(201,184,255,0.25)", act: other }];
  const totals = Array.from({ length: days }, (_, i) => series.reduce((a, s) => a + s.act[i], 0));
  const max = Math.max(...totals, 1);
  const today = new Date();
  return el("div", {},
    el("div", { class: "stack" }, ...totals.map((t, i) => {
      const day = new Date(today.getTime() - (days - 1 - i) * 864e5).toISOString().slice(0, 10);
      return el("div", { class: "stack-col", style: { height: `${(t / max) * 100}%` }, title: `${day}: ${t} victims` },
        ...series.filter((s) => s.act[i]).map((s) => el("i", { style: { flexGrow: String(s.act[i]), background: s.color } })));
    })),
    el("div", { class: "stack-legend" }, ...series.map((s) => el("span", {}, el("i", { style: { background: s.color } }), s.name))));
}

// ---------- ATT&CK helpers ----------
const TACTIC_LABEL = (t) => t.name || t.shortname;
function navigatorLayer(name, description, scored) {
  const max = Math.max(...scored.map((t) => t.score), 1);
  const parents = new Set(scored.filter((t) => t.id.includes(".")).map((t) => t.id.split(".")[0]));
  const versions = { layer: "4.5", navigator: "5.1.0" };
  if (state.techView && state.techView.attack_version) versions.attack = String(state.techView.attack_version);
  return {
    name, versions, domain: "enterprise-attack", description, sorting: 3,
    layout: { layout: "side", showName: true, showID: true, aggregateFunction: "max" },
    hideDisabled: false,
    techniques: scored.map((t) => ({ techniqueID: t.id, score: t.score, comment: t.comment || "", enabled: true,
      showSubtechniques: parents.has(t.id) })),
    gradient: { colors: ["#fbe3f2", "#ff4fb0", "#8a1d5e"], minValue: 0, maxValue: max },
    legendItems: [],
    metadata: [{ name: "generated_by", value: "Threat Intel Kit" }, { name: "source", value: location.href.split("#")[0] }],
    showTacticRowBackground: true, tacticRowBackground: "#2a1838",
    selectTechniquesAcrossTactics: true, selectSubtechniquesWithParent: false,
  };
}
function heatColor(n, max) {
  if (!n) return "rgba(255,255,255,0.03)";
  const a = 0.18 + 0.82 * Math.min(1, n / Math.max(max, 1));
  return `rgba(255, 79, 176, ${a.toFixed(2)})`;
}

function iocsForArticles(ids) {
  const seen = new Map();
  for (const id of ids) for (const i of state.iocsByArticle[id] || []) {
    if (!i.shared && !i.expired) seen.set(`${i.kind}:${i.value}`, i);  // shared infrastructure would only add noise
  }
  return [...seen.values()];
}

function download(filename, text, type = "text/csv") {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const a = el("a", { download: filename });
  a.href = url;
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function copyBtn(text, label = "Copy") {
  const b = el("button", { class: "btn ghost mini", type: "button", title: `Copy ${text}` }, label);
  b.addEventListener("click", (e) => { e.stopPropagation(); copyText(text, b); });
  return b;
}
async function copyText(text, button) {
  try {
    await navigator.clipboard.writeText(text);
    flash(button, "Copied ✓");
  } catch {
    flash(button, "Select & copy below");
  }
}
function flash(button, msg) {
  const old = button.textContent;
  button.textContent = msg;
  setTimeout(() => { button.textContent = old; }, 1600);
}

// "Microsoft Sentinel" section for a drawer: Copy KQL, show KQL, IOC CSV.
function sentinelSection(title, { cves = [], iocs = [] }, slug) {
  const kql = bundleKql(title, { cves, iocs });
  const pre = el("pre", { class: "kql hidden" }, kql);
  const copyBtn = el("button", { class: "btn", type: "button" }, "Copy KQL");
  copyBtn.addEventListener("click", () => { pre.classList.remove("hidden"); copyText(kql, copyBtn); });
  const showBtn = el("button", { class: "btn ghost", type: "button" }, "Show KQL");
  showBtn.addEventListener("click", () => { pre.classList.toggle("hidden"); showBtn.textContent = pre.classList.contains("hidden") ? "Show KQL" : "Hide KQL"; });
  const csvBtn = iocs.length ? el("button", { class: "btn ghost", type: "button",
    onclick: () => download(`ThreatIntelKit_${slug}_IOCs.csv`, iocCsv(iocs)) }, `Download IOCs (${iocs.length})`) : null;
  const kinds = {};
  for (const i of iocs) kinds[i.kind] = (kinds[i.kind] || 0) + 1;
  return el("section", {},
    el("h4", {}, "Microsoft Sentinel"),
    el("div", { class: "dim", style: { fontSize: "12px", marginBottom: "8px" } },
      cves.length ? `Exposure query for ${cves.length} CVE${cves.length > 1 ? "s" : ""}. ` : "",
      iocs.length ? `Hunting queries for ${iocs.length} indicator${iocs.length > 1 ? "s" : ""} (${Object.entries(kinds).map(([k, n]) => `${n} ${k}`).join(", ")}).`
        : "No indicators published in our sources for this item yet."),
    el("div", { class: "btnrow" }, copyBtn, showBtn, csvBtn),
    el("div", { class: "warn" }, "Starting templates for hunting: review, scope and tune before use. Not validated detections."),
    pre);
}

// ---------- CVE helpers ----------
const pct = (x, d = 1) => (x == null ? "–" : `${(x * 100).toFixed(d)}%`);
function cveBadges(c) {
  if (!c) return [];
  const out = [];
  if (c.kev) out.push(el("span", { class: "badge kev", title: "CISA Known Exploited Vulnerability" }, "KEV"));
  else if (c.exploited_reported) out.push(el("span", { class: "badge itw", title: "Reported exploited in the news" }, "ITW"));
  if (c.kev && c.kev.ransomware) out.push(el("span", { class: "badge rw", title: "Known ransomware use" }, "RANSOMWARE"));
  if (c.poc_count) out.push(el("span", { class: "badge poc", title: "Public exploit / proof of concept" }, `POC ${c.poc_count}`));
  if (state.advByCve[c.id]) out.push(el("span", { class: "badge adv", title: `Vendor advisory: ${state.advByCve[c.id].map((a) => a.vendor).join(", ")}` }, "ADVISORY"));
  if (c.unverified) out.push(el("span", { class: "badge unv", title: "Neither NVD nor CISA KEV has a record of this CVE ID. It may be a typo in a report, or too new for NVD." }, "NOT IN NVD"));
  return out;
}

// ---------- header ----------
function freshness() {
  const hours = (Date.now() - Date.parse(state.data.generated_at)) / 36e5;
  return { hours, cls: hours > 48 ? "stale" : hours > 12 ? "aging" : "fresh",
    label: hours > 48 ? "Data is over 2 days old" : hours > 12 ? "Data is over 12 hours old" : "Data is current" };
}
function renderStats() {
  const s = state.data.stats;
  const f = freshness();
  // Change since the previous day's run (from the what's-new comparison), when there is one.
  const w1 = state.changes && state.changes.windows && state.changes.windows["1d"];
  const prev = w1 && w1.stats_prev;
  const delta = (key, upIsBad = true) => {
    if (!prev || prev[key] == null || s[key] == null) return null;
    const d = s[key] - prev[key];
    return el("span", { class: `delta ${d === 0 ? "flat" : (d > 0) === upIsBad ? "bad" : "good"}`,
      title: `${d >= 0 ? "+" : ""}${d} vs the run ${Math.round(w1.hours)}h ago (${prev[key]})` }, d > 0 ? `▲${d}` : d < 0 ? `▼${-d}` : "–");
  };
  const items = [
    ["Updated", ago(state.data.generated_at), f.cls, `${f.label}. Last update ${new Date(state.data.generated_at).toUTCString()}`],
    ["Feeds", `${s.feeds_ok}/${s.feeds_total}`, s.feeds_ok === s.feeds_total ? "ok" : "hot"],
    ["Items 24h", s.articles_24h, "", null, delta("articles_24h", false)],
    ["Items 30d", s.articles_30d, "", null, delta("articles_30d", false)],
    ["Actors 7d", s.actors_7d, "hot", null, delta("actors_7d")],
    ["Malware 7d", s.malware_7d, "", null, delta("malware_7d")],
    ["KEV 7d", s.kev_7d, s.kev_7d ? "hot" : "", null, delta("kev_7d")],
    ["Stories", s.stories, "", null, delta("stories", false)],
    ["Engine", state.data.mode === "ai" ? "Claude" : "Keyword"],
  ];
  $("stats").replaceChildren(...items.map(([k, v, cls, title, d]) =>
    el("div", { class: "stat", title: title || null }, el("span", { class: "k" }, k), el("span", { class: `v ${cls || ""}` }, v, d))));
}

// ---------- executive summary (the at-a-glance strip) ----------
const SEV_ORDER = { critical: 3, high: 2, medium: 1, low: 0 };
function trendArrow(now, prev) {
  const d = now - prev;
  return el("span", { class: d > 0 ? "up" : d < 0 ? "down" : "flat", title: `${now} vs ${prev} in the previous period` },
    d > 0 ? ` ▲ ${d}` : d < 0 ? ` ▼ ${-d}` : " → 0");
}
function renderSummary() {
  const box = $("summary");
  if (!box || !state.data) return;
  const d = state.data;
  const w1 = state.changes && state.changes.windows && state.changes.windows["1d"];
  const tile = (title, href, ...body) => el("a", { class: "sum-tile", href }, el("div", { class: "sum-h" }, title), ...body);

  const top = d.stories.filter((st) => relKeep(`s:${st.id}`)).sort((a, b) => (SEV_ORDER[b.severity] || 0) - (SEV_ORDER[a.severity] || 0) || b.score - a.score).slice(0, 3);
  const kevNew = w1 ? w1.cves.kev_added.filter((x) => relKeep(`cve:${x.id || x.cve || x}`)).length : null;
  const weekAgo = new Date(Date.now() - 7 * 864e5).toISOString().slice(0, 10);
  const kev7 = relOn() ? state.cveList.filter((c) => c.kev && c.kev.added >= weekAgo && relKeep(`cve:${c.id}`)).length : d.stats.kev_7d;
  const topKev = state.cveList.filter((c) => c.kev && relKeep(`cve:${c.id}`)).sort((a, b) => (b.kev.added || "").localeCompare(a.kev.added || "") || b.score - a.score)[0];
  let rwTile = null;
  if (state.rw && state.rw.daily) {
    const dly = state.rw.daily, now7 = dly.slice(-7).reduce((a, b) => a + b, 0), prev7 = dly.slice(-14, -7).reduce((a, b) => a + b, 0);
    const g = state.rw.groups[0];
    rwTile = tile("Ransomware · 7d", "#/ransomware",
      el("div", { class: "sum-big" }, `${now7}`, trendArrow(now7, prev7)),
      el("div", { class: "sum-s" }, "victims claimed", g ? ` · most active: ${g.name} (${g.count_7d})` : ""));
  }
  box.replaceChildren(
    el("div", { class: "sum-tile sum-top" },
      el("div", { class: "sum-h" }, "Top stories now"),
      ...(top.length ? top.map((st) => el("a", { class: "sum-story", href: `#/s/${st.id}` }, sev(st.severity), st.title, ...marks(`s:${st.id}`)))
        : [el("div", { class: "sum-s" }, relOn() ? "No stories match your profile." : "No multi-source stories yet.")]),
      el("div", { class: "btnrow", style: { marginTop: "6px", gap: "6px" } },
        el("a", { class: "btn ghost sum-btn", href: "#/brief" }, "Board briefing"),
        el("a", { class: "btn ghost sum-btn", href: "#/technical" }, "Technical briefing"),
        el("button", { class: "btn ghost sum-btn", type: "button", onclick: () => setLite(!state.lite) }, state.lite ? "Show 3D map" : "Hide 3D map"))),
    tile("Exploited CVEs · 7d", "#/cves",
      el("div", { class: "sum-big" }, `${kev7}`, kevNew != null ? el("span", { class: kevNew ? "up" : "flat" }, ` +${kevNew} since yesterday`) : null),
      el("div", { class: "sum-s" }, "added to CISA KEV", topKev ? ` · latest: ${topKev.id} (${topKev.kev.vendor} ${topKev.kev.product})` : "")),
    ...(rwTile ? [rwTile] : []),
    tile("Since yesterday", "#/new",
      w1 ? el("div", { class: "sum-big" }, `${w1.articles_new}`, el("span", { class: "sum-unit" }, " new reports")) : el("div", { class: "sum-big" }, "–"),
      el("div", { class: "sum-s" }, w1 ? `${w1.stories_new.length} new stories · ${w1.entities_new.filter((e) => e.type !== "cve").length} new actors/malware`
        : "Comparison starts after the next day's run")));
}

// ---------- stage ----------
let streams, core = null;
// Animations run only while the map is actually on screen (and not in lite mode).
function animActive() {
  if (state.lite) return false;
  const r = $("stage").getBoundingClientRect();
  return r.height > 0 && r.bottom > 0 && r.top < window.innerHeight;
}
function resumeAnims() {
  if (streams && streams.resume) streams.resume();
  if (core && core.resume) core.resume();
}
function startCoreOnce() {
  if (core || state.lite) return;
  import("./core.js?v=20261204g").then(({ startCore }) => { core = startCore($("core"), { reduced, isActive: animActive }); }).catch(() => {});
}
// Lite mode hides the 3D map: default on small screens and with reduced motion; remembered per browser.
function initLite() {
  let saved = null;
  try { saved = localStorage.getItem("tik.lite"); } catch { /* ignore */ }
  state.lite = saved == null ? (reduced || matchMedia("(max-width: 700px)").matches) : saved === "1";
  document.body.classList.toggle("lite", state.lite);
}
function setLite(on, persist = true) {
  state.lite = on;
  try { localStorage.setItem("tik.lite", on ? "1" : "0"); } catch { /* ignore */ }
  if (persist && state.settings && state.settings.lite !== on) saveSettings({ ...state.settings, lite: on });
  document.body.classList.toggle("lite", on);
  if (!on) { startCoreOnce(); requestAnimationFrame(() => { renderStage(); resumeAnims(); }); }
  renderSummary();
}
let stageSize = "";  // size the map was last laid out for; "" = needs a redraw
function renderStage() {
  const stage = $("stage");
  const wrap = $("cards");
  // Hidden (another page is open, or the map is off): there's no size to lay out against.
  // The ResizeObserver in boot() redraws the map as soon as it's visible again.
  if (!stage.clientWidth || !stage.clientHeight) { stageSize = ""; return; }
  stageSize = `${stage.clientWidth}x${stage.clientHeight}`;
  const small = stage.clientWidth < 720;
  const picks = [];
  const quotas = small ? { actor: 2, malware: 1, cve: 1 } : { actor: 6, malware: 4, cve: 3, technique: 3 };
  for (const [type, n] of Object.entries(quotas)) {
    picks.push(...state.data.entities.filter((e) => e.type === type && relKeep(e.key)).slice(0, n));
  }
  picks.sort((a, b) => b.score - a.score);
  const maxScore = Math.max(...picks.map((e) => e.score), 1);

  const W = stage.clientWidth, H = stage.clientHeight;
  wrap.replaceChildren();
  const cards = picks.map((e, i) => {
    const card = renderCard(e);
    card.style.animationDelay = `${i * 60}ms`;
    wrap.append(card);
    return card;
  });
  // Measure the real rendered sizes, then place what fits (highest ranked first).
  const spots = layoutCards(cards.map((c) => ({ w: c.offsetWidth, h: c.offsetHeight })), W, H);
  const targets = [];
  picks.forEach((e, i) => {
    if (!spots[i]) { cards[i].remove(); return; }
    cards[i].style.left = `${Math.round(spots[i].x)}px`;
    cards[i].style.top = `${Math.round(spots[i].y)}px`;
    targets.push({ el: cards[i], key: e.key, color: TYPE_COLOR[e.type], weight: e.score / maxScore });
  });

  // Small floating tags (sectors, tactics) for texture, like file labels.
  if (!small) {
    const tags = [...Object.keys(state.data.sectors).slice(0, 5), ...Object.keys(state.data.tactics).slice(0, 5)];
    tags.forEach((t, i) => {
      const a = (i / tags.length) * Math.PI * 2 + 0.6;
      const r = Math.min(W, H) * (0.27 + (i % 3) * 0.035);
      wrap.prepend(el("span", { class: "tag", style: { left: `${W / 2 + Math.cos(a) * r * 1.35}px`, top: `${H / 2 + Math.sin(a) * r}px` } }, `#${t}`));
    });
  }

  const keys = new Set(targets.map((t) => t.key));
  const links = state.data.edges.filter((l) => keys.has(l.a) && keys.has(l.b));
  streams.setTargets(targets, links);
}

// Place cards in columns either side of the core, so they can never overlap. The inner
// columns follow the core's curve. Returns a position per card, or null if it doesn't fit.
function layoutCards(sizes, W, H) {
  const m = 6, gap = 12, cx = W / 2, cy = H / 2;
  const cw = Math.max(...sizes.map((s) => s.w), 1);
  const coreR = Math.min(H * 0.34, W * 0.3) * 0.95;
  const sideW = cx - coreR - gap - m;
  const corners = sideW < cw;  // too narrow to sit beside the core: top and bottom corners only
  const perSide = corners ? 1 : Math.min(3, Math.floor((sideW + gap) / (cw + gap)));
  const cols = [];
  for (let c = 0; c < perSide; c++) for (const side of [-1, 1]) cols.push({ side, c, used: 0, items: [] });
  sizes.forEach((s, i) => {
    const open = cols.filter((k) => k.used + s.h <= H - 2 * m && !(corners && k.items.length >= 2));
    if (!open.length) return;
    const col = open.reduce((a, b) => (b.used < a.used ? b : a));
    col.items.push(i);
    col.used += s.h + gap;
  });
  const out = sizes.map(() => null);
  for (const col of cols) {
    const spare = H - 2 * m - (col.used - gap);
    const step = corners ? (col.items.length > 1 ? spare : 0) : spare / (col.items.length + 1);
    let y = m + (corners ? 0 : step);
    for (const i of col.items) {
      const { w, h } = sizes[i];
      let edge = m + col.c * (cw + gap);  // distance from the stage's side
      if (!corners && perSide > 1 && col.c === perSide - 1) {
        const dy = Math.max(0, y - cy, cy - (y + h));  // how far the card is above or below the core's centre
        const half = dy < coreR ? Math.sqrt(coreR * coreR - dy * dy) : 0;
        edge = Math.max(edge, Math.min(cx - half - gap - w, cx - coreR * 0.55 - w));
      }
      out[i] = { x: col.side < 0 ? edge : W - edge - w, y };
      y += h + gap + step;
    }
  }
  return out;
}

function renderCard(e) {
  const meta = [];
  meta.push(`${e.count_7d} this week · ${e.count_30d} in 30d`);
  if (e.type === "actor") meta.push(e.aliases.length ? `aka ${e.aliases.slice(0, 2).join(", ")}` : (e.detail.motivation || "group"));
  else if (e.type === "cve") {
    const d = e.detail;
    meta.splice(0, 1, `EPSS ${pct(d.epss)} · CVSS ${d.cvss ?? "–"}`);
    meta.push(d.product || (d.kev ? `${d.kev.vendor} ${d.kev.product}` : `${e.sources.length} sources`));
  }
  else if (e.type === "technique") meta.push(e.detail.name || "");
  else meta.push(`${e.sources.length} sources`);
  // Activity bars: articles per day over the last 14 days.
  const days = activity(e, 14);
  const peak = Math.max(...days, 1);
  const card = el("div", { class: "card", style: tc(e.type), role: "button", tabindex: "0", "aria-label": `${TYPE_LABEL[e.type]} ${e.name}` },
    el("div", { class: "tab" }, el("span", {}, `${TYPE_LABEL[e.type]}${e.attack_id && e.type !== "technique" ? " / " + e.attack_id : ""}`), el("span", {}, e.score.toFixed(0))),
    el("div", { class: "name" }, e.type === "technique" ? `${e.name}` : e.name, marks(e.key)),
    el("div", { class: "meta" }, ...meta.map((m) => el("div", {}, m))),
    e.type === "cve" ? el("div", { class: "badges" }, ...cveBadges(state.cves[e.name])) : null,
    el("div", { class: "bars" }, ...days.map((d) => el("i", { style: { height: `${(d / peak) * 100}%` } }))),
  );
  card.dataset.key = e.key;
  const open = () => { location.hash = `#/e/${encodeURIComponent(e.key)}`; };
  card.addEventListener("click", open);
  card.addEventListener("keydown", (ev) => { if (ev.key === "Enter") open(); });
  card.addEventListener("mouseenter", () => focusCard(e.key, true));
  card.addEventListener("mouseleave", () => focusCard(e.key, false));
  return card;
}

function focusCard(key, on) {
  streams.focus(on ? key : null);
  const related = new Set((state.related[key] || []).map((r) => r.key));
  for (const c of $("cards").querySelectorAll(".card")) {
    const ckey = c.dataset.key;
    c.classList.toggle("focus", on && ckey === key);
    c.classList.toggle("dimmed", on && ckey !== key && !related.has(ckey));
  }
}

function activity(e, days) {
  const out = new Array(days).fill(0);
  const now = Date.now();
  for (const id of e.articles) {
    const a = state.arts[id];
    if (!a) continue;
    const d = Math.floor((now - new Date(a.published).getTime()) / 86400000);
    if (d >= 0 && d < days) out[days - 1 - d]++;
  }
  return out;
}

// ---------- panels ----------
function barList(target, entities, valueOf, q) {
  const max = Math.max(...entities.map(valueOf), 1);
  target.replaceChildren(...orNone(entities.map((e) =>
    el("div", { class: "bar-row", onclick: () => (location.hash = `#/e/${encodeURIComponent(e.key)}`) },
      el("span", { class: "lbl" }, e.name),
      el("span", { class: "track" }, el("i", { style: { width: `${(valueOf(e) / max) * 100}%` } })),
      el("span", { class: "n" }, valueOf(e)))), q));
}

function typewriter(node, text, speed = 12) {
  if (reduced) { node.textContent = text; return; }
  node.classList.add("caret");
  let i = 0;
  const tick = () => {
    i += 2;
    node.textContent = text.slice(0, i);
    if (i < text.length) setTimeout(tick, speed); else node.classList.remove("caret");
  };
  tick();
}

function renderBriefing() {
  const b = state.data.briefing;
  const box = $("briefing");
  if (!b) {
    const top = state.data.stories.slice(0, 4);
    box.replaceChildren(
      el("h3", {}, "Top correlated stories"),
      el("p", {}, "AI briefing appears once the Claude engine is enabled. Meanwhile, the strongest cross-source correlations:"),
      ...top.map((s) => el("div", { class: "item" },
        el("b", {}, el("a", { href: `#/s/${s.id}` }, s.title)),
        el("span", { class: "dim mono" }, `${s.articles.length} reports · ${s.sources.length} sources · `),
        ...s.shared_entities.slice(0, 3).map(chip))));
    return;
  }
  const head = el("h3", {});
  const over = el("p", {});
  box.replaceChildren(head, over, ...b.items.map((it) => el("div", { class: "item" },
    el("b", {}, state.stories[it.story_id] ? el("a", { href: `#/s/${it.story_id}` }, it.title) : it.title),
    el("span", {}, it.detail),
    el("div", { class: "act" }, `▸ ${it.action}`))),
    el("div", { class: "dim mono", style: { fontSize: "11px" } }, `Generated by Claude ${ago(b.generated_at)} from correlated stories. Verify against sources.`));
  typewriter(head, b.headline, 18);
  setTimeout(() => typewriter(over, b.overview, 6), 400);
}

function renderPanels() {
  const d = state.data;
  const entFilter = (type, id) => (q) => barList($(id),
    relView(d.entities.filter((e) => e.type === type && matchesAll(q, e.name, e.aliases, e.attack_id)), (e) => e.key).slice(0, 12), (e) => e.count_30d, q);
  panelFilter("p-actors", "Filter actors", entFilter("actor", "p-actors"));
  panelFilter("p-malware", "Filter malware", entFilter("malware", "p-malware"));
  $("actors-n").textContent = d.stats.actors_7d;
  $("malware-n").textContent = d.stats.malware_7d;

  $("stories-n").textContent = d.stories.length;
  panelFilter("p-stories", "Filter stories", (q) => $("p-stories").replaceChildren(...orNone(relView(d.stories
    .filter((s) => matchesAll(q, s.title, s.summary, s.sources, s.entities)), (s) => `s:${s.id}`).slice(0, q ? 30 : 10).map((s) =>
    el("div", { class: "list-row", onclick: () => (location.hash = `#/s/${s.id}`) },
      el("div", { class: "t" }, sev(s.severity), s.title, marks(`s:${s.id}`)),
      el("div", { class: "s" }, `${s.articles.length} reports · ${s.sources.slice(0, 3).join(", ")} · ${ago(s.last_seen)}`))), q)));

  // Exports panel (Sentinel)
  const ex = d.exports || { total: 0, by_kind: {} };
  const mkBtn = (label, fn) => { const b = el("button", { class: "btn ghost", type: "button" }, label); b.addEventListener("click", () => fn(b)); return b; };
  const kevExposure = [...new Set([...d.kev.map((k) => k.cve),
    ...state.cveList.filter((c) => c.exploited_reported).slice(0, 40).map((c) => c.id)])];
  $("p-exports").replaceChildren(
    el("div", { class: "mono", style: { fontSize: "12px" } }, `${ex.total} indicators · `,
      ...Object.entries(ex.by_kind).map(([k, n]) => el("span", { class: "dim" }, `${n} ${k}  `))),
    ex.watchlist != null ? el("div", { class: "dim", style: { fontSize: "12px", marginTop: "4px" } },
      `${ex.watchlist} watchlist-ready (confidence 60+, not expired, not shared infrastructure) · `,
      el("a", { href: "#/iocs" }, "Browse indicators →")) : null,
    el("div", { class: "btnrow", style: { marginTop: "8px" } },
      el("a", { class: "btn", href: "exports/ThreatIntelKit_IOCs.csv", download: "ThreatIntelKit_IOCs.csv" }, "Watchlist CSV"),
      el("a", { class: "btn", href: "exports/threat-intel-kit.stix.json", download: "threat-intel-kit.stix.json" }, "STIX 2.1 bundle")),
    el("div", { class: "btnrow" },
      mkBtn("Copy live-feed KQL (externaldata)", (b) => copyText(externaldataKql(), b)),
      mkBtn("Copy watchlist KQL", (b) => copyText(watchlistKql(), b)),
      mkBtn("Copy STIX check KQL", (b) => copyText(stixImportedKql(), b)),
      mkBtn(`Copy exploited-CVE exposure KQL (${kevExposure.length})`, (b) => copyText(cveExposureKql(kevExposure, "Exploited CVEs (KEV + news)"), b))),
    el("div", { class: "warn" }, "Templates for hunting: review before use. Watchlist name: ThreatIntelKit_IOCs, search key: Indicator. STIX imports land in ThreatIntelIndicators. TLP:CLEAR (public sources)."));

  const vendors = d.vendors || [];
  const vmax = Math.max(...vendors.map((v) => v.cves.length), 1);
  panelFilter("p-vendors", "Filter vendors", (q) => $("p-vendors").replaceChildren(...(vendors.length ? orNone(vendors
    .filter((v) => matchesAll(q, v.vendor, v.products) && (!relOn() || v.cves.some((c) => relOf(`cve:${c}`)))).slice(0, 12).map((v) =>
    el("div", { class: "bar-row", title: v.products.join(", "), onclick: () => { state.cveSearch = v.vendor; location.hash = "#/cves"; } },
      el("span", { class: "lbl" }, v.vendor, v.exploited_7d ? el("span", { class: "badge kev", style: { marginLeft: "6px" } }, `+${v.exploited_7d} 7d`) : null),
      el("span", { class: "track" }, el("i", { style: { width: `${(v.cves.length / vmax) * 100}%` } })),
      el("span", { class: "n" }, v.cves.length))), q) : [el("div", { class: "dim" }, "Vendor trends appear after the next pipeline run.")])));
  // With "Relevant only" on, list every tracked flaw in your products, not just recent KEV additions.
  const mine = !relOn() ? null : state.cveList.filter((c) => relOf(`cve:${c.id}`))
    .sort((a, b) => !!b.kev - !!a.kev || !!b.exploited_reported - !!a.exploited_reported
      || ((b.kev || {}).added || "").localeCompare((a.kev || {}).added || "") || b.score - a.score)
    .map((c) => ({ cve: c.id, name: c.description || "", added: c.kev ? c.kev.added : null, ransomware: !!(c.kev && c.kev.ransomware),
      exploited: c.exploited_reported, vendor: (c.kev || c.products[0] || {}).vendor || "", product: (c.kev || c.products[0] || {}).product || "" }));
  $("kev-n").textContent = (mine || d.kev).length;
  panelFilter("p-kev", "Filter KEV", (q) => {
    const all = relView((mine || d.kev).filter((k) => matchesAll(q, k.cve, k.vendor, k.product, k.name)), (k) => `cve:${k.cve}`);
    const rows = (mine ? [...all].sort((a, b) => !!b.added - !!a.added) : all).slice(0, q ? 30 : 14);
    $("p-kev").replaceChildren(...orNone(rows.map((k) =>
      el("div", { class: "list-row", onclick: () => (location.hash = `#/e/${encodeURIComponent("cve:" + k.cve)}`) },
        el("div", { class: "t mono" }, k.ransomware ? el("span", { class: "sev critical" }, "ransomware") : null, k.cve, relBadge(`cve:${k.cve}`),
          state.cves[k.cve] && state.cves[k.cve].epss != null ? el("span", { class: "dim" }, `  EPSS ${pct(state.cves[k.cve].epss)}`) : null),
        el("div", { class: "s" }, `${k.vendor} ${k.product} · `, k.added ? `added ${k.added}`
          : k.exploited ? "not in KEV, but reported exploited" : "not in KEV, no known exploitation"))), q),
      ...(all.length > rows.length && mine ? [el("div", { class: "btnrow" }, el("a", { class: "btn ghost", href: "#/cves" }, `All ${all.length} →`))] : []));
  });

  const advWeek = state.adv.filter((a) => Date.now() - Date.parse(a.published) < 7 * 864e5);
  $("adv-n").textContent = advWeek.length ? String(advWeek.length) : "";
  panelFilter("p-adv", "Filter vendor/product", (q) => {
    const items = relView(advWeek.filter((a) => matchesAll(q, a.vendor, a.product, a.title, a.id, a.cves)), (a) => a.key)
      .sort((x, y) => (relRank(y.key) - relRank(x.key)) || ((SEV_RANK[advSeverity(y)] || 0) - (SEV_RANK[advSeverity(x)] || 0)) || y.published.localeCompare(x.published));
    const rows = advRows(items);
    $("p-adv").replaceChildren(...(rows.length ? rows.slice(0, q ? 40 : 12).map(advRowEl)
      : relOn() || q ? orNone([], q) : [el("div", { class: "dim" }, state.adv.length ? "No vendor advisories in the last 7 days." : "Vendor advisories appear after the next pipeline run.")]));
  });

  const tv = state.techView;
  if (tv && tv.techniques.length) {
    const tmax = Math.max(...tv.techniques.map((t) => t.count_30d), 1);
    const rows = tv.tactics.map((tac) => {
      const ts = tv.techniques.filter((t) => t.tactics.includes(tac.shortname)).sort((a, b) => b.count_30d - a.count_30d);
      return el("div", { class: "mini-row" },
        el("span", { class: "lbl" }, TACTIC_LABEL(tac)),
        el("span", { class: "mini-cells" }, ...ts.slice(0, 18).map((t) => el("a", { class: "mini-cell",
          href: `#/e/${encodeURIComponent("technique:" + t.id)}`, title: `${t.id} ${t.name}: ${t.count_30d} report(s) in 30 days`,
          style: { background: heatColor(t.count_30d, tmax) } }))),
        el("span", { class: "n" }, ts.length || ""));
    });
    $("p-tactics").replaceChildren(...rows,
      el("div", { class: "btnrow", style: { marginTop: "10px" } },
        el("a", { class: "btn ghost", href: "#/techniques" }, "Open heatmap →"),
        el("a", { class: "btn ghost", href: "exports/attack-navigator-layer.json", download: "threat-intel-kit-navigator-layer.json" }, "Navigator layer")));
  } else {
    $("p-tactics").replaceChildren(el("div", { class: "dim" }, "Technique mapping fills in as the Claude engine reads articles."));
  }

  const w1 = state.changes && state.changes.windows["1d"];
  $("p-new").replaceChildren(...(w1 ? [
    el("div", { class: "dim mono", style: { fontSize: "11px", marginBottom: "6px" } }, `vs run ${Math.round(w1.hours)}h ago`),
    ...[["New reports", w1.articles_new], ["New stories", w1.stories_new.length], ["Stories with new sources", w1.stories_grown.length],
      ["New actors & malware", w1.entities_new.filter((e) => e.type !== "cve").length],
      ["Added to KEV", w1.cves.kev_added.length], ["EPSS jumps", w1.cves.epss_jumps.length],
      ["Ransomware victims", w1.ransomware ? w1.ransomware.victims_new : "–"]].map(([k, n]) =>
      el("div", { class: "feed-row" }, el("span", {}, k), el("span", { class: n ? "" : "dim" }, n))),
    el("div", { class: "btnrow", style: { marginTop: "10px" } }, el("a", { class: "btn ghost", href: "#/new" }, "What's new →"))]
    : [el("div", { class: "dim" }, "Appears once there's a previous day's run to compare with.")]));

  if (state.rw) {
    const rw = state.rw;
    $("p-ransom").replaceChildren(
      el("div", { class: "dim mono", style: { fontSize: "11px", marginBottom: "6px" } },
        `${rw.victims_7d ?? (rw.daily || []).slice(-7).reduce((a, b) => a + b, 0)} victims claimed in 7 days`),
      ...orNone(barRows(rw.groups.filter((g) => relKeep(`rw:${g.name}`)).slice(0, 8).map((g) => [g.name, g.count_7d]), (n) => (location.hash = rwKey(n)))),
      el("div", { class: "dim", style: { fontSize: "11px", marginTop: "6px" } }, "Search victims or groups from the top bar, e.g. victim:hospital"),
      el("div", { class: "btnrow", style: { marginTop: "10px" } }, el("a", { class: "btn ghost", href: "#/ransomware" }, "All victims →")));
  } else {
    $("p-ransom").replaceChildren(el("div", { class: "dim" }, "Ransomware data appears after the next pipeline run."));
  }

  const feeds = Object.entries(d.feeds);
  $("feeds-n").textContent = `${d.stats.feeds_ok}/${d.stats.feeds_total}`;
  $("p-feeds").replaceChildren(...feeds.map(([name, f]) =>
    el("div", { class: "feed-row", title: f.error || "" },
      el("span", {}, el("i", { class: "st", style: { background: f.ok ? "var(--ok)" : "var(--red)", boxShadow: `0 0 8px ${f.ok ? "var(--ok)" : "var(--red)"}` } }), name),
      el("span", { class: "dim" }, f.ok ? f.items : "down"))));

  const wire = [...d.articles].sort((a, b) => b.published.localeCompare(a.published)).slice(0, 40);
  panelFilter("p-wire", "Filter wire", (q) => $("p-wire").replaceChildren(...orNone((q || relOn()
    ? [...d.articles].sort((a, b) => b.published.localeCompare(a.published)).filter((a) => matchesAll(q, a.title, a.source, a.summary) && relKeep(`a:${a.id}`)).slice(0, 60)
    : wire).map((a) =>
    el("div", { class: "list-row", onclick: () => openArticle(a.id) },
      el("span", { class: "ts" }, `[${new Date(a.published).toISOString().slice(5, 16).replace("T", " ")}] `),
      el("span", { class: "src" }, `${a.source.toUpperCase()} `), a.title, relBadge(`a:${a.id}`))), q)));

  const sectors = Object.entries(d.sectors), countries = Object.entries(d.countries);
  $("p-targets").replaceChildren(
    el("div", { class: "dim", style: { fontSize: "11px", marginBottom: "6px" } }, "Click one to explore it, then use “Narrow by” to combine, e.g. United Kingdom + government."),
    el("div", { class: "mono dim", style: { fontSize: "11px", letterSpacing: ".15em" } }, "SECTORS"), el("div", {}, ...countChips(sectors, "#c9b8ff", "sector")),
    el("div", { class: "mono dim", style: { fontSize: "11px", letterSpacing: ".15em", marginTop: "10px" } }, "COUNTRIES"),
    el("div", {}, ...(countries.length ? countChips(countries, "#c9b8ff", "country") : [el("span", { class: "dim" }, "Country targeting fills in with the Claude engine.")])));
}

// ---------- drawer (analyst detail) ----------
function openDrawer(...content) {
  const linkBtn = el("button", { class: "copylink", type: "button", title: "Copy a link to this item" }, "Copy link");
  linkBtn.addEventListener("click", () => copyText(location.href, linkBtn));
  $("drawer").replaceChildren(el("button", { class: "close", "aria-label": "Close", onclick: closeDrawer }, "✕"),
    /^#\/[est]\//.test(location.hash) ? linkBtn : null,
    ...content.filter((c) => c != null && c !== false));
  $("drawer").classList.add("open");
  $("scrim").classList.add("open");
  $("drawer").scrollTop = 0;
}
function closeDrawer() {
  $("drawer").classList.remove("open");
  $("scrim").classList.remove("open");
  if (/^#\/[est]\//.test(location.hash)) {
    history.replaceState(null, "", state.returnTo || "#/");
    route(false);
  }
}

function articleRow(a) {
  return el("div", { class: "list-row", title: `Published ${new Date(a.published).toUTCString()}` },
    el("div", { class: "t" }, sev(a.severity), el("a", { href: a.url, target: "_blank", rel: "noopener noreferrer" }, a.title), marks(`a:${a.id}`)),
    el("div", { class: "s" }, `${a.source} · ${fmtDate(a.published)}${a.method === "ai" ? " · AI-extracted" : ""}`),
    a.summary ? el("div", { class: "dim", style: { fontSize: "12.5px", marginTop: "3px" } }, a.summary) : null);
}

function openEntity(key) {
  if (key.startsWith("cve:") && state.cves[key.slice(4)]) return openCve(key.slice(4));
  if (key.startsWith("actor:") && state.actors[key.slice(6)]) return openActor(key.slice(6));
  if (key.startsWith("technique:") && state.techs[key.slice(10)]) return openTechnique(key.slice(10));
  if (key.startsWith("ransomware:") && state.rwGroups[key.slice(11)]) return openRansomGroup(key.slice(11));
  if (key.startsWith("ioc:") && state.iocByKey[key.slice(4)]) return openIoc(key.slice(4));
  const e = state.ents[key];
  if (!e) { openDrawer(el("div", { class: "head" }, el("h2", {}, "Not found"))); return; }
  const days = activity(e, 30), peak = Math.max(...days, 1);
  const related = (state.related[key] || []).slice(0, 24);
  const arts = e.articles.map((id) => state.arts[id]).filter(Boolean);
  const attackUrl = e.attack_id
    ? e.type === "technique" ? `https://attack.mitre.org/techniques/${e.attack_id.replace(".", "/")}/`
      : e.type === "actor" ? `https://attack.mitre.org/groups/${e.attack_id}/`
      : `https://attack.mitre.org/software/${e.attack_id}/` : null;
  const extUrl = e.type === "cve" ? `https://nvd.nist.gov/vuln/detail/${e.name}` : attackUrl;
  const iocs = arts.flatMap((a) => (a.iocs || []).map((i) => ({ ...i, src: a.source }))).slice(0, 30);
  openDrawer(
    el("div", { class: "head", style: tc(e.type) },
      el("div", { class: "kind" }, TYPE_LABEL[e.type], e.attack_id ? ` · ${e.attack_id}` : ""),
      el("h2", {}, e.name),
      e.type === "technique" ? el("div", { class: "dim" }, e.detail.name, " · ", (e.detail.tactics || []).join(", ")) : null,
      e.aliases.length ? el("div", { class: "dim mono", style: { fontSize: "11.5px" } }, `aka ${e.aliases.join(", ")}`) : null,
      extUrl ? el("div", { style: { marginTop: "6px", fontSize: "12px" } },
        el("a", { href: extUrl, target: "_blank", rel: "noopener noreferrer" }, e.type === "cve" ? "View on NVD ↗" : "View on MITRE ATT&CK ↗")) : null),
    el("section", {},
      el("div", { class: "kv" },
        el("div", {}, el("div", { class: "k" }, "7 days"), el("div", { class: "v" }, e.count_7d)),
        el("div", {}, el("div", { class: "k" }, "30 days"), el("div", { class: "v" }, e.count_30d)),
        el("div", {}, el("div", { class: "k" }, "Sources"), el("div", { class: "v" }, e.sources.length))),
      el("h4", { style: { marginTop: "12px" } }, "Activity · 30 days"),
      el("div", { class: "spark" }, ...days.map((d) => el("i", { style: { height: `${(d / peak) * 100}%` } }))),
      el("div", { class: "s mono dim", style: { fontSize: "11px", marginTop: "4px" } }, `First seen ${fmtDate(e.first_seen)} · last seen ${fmtDate(e.last_seen)}`)),
    e.detail.kev ? el("section", {}, el("h4", {}, "CISA Known Exploited Vulnerability"),
      el("div", {}, e.detail.kev.name),
      el("div", { class: "dim mono", style: { fontSize: "11.5px" } },
        `Added ${e.detail.kev.added} · federal patch deadline ${e.detail.kev.due}${e.detail.kev.ransomware ? " · used in ransomware" : ""}`)) : null,
    e.type === "actor" && (e.detail.motivation || e.detail.countries) ? el("section", {}, el("h4", {}, "Profile"),
      el("div", { class: "dim" }, [e.detail.motivation && `Motivation: ${e.detail.motivation}`, e.detail.countries && `Attributed to: ${e.detail.countries.join(", ")}`].filter(Boolean).join(" · "))) : null,
    related.length ? el("section", {}, el("h4", {}, "Correlated with"), el("div", {}, ...related.map((r) => chip(r.key)))) : null,
    iocs.length ? el("section", {}, el("h4", {}, "Indicators (as published, defanged)"),
      ...iocs.map((i) => el("div", { class: "ioc" }, `${i.type}  ${i.value}`))) : null,
    relSection(key),
    ransomSection(key),
    (e.type === "actor" || e.type === "malware") ? sentinelSection(`${TYPE_LABEL[e.type]}: ${e.name}`, {
      cves: [...new Set([
        ...related.filter((r) => r.key.startsWith("cve:")).map((r) => r.key.slice(4)),
        ...state.cveList.filter((c) => (e.type === "actor" ? c.actors : c.malware).includes(e.name)).map((c) => c.id),
      ])],
      iocs: iocsForArticles(e.articles),
    }, e.name.replace(/[^A-Za-z0-9_-]+/g, "_")) : null,
    el("section", {}, el("h4", {}, `Reports (${arts.length})`), ...reportList(arts)),
  );
}

function countChips(pairs, color = "#c9b8ff", kind = null) {
  // With a kind ("sector" / "country") each chip opens the targeting drawer.
  return pairs.map(([n, c]) => kind
    ? el("a", { class: "chip", style: { "--tc": color }, href: targetKey(kind, n), title: `Everything targeting ${n}` }, `${n} ${c}`)
    : el("span", { class: "chip", style: { "--tc": color } }, `${n} ${c}`));
}
const targetKey = (kind, name) => `#/t/${encodeURIComponent(`${kind}:${name}`)}`;
const targetSpecKey = (filters) => `#/t/${encodeURIComponent(filters.map((f) => `${f.kind}:${f.name}`).join("|"))}`;
const sameText = (a, b) => String(a || "").toLowerCase().trim() === String(b || "").toLowerCase().trim();
// Sector and country names vary between sources ("UK", "Government & Defense"), so
// compare through the shared catalog where we can.
function sectorMatch(value, name) {
  if (sameText(value, name)) return true;
  const want = sectorIds(name);
  return want.size > 0 && [...sectorIds(value)].some((x) => want.has(x));
}
function countryMatch(value, name) {
  if (sameText(value, name)) return true;
  const a = countryOf(value), b = countryOf(name);
  return !!a && !!b && a.code === b.code;
}
const matchOne = (f, value) => (f.kind === "sector" ? sectorMatch(value, f.name) : countryMatch(value, f.name));

function parseTargets(spec) {
  return spec.split("|").map((part) => {
    const i = part.indexOf(":");
    return { kind: part.slice(0, i), name: part.slice(i + 1) };
  }).filter((f) => ["sector", "country"].includes(f.kind) && f.name).slice(0, 4);
}

function openTarget(spec) {
  const filters = parseTargets(spec);
  if (!filters.length) return;
  const d = state.data;
  const fieldOf = (f) => (f.kind === "sector" ? "sectors" : "countries");
  // A report must match every filter (UK *and* government). When sectors and countries are
  // combined, one victim must have both: "defence + UK" means a UK defence organisation was hit,
  // not a Canadian defence breach that mentions the UK. Weekly roundups are set aside.
  const sectorF = filters.filter((f) => f.kind === "sector"), countryF = filters.filter((f) => f.kind === "country");
  const mixed = sectorF.length > 0 && countryF.length > 0;
  const listMatch = (a) => filters.every((f) => (a[fieldOf(f)] || []).some((x) => matchOne(f, x)));
  const victimMatch = (a) => (a.victims || []).some((v) =>
    sectorF.every((f) => sectorMatch(v.s, f.name)) && countryF.every((f) => countryMatch(v.c, f.name)));
  const roundups = [];
  const arts = [];
  const possible = [];  // older reports with no victim record yet: separate lists only, so not counted
  for (const a of d.articles) {
    const hit = mixed && Array.isArray(a.victims) ? victimMatch(a) : listMatch(a);
    if (!hit) continue;
    if (filters.length > 1 && a.roundup) { roundups.push(a); continue; }
    if (mixed && !Array.isArray(a.victims)) { possible.push(a); continue; }
    arts.push(a);
  }
  arts.sort((a, b) => b.published.localeCompare(a.published));
  possible.sort((a, b) => b.published.localeCompare(a.published));
  roundups.sort((a, b) => b.published.localeCompare(a.published));
  const artIds = new Set(arts.map((a) => a.id));
  const stories = d.stories.filter((st) => st.articles.some((id) => artIds.has(id)));
  // One filter: actors whose profiles target it. Combined: only actors named in the matching reports
  // (profile sector and country counts aren't linked to each other, so they'd over-match).
  const actors = filters.length === 1
    ? state.actorList.map((a) => [a, Math.min(...filters.map((f) =>
        a[fieldOf(f)].filter(([x]) => matchOne(f, x)).reduce((n, [, c]) => n + c, 0)))])
      .filter(([, n]) => n > 0).sort((x, y) => y[1] - x[1])
    : (() => {
        const c = new Map();
        for (const a of arts) for (const k of a.entities) if (k.startsWith("actor:") && (!a.attribution || a.attribution[k.slice(6)] !== "mentioned")) c.set(k, (c.get(k) || 0) + 1);
        return [...c.entries()].sort((x, y) => y[1] - x[1]).map(([k, n]) => [state.actors[k.slice(6)] || { key: k, name: k.slice(6) }, n]);
      })();
  const tally = (prefix) => {
    const c = new Map();
    for (const a of arts) for (const k of a.entities) if (k.startsWith(prefix)) c.set(k, (c.get(k) || 0) + 1);
    return [...c.entries()].sort((x, y) => y[1] - x[1]).slice(0, 12).map(([k]) => k);
  };
  const malware = tally("malware:"), cves = tally("cve:");
  // Ransomware victims carry ransomware.live's sector names and ISO country codes.
  const victims = !state.rw ? [] : state.rw.victims.filter((v) => filters.every((f) =>
    f.kind === "sector" ? sectorMatch(v.s, f.name) : countryMatch(v.c, f.name)));
  const groups = new Map();
  for (const v of victims) groups.set(v.g, (groups.get(v.g) || 0) + 1);
  const topGroups = [...groups.entries()].sort((x, y) => y[1] - x[1]).slice(0, 8);

  // "Narrow by": other sectors / countries that co-occur in these reports and victims.
  const narrow = { sector: new Map(), country: new Map() };
  const bump = (kind, name) => {
    if (!name || name === "Unknown" || filters.some((f) => f.kind === kind && matchOne(f, name))) return;
    const label = kind === "country" ? ((countryOf(name) || {}).name || name) : name.toLowerCase();
    narrow[kind].set(label, (narrow[kind].get(label) || 0) + 1);
  };
  for (const a of arts) {
    if (Array.isArray(a.victims) && a.victims.length) a.victims.forEach((v) => { bump("sector", v.s); bump("country", v.c); });
    else { (a.sectors || []).forEach((x) => bump("sector", x)); (a.countries || []).forEach((x) => bump("country", x)); }
  }
  for (const v of victims) { bump("sector", v.s); bump("country", v.c); }
  const narrowChips = (kind) => [...narrow[kind].entries()].sort((x, y) => y[1] - x[1]).slice(0, 14)
    .map(([n, c]) => el("a", { class: "chip", style: { "--tc": kind === "sector" ? "#c9b8ff" : "#6fd6ff" },
      href: targetSpecKey([...filters, { kind, name: n }]), title: `Only items that also match ${n}` }, `+ ${n} ${c}`));

  const title = filters.map((f) => f.name).join(" + ");
  const kinds = [...new Set(filters.map((f) => f.kind))];
  openDrawer(
    el("div", { class: "head", style: { "--tc": "#c9b8ff" } },
      el("div", { class: "kind" }, filters.length > 1 ? "Targeting · combined" : kinds[0] === "sector" ? "Targeted sector" : "Targeted country"),
      el("h2", {}, title),
      el("div", { class: "dim mono", style: { fontSize: "11.5px" } },
        `${stories.length} stor${stories.length === 1 ? "y" : "ies"} · ${arts.length} report(s) in 30 days · ${actors.length} actor(s) · ${victims.length} ransomware victim(s) claimed`),
      filters.length > 1 ? el("div", { style: { marginTop: "6px" } }, ...filters.map((f, i) =>
        el("a", { class: "chip", style: { "--tc": f.kind === "sector" ? "#c9b8ff" : "#6fd6ff" },
          href: targetSpecKey(filters.filter((_, j) => j !== i)), title: `Remove ${f.name}` }, `${f.name} ×`))) : null),
    (narrow.sector.size || narrow.country.size) && filters.length < 4 ? el("section", {}, el("h4", {}, "Narrow by"),
      narrow.sector.size ? el("div", {}, ...narrowChips("sector")) : null,
      narrow.country.size ? el("div", { style: { marginTop: "6px" } }, ...narrowChips("country")) : null) : null,
    stories.length ? el("section", {}, el("h4", {}, `Stories (${stories.length})`),
      ...stories.slice(0, 15).map((st) => el("div", { class: "list-row", onclick: () => (location.hash = `#/s/${st.id}`) },
        el("div", { class: "t" }, sev(st.severity), st.title, ...marks(`s:${st.id}`)),
        el("div", { class: "s" }, `${st.articles.filter((id) => artIds.has(id)).length} matching of ${st.articles.length} reports · ${st.sources.slice(0, 3).join(", ")}`)))) : null,
    actors.length ? el("section", {}, el("h4", {}, "Actors targeting it"),
      el("div", {}, ...actors.slice(0, 20).map(([a, n]) => el("a", { class: "chip", style: tc("actor"), href: `#/e/${encodeURIComponent(a.key)}` }, `${a.name} ${n}`)))) : null,
    malware.length ? el("section", {}, el("h4", {}, "Malware & tools in these reports"), el("div", {}, ...malware.map(chip))) : null,
    cves.length ? el("section", {}, el("h4", {}, "CVEs in these reports"), el("div", {}, ...cves.map(chip))) : null,
    victims.length ? el("section", {}, el("h4", {}, `Ransomware victims · 30 days (${victims.length})`),
      ...barRows(topGroups, (g) => (location.hash = rwKey(g))),
      el("div", { style: { marginTop: "8px" } }, ...listFilter("Filter victims…", victims, (v) => victimRow(v), (v) => [v.t, v.w, v.g, v.s, v.c, v.x], "table"))) : null,
    (cves.length || arts.length) ? sentinelSection(`Targeting: ${title}`, {
      cves: cves.map((k) => k.slice(4)), iocs: iocsForArticles(arts.map((a) => a.id)) }, `target-${title.replace(/[^A-Za-z0-9]+/g, "_")}`) : null,
    el("section", {}, el("h4", {}, `Reports (${arts.length})`),
      ...(arts.length ? reportList(arts) : [el("div", { class: "dim" }, mixed
        ? "No report names a victim matching all of these in the last 30 days."
        : "No reports match all of these in the last 30 days.")])),
    possible.length ? el("section", {}, el("details", {},
      el("summary", { class: "dim" }, `Possibly related: ${possible.length} older report${possible.length > 1 ? "s" : ""} not yet re-checked (not counted above)`),
      el("p", { class: "dim", style: { fontSize: "12px" } }, "These mention the sector and the country separately, but haven't yet been checked for a victim that is both. They move up into the results, or drop out, once re-checked."),
      ...possible.map(articleRow))) : null,
    roundups.length ? el("section", {}, el("details", {},
      el("summary", { class: "dim" }, `Also mentioned in ${roundups.length} weekly roundup${roundups.length > 1 ? "s" : ""} (not counted above)`),
      ...roundups.map(articleRow))) : null);
}

function openActor(name) {
  const a = state.actors[name];
  if (!a) return;
  const peak = Math.max(...a.activity, 1);
  const arts = a.articles.map((id) => state.arts[id]).filter(Boolean);
  const trend = a.trend > 0 ? `▲ ${a.trend}` : a.trend < 0 ? `▼ ${-a.trend}` : "→ 0";
  const attackUrl = a.attack_id ? `https://attack.mitre.org/groups/${a.attack_id}/` : null;
  const techRow = (t) => el("div", { class: "bar-row", onclick: () => { location.hash = `#/e/${encodeURIComponent("technique:" + t.id)}`; } },
    el("span", { class: "lbl" }, el("span", { style: { color: "var(--c-technique)" } }, t.id), ` ${t.name}`,
      t.documented ? null : el("span", { class: "badge itw", style: { marginLeft: "6px" }, title: "Seen in recent reports but not in MITRE's documented techniques for this group" }, "NEW")),
    el("span", { class: "track" }, el("i", { style: { width: `${(t.count / Math.max(...a.techniques_seen.map((x) => x.count), 1)) * 100}%` } })),
    el("span", { class: "n" }, t.count));
  const related = state.related[`actor:${name}`] || [];
  openDrawer(
    el("div", { class: "head", style: tc("actor") },
      el("div", { class: "kind" }, "Threat actor", a.attack_id ? ` · ${a.attack_id}` : ""),
      el("h2", {}, a.name),
      el("div", { class: "dim" }, [a.attributed_country && `Attributed to ${a.attributed_country}`, a.motivation && `Motivation: ${a.motivation}`].filter(Boolean).join(" · ") || "Attribution not stated in recent reports"),
      a.aliases.length ? el("div", { class: "dim mono", style: { fontSize: "11.5px", marginTop: "4px" } }, `aka ${a.aliases.join(", ")}`) : null,
      attackUrl ? el("div", { style: { marginTop: "6px", fontSize: "12px" } },
        el("a", { href: attackUrl, target: "_blank", rel: "noopener noreferrer" }, "MITRE ATT&CK profile ↗")) : null),
    el("section", {},
      el("div", { class: "kv" },
        el("div", {}, el("div", { class: "k" }, "7 days"), el("div", { class: "v" }, a.count_7d),
          el("div", { class: "dim mono", style: { fontSize: "11px" } }, `${trend} vs prior week`)),
        el("div", {}, el("div", { class: "k" }, "30 days"), el("div", { class: "v" }, a.count_30d)),
        el("div", {}, el("div", { class: "k" }, "Sources"), el("div", { class: "v" }, a.sources.length))),
      el("h4", { style: { marginTop: "12px" } }, "Activity · 30 days"),
      el("div", { class: "spark" }, ...a.activity.map((d) => el("i", { style: { height: `${(d / peak) * 100}%` } }))),
      el("div", { class: "s mono dim", style: { fontSize: "11px", marginTop: "4px" } }, `First seen ${fmtDate(a.first_seen)} · last seen ${fmtDate(a.last_seen)}`)),
    a.description ? el("section", {}, el("h4", {}, "MITRE ATT&CK description"), el("div", { class: "dim" }, a.description)) : null,
    a.evidence.length ? el("section", {}, el("h4", {}, "In the reports"),
      ...a.evidence.map((e) => el("div", { class: "list-row", onclick: () => openArticle(e.article) },
        el("div", { class: "dim" }, `“${e.quote}”`, e.level === "suspected" ? el("span", { class: "badge", style: { marginLeft: "6px" } }, "suspected") : null),
        el("div", { class: "s" }, state.arts[e.article] ? state.arts[e.article].source : "")))) : null,
    (a.sectors.length || a.countries.length) ? el("section", {}, el("h4", {}, "Targeting (from reports)"),
      a.sectors.length ? el("div", {}, ...countChips(a.sectors, "#c9b8ff", "sector")) : null,
      a.countries.length ? el("div", { style: { marginTop: "6px" } }, ...countChips(a.countries, "#6fd6ff", "country")) : null) : null,
    a.techniques_seen.length ? el("section", {}, el("h4", {}, "Favourite techniques (seen in reports)"),
      ...a.techniques_seen.map(techRow),
      a.techniques_new.length ? el("div", { class: "dim", style: { fontSize: "11px", marginTop: "6px" } },
        `${a.techniques_new.length} technique${a.techniques_new.length > 1 ? "s" : ""} not in MITRE's documented set: possible new behaviour, or extraction noise. Check the source.`) : null) : null,
    a.techniques_documented.length ? el("section", {}, el("h4", {}, `Documented by MITRE (${a.techniques_documented.length})`),
      el("div", {}, ...a.techniques_documented.slice(0, 40).map((t) => el("a", { class: "chip", style: tc("technique"),
        href: `https://attack.mitre.org/techniques/${t.id.replace(".", "/")}/`, target: "_blank", rel: "noopener noreferrer", title: t.name }, t.id)))) : null,
    a.cves.length ? el("section", {}, el("h4", {}, "CVEs linked to this actor"),
      ...a.cves.map((c) => el("div", { class: "list-row", onclick: () => (location.hash = `#/e/${encodeURIComponent("cve:" + c.id)}`) },
        el("div", { class: "t mono" }, c.id, "  ", ...cveBadges(state.cves[c.id]),
          c.epss != null ? el("span", { class: "dim" }, `  EPSS ${pct(c.epss)}`) : null)))) : null,
    (a.malware_seen.length || a.software_documented.length) ? el("section", {}, el("h4", {}, "Malware & tools"),
      a.malware_seen.length ? el("div", {}, ...a.malware_seen.map((m) => chip(`malware:${m.name}`))) : null,
      a.software_documented.length ? el("div", { class: "dim mono", style: { fontSize: "11px", marginTop: "6px" } },
        `Documented by MITRE: ${a.software_documented.join(", ")}`) : null) : null,
    (a.related.length || related.length) ? el("section", {}, el("h4", {}, "Related actors (co-reported)"),
      el("div", {}, ...a.related.map((r) => chip(`actor:${r.name}`)))) : null,
    (a.techniques_seen.length || a.techniques_documented.length) ? el("section", {}, el("h4", {}, "ATT&CK Navigator"),
      el("div", { class: "btnrow" },
        el("button", { class: "btn ghost", type: "button", onclick: () => download(
          `navigator_${a.name.replace(/[^A-Za-z0-9_-]+/g, "_")}.json`,
          JSON.stringify(navigatorLayer(`${a.name}: seen in reports vs MITRE documented`,
            `Score 2+ = seen in recent public reporting (score = reports + 1); score 1 = documented by MITRE only.`,
            [...a.techniques_seen.map((t) => ({ id: t.id, score: t.count + 1, comment: `Seen in ${t.count} recent report(s)${t.documented ? "; also documented by MITRE" : "; NOT in MITRE's documented set"}` })),
             ...a.techniques_documented.filter((d) => !a.techniques_seen.some((t) => t.id === d.id))
               .map((d) => ({ id: d.id, score: 1, comment: "Documented by MITRE ATT&CK for this group" }))]), null, 1),
          "application/json") }, "Download Navigator layer"),
        el("a", { class: "btn ghost", href: `#/techniques?actor=${encodeURIComponent(a.name)}` }, "Show on heatmap")),
      el("div", { class: "dim", style: { fontSize: "11px" } }, "Open in the MITRE ATT&CK Navigator: Open Existing Layer → Upload from local.")) : null,
    relSection(a.key),
    ransomSection(a.key),
    sentinelSection(`Actor: ${a.name}`, {
      cves: a.cves.map((c) => c.id),
      iocs: iocsForArticles(a.articles),
    }, a.name.replace(/[^A-Za-z0-9_-]+/g, "_")),
    el("section", {}, el("h4", {}, `Reports (${arts.length})`), ...reportList(arts)),
  );
}

function openTechnique(id) {
  const t = state.techs[id];
  if (!t) return;
  const peak = Math.max(...t.activity, 1);
  const arts = t.articles.map((a) => state.arts[a]).filter(Boolean);
  const trend = t.count_7d - t.prev_7d;
  openDrawer(
    el("div", { class: "head", style: tc("technique") },
      el("div", { class: "kind" }, "ATT&CK technique · ", t.tactics.join(", ")),
      el("h2", {}, `${t.id} ${t.name}`),
      t.description ? el("div", { class: "dim" }, t.description) : null,
      el("div", { style: { marginTop: "6px", fontSize: "12px" } },
        el("a", { href: `https://attack.mitre.org/techniques/${t.id.replace(".", "/")}/`, target: "_blank", rel: "noopener noreferrer" }, "MITRE ATT&CK ↗"))),
    el("section", {},
      el("div", { class: "kv" },
        el("div", {}, el("div", { class: "k" }, "7 days"), el("div", { class: "v" }, t.count_7d),
          el("div", { class: "dim mono", style: { fontSize: "11px" } }, `${trend > 0 ? "▲" : trend < 0 ? "▼" : "→"} ${Math.abs(trend)} vs prior week`)),
        el("div", {}, el("div", { class: "k" }, "30 days"), el("div", { class: "v" }, t.count_30d)),
        el("div", {}, el("div", { class: "k" }, "Actors"), el("div", { class: "v" }, t.actors.length))),
      el("h4", { style: { marginTop: "12px" } }, "Activity · 30 days"),
      el("div", { class: "spark" }, ...t.activity.map((d) => el("i", { style: { height: `${(d / peak) * 100}%` } })))),
    t.actors.length ? el("section", {}, el("h4", {}, "Actors using it (recent reports)"), el("div", {}, ...t.actors.map((n) => chip(`actor:${n}`)))) : null,
    t.malware.length ? el("section", {}, el("h4", {}, "Malware & tools"), el("div", {}, ...t.malware.map((n) => chip(`malware:${n}`)))) : null,
    el("section", {}, el("h4", {}, `Reports (${arts.length})`), ...reportList(arts)));
}

function openRansomGroup(name) {
  const g = state.rwGroups[name];
  if (!g) return;
  const peak = Math.max(...g.activity, 1);
  const victims = state.rw.victims.filter((v) => v.g === name);
  const arts = g.articles.map((a) => state.arts[a]).filter(Boolean);
  openDrawer(
    el("div", { class: "head", style: { "--tc": "#ff7a6b" } },
      el("div", { class: "kind" }, "Ransomware group · leak site"),
      el("h2", {}, name),
      el("div", { class: "dim", style: { fontSize: "11.5px" } }, "Victims are claimed by the group on its leak site and are unverified."),
      el("div", { style: { marginTop: "6px", fontSize: "12px" } },
        el("a", { href: safeUrl(g.url), target: "_blank", rel: "noopener noreferrer" }, `View on ${state.rw.source} ↗`))),
    el("section", {},
      el("div", { class: "kv" },
        el("div", {}, el("div", { class: "k" }, "7 days"), el("div", { class: "v" }, g.count_7d),
          el("div", { class: "dim mono", style: { fontSize: "11px" } }, trendText(g.count_7d, g.prev_7d))),
        el("div", {}, el("div", { class: "k" }, "30 days"), el("div", { class: "v" }, g.count_30d)),
        el("div", {}, el("div", { class: "k" }, "Last post"), el("div", { class: "v", style: { fontSize: "14px" } }, g.last.slice(0, 10)))),
      el("h4", { style: { marginTop: "12px" } }, "Victims per day · 30 days"),
      el("div", { class: "spark" }, ...g.activity.map((d) => el("i", { style: { height: `${(d / peak) * 100}%` } })))),
    relSection(`rw:${name}`),
    g.entities.length || g.cves.length ? el("section", {}, el("h4", {}, "In the news"),
      el("div", {}, ...g.entities.map(chip), ...g.cves.map((c) => chip(`cve:${c}`)))) : null,
    el("section", {}, el("h4", {}, "Sectors"), ...barRows(g.sectors)),
    el("section", {}, el("h4", {}, "Countries"), ...barRows(g.countries)),
    el("section", {}, el("h4", {}, `Recent victims (${victims.length})`),
      ...(victims.length > 8
        ? listFilter("Filter victims…", victims, (v) => victimRow(v, false), (v) => [v.t, v.w, v.s, v.c, v.x], "table")
        : [el("table", { class: "ents" }, el("tbody", {}, ...victims.map((v) => victimRow(v, false))))])),
    arts.length ? el("section", {}, el("h4", {}, `Reports (${arts.length})`), ...reportList(arts)) : null);
}

function viewRansomware() {
  const rw = state.rw;
  if (!rw) return [el("h2", {}, "Ransomware"), el("div", { class: "dim" }, "Ransomware data appears after the next pipeline run.")];
  const v7 = rw.victims_7d ?? (rw.daily || []).slice(-7).reduce((a, b) => a + b, 0);
  const opts = (label, values) => [el("option", { value: "" }, label), ...values.map((x) => el("option", { value: x }, x))];
  const q = el("input", { placeholder: "Search victim, website, description…", "aria-label": "Search victims" });
  const gSel = el("select", { "aria-label": "Group" }, ...opts("All groups", rw.groups.map((g) => g.name).sort((a, b) => a.localeCompare(b))));
  const sSel = el("select", { "aria-label": "Sector" }, ...opts("All sectors", rw.sectors.map(([s]) => s)));
  const cSel = el("select", { "aria-label": "Country" }, ...opts("All countries", rw.countries.map(([c]) => c)));
  const body = el("tbody");
  const count = el("div", { class: "dim mono", style: { fontSize: "11px", margin: "4px 0 8px" } });
  const draw = () => {
    const term = q.value.toLowerCase();
    const rows = relView(rw.victims, (v) => `v:${v.g}|${v.t}`).filter((v) => (!gSel.value || v.g === gSel.value) && (!sSel.value || v.s === sSel.value)
      && (!cSel.value || v.c === cSel.value) && (!term || `${v.t} ${v.w} ${v.x}`.toLowerCase().includes(term)));
    count.textContent = `${rows.length} victims${rows.length > 300 ? " (showing the latest 300)" : ""}`;
    body.replaceChildren(...rows.slice(0, 300).map((v) => victimRow(v)));
  };
  [q, gSel, sSel, cSel].forEach((x) => x.addEventListener(x === q ? "input" : "change", draw));
  draw();
  const panel = (title, ...kids) => el("article", { class: "panel" }, el("header", {}, el("span", {}, title)), el("div", { class: "body" }, ...kids));
  return [el("h2", {}, "Ransomware victims"),
    el("p", { class: "dim", style: { marginTop: "-6px" } },
      `${rw.victims_total ?? rw.victims.length} victims claimed on leak sites in the last ${rw.days} days (${v7} in the last 7), from ${rw.groups.length} groups. `,
      "Claims are unverified. Data: ", el("a", { href: safeUrl(rw.source_url), target: "_blank", rel: "noopener noreferrer" }, rw.source), "."),
    el("div", { class: "rw-grid" },
      panel("Victims per day · top groups", stackedDaily(rw.groups, rw.days)),
      panel("Most active · 7 days", ...relView(rw.groups, (g) => `rw:${g.name}`).slice(0, 12).map((g) => el("div", { class: "list-row", onclick: () => (location.hash = rwKey(g.name)) },
        el("div", { class: "t" }, g.name, marks(`rw:${g.name}`), el("span", { class: "dim" }, `  ${g.count_7d} / ${g.count_30d}`),
          g.entities.length ? el("span", { class: "badge", style: { marginLeft: "6px" } }, "in news") : null),
        el("div", { class: "s dim mono" }, trendText(g.count_7d, g.prev_7d))))),
      panel("Sectors · 30 days", ...barRows(rw.sectors.slice(0, 12), (s) => { sSel.value = s; draw(); })),
      panel("Countries · 30 days", ...barRows(rw.countries.slice(0, 12), (c) => { cSel.value = c; draw(); }))),
    el("h3", { style: { marginTop: "18px" } }, "Victims"),
    el("div", { class: "toolbar" }, q, gSel, sSel, cSel), count,
    el("table", { class: "ents" }, el("thead", {}, el("tr", {}, ...["Discovered", "Victim", "Group", "Sector", "Country"].map((h) => el("th", {}, h)))), body)];
}

function relevantNew(w) {
  if (profileEmpty(state.profile)) return null;
  const rows = [];
  const push = (key, label, go) => { const v = relOf(key); if (v) rows.push({ v, label, go }); };
  for (const x of [...w.stories_new, ...w.stories_grown]) push(`s:${x.id}`, `Story: ${x.title}`, `#/s/${x.id}`);
  for (const id of w.articles) { const a = state.arts[id]; if (a) push(`a:${id}`, `Report: ${a.title}`, () => openArticle(id)); }
  for (const id of new Set([...w.cves.kev_added, ...w.cves.ransomware, ...w.cves.epss_jumps.map((x) => x.id), ...w.cves.poc_new.map((x) => x.id)]))
    push(`cve:${id}`, `CVE change: ${id}`, `#/e/${encodeURIComponent("cve:" + id)}`);
  if (w.ransomware) for (const v of w.ransomware.victims) push(`v:${v.g}|${v.t}`, `Ransomware victim: ${v.t} (${v.g})`, rwKey(v.g));
  rows.sort((a, b) => (b.v.level === "high") - (a.v.level === "high") || b.v.score - a.v.score);
  return el("section", { class: "new-sec rel-sec" }, el("h3", {}, `Relevant to you (${rows.length})`),
    ...(rows.length ? rows.slice(0, 30).map((r) => el("div", { class: "list-row", onclick: () => (typeof r.go === "function" ? r.go() : (location.hash = r.go)) },
      el("div", { class: "t" }, r.label, el("span", { class: `rel-badge ${r.v.level}`, style: { marginLeft: "6px" } }, r.v.level === "high" ? "RELEVANT" : "RELEVANT?")),
      el("div", { class: "s" }, r.v.reasons.slice(0, 2).join(" · "))))
      : [el("div", { class: "dim" }, "Nothing new matches your profile in this window.")]));
}
function viewNew() {
  const ch = state.changes;
  if (!ch || (!ch.windows["1d"] && !ch.windows["7d"])) {
    return [el("h2", {}, "What's new"), el("div", { class: "dim" },
      "Changes appear once there is a previous day's run to compare with. Each run saves a daily snapshot.")];
  }
  const sel = el("select", { "aria-label": "Compare with" },
    el("option", { value: "1d" }, "Since yesterday"), el("option", { value: "7d" }, "Last 7 days"));
  const params = new URLSearchParams((location.hash.split("?")[1]) || "");
  if (params.get("w") === "7d") sel.value = "7d";
  const out = el("div", {});
  const section = (title, items, render) => items && items.length
    ? el("section", { class: "new-sec" }, el("h3", {}, `${title} (${items.length})`), ...render(items)) : null;
  const cveLink = (id) => el("a", { href: `#/e/${encodeURIComponent("cve:" + id)}` }, id);
  const draw = () => {
    const w = ch.windows[sel.value];
    if (!w) { out.replaceChildren(el("div", { class: "dim" }, "No baseline for this window yet.")); return; }
    const base = new Date(w.baseline_at);
    const stat = (k, v) => el("div", {}, el("div", { class: "k" }, k), el("div", { class: "v" }, v));
    const rwNew = w.ransomware ? w.ransomware.victims_new : "–";
    const cveChanges = w.cves.kev_added.length + w.cves.ransomware.length + w.cves.epss_jumps.length + w.cves.poc_new.length;
    const ents = (type) => w.entities_new.filter((e) => e.type === type);
    out.replaceChildren(...[
      el("div", { class: "dim mono", style: { fontSize: "11px", marginBottom: "10px" } },
        `Compared with the run at ${base.toISOString().slice(0, 16).replace("T", " ")} UTC (${Math.round(w.hours)} hours earlier).`),
      el("div", { class: "kv new-kv" }, stat("New reports", w.articles_new), stat("New stories", w.stories_new.length),
        stat("New entities", w.entities_new.length), stat("CVE changes", cveChanges), stat("Ransomware victims", rwNew)),
      relevantNew(w),
      (() => {
        const keys = new Set(w.advisories_new || []);
        const items = state.adv.filter((a) => keys.has(a.key));
        if (!items.length) return null;
        const rows = advRows(items.sort((x, y) => ((SEV_RANK[advSeverity(y)] || 0) - (SEV_RANK[advSeverity(x)] || 0)) || y.published.localeCompare(x.published)));
        return el("section", { class: "new-sec" }, el("h3", {}, `New vendor advisories (${items.length})`), ...rows.slice(0, 30).map(advRowEl));
      })(),
      section("New stories", w.stories_new, (xs) => xs.map((x) => el("div", { class: "list-row", onclick: () => (location.hash = `#/s/${x.id}`) },
        el("div", { class: "t" }, x.title), el("div", { class: "s" }, x.sources.join(", "))))),
      section("Stories with new sources", w.stories_grown, (xs) => xs.map((x) => el("div", { class: "list-row", onclick: () => (location.hash = `#/s/${x.id}`) },
        el("div", { class: "t" }, x.title), el("div", { class: "s" }, `+ ${x.new_sources.join(", ")}`)))),
      section("New actors", ents("actor"), (xs) => [el("div", {}, ...xs.map((e) => chip(e.key)))]),
      section("New malware & tools", ents("malware"), (xs) => [el("div", {}, ...xs.map((e) => chip(e.key)))]),
      section("CVEs in the news for the first time", ents("cve"), (xs) => [el("div", {}, ...xs.map((e) => chip(e.key)))]),
      section("Added to CISA KEV", w.cves.kev_added, (xs) => [el("div", { class: "mono" }, ...xs.flatMap((id) => [cveLink(id), " "]))]),
      section("Newly flagged as used by ransomware", w.cves.ransomware, (xs) => [el("div", { class: "mono" }, ...xs.flatMap((id) => [cveLink(id), " "]))]),
      section("EPSS jumps", w.cves.epss_jumps, (xs) => xs.map((x) => el("div", { class: "list-row mono" },
        cveLink(x.id), ` ${pct(x.from)} → ${pct(x.to)}`))),
      section("First public exploit or PoC", w.cves.poc_new, (xs) => xs.map((x) => el("div", { class: "list-row mono" },
        cveLink(x.id), ` ${x.count} exploit/PoC repo(s)`))),
      section("Actors using techniques not seen for them before", w.actor_techniques, (xs) => xs.map((x) => el("div", { class: "list-row" },
        el("div", { class: "t" }, el("a", { href: `#/e/${encodeURIComponent("actor:" + x.name)}` }, x.name)),
        el("div", {}, ...x.techniques.map((t) => el("a", { class: "chip", style: tc("technique"), href: `#/e/${encodeURIComponent("technique:" + t.id)}` }, `${t.id} ${t.name}`)))))),
      w.ransomware && w.ransomware.victims_new ? el("section", { class: "new-sec" },
        el("h3", {}, `Ransomware: ${w.ransomware.victims_new} new victims claimed`),
        w.ransomware.surges.length ? el("div", { class: "warn" }, "Surging: ",
          ...w.ransomware.surges.flatMap((g, i) => [i ? ", " : "", el("a", { href: rwKey(g.name) }, g.name), ` ${g.new} new (about ${g.expected} expected)`])) : null,
        w.ransomware.groups_new.length ? el("div", { class: "dim", style: { margin: "6px 0" } }, "Groups not seen before: ",
          ...w.ransomware.groups_new.flatMap((g, i) => [i ? ", " : "", el("a", { href: rwKey(g) }, g)])) : null,
        ...barRows(w.ransomware.by_group, (g) => (location.hash = rwKey(g))),
        el("table", { class: "ents", style: { marginTop: "10px" } }, el("tbody", {}, ...w.ransomware.victims.slice(0, 25).map((v) => victimRow(v))))) : null,
      section("New reports", w.articles.map((id) => state.arts[id]).filter(Boolean), (xs) => xs.map(articleRow)),
    ].filter(Boolean));
  };
  sel.addEventListener("change", draw);
  draw();
  return [el("h2", {}, "What's new"), el("div", { class: "toolbar" }, sel), out];
}

// ---------- vendor advisories ----------
// Cisco and Chrome titles are shown (their terms allow it). For Microsoft, Fortinet, Palo Alto
// and Ivanti only facts are kept, so these labels are composed here from those facts.
const SEV_RANK = { critical: 4, high: 3, medium: 2, low: 1, informational: 0 };
function advLabel(a) {
  if (a.title) return a.title;
  const bits = [a.product, a.impact].filter(Boolean);
  const n = a.cves.length;
  return [a.id !== a.cves[0] ? a.id : null, bits.join(" · ") || null,
    n > 1 || a.id !== a.cves[0] ? `${n} CVE${n === 1 ? "" : "s"}` : a.cves[0]].filter(Boolean).join(" · ") || a.id;
}
function advSeverity(a) {
  if (a.severity) return a.severity;
  const sevs = a.cves.map((c) => (state.cves[c] && state.cves[c].cvss && state.cves[c].cvss.severity || "").toLowerCase()).filter(Boolean);
  return sevs.sort((x, y) => (SEV_RANK[y] || 0) - (SEV_RANK[x] || 0))[0] || null;
}
// Microsoft's monthly release has hundreds of CVEs: show it as one row per release day.
function advRows(items) {
  const rows = [], ms = new Map();
  for (const a of items) {
    if (a.vendor !== "Microsoft") { rows.push({ kind: "one", a, when: a.published }); continue; }
    const day = a.published.slice(0, 10);
    if (!ms.has(day)) { const g = { kind: "ms", day, items: [], when: a.published }; ms.set(day, g); rows.push(g); }
    ms.get(day).items.push(a);
  }
  return rows;
}
function advRowEl(r) {
  if (r.kind === "ms") {
    const rce = r.items.filter((a) => a.impact === "Remote code execution").length;
    const rel = r.items.find((a) => relOf(a.key));
    return el("a", { class: "list-row adv-row", href: "https://msrc.microsoft.com/update-guide/", target: "_blank", rel: "noopener noreferrer",
      title: "Microsoft Security Update Guide (opens Microsoft's site)" },
      el("div", { class: "t" }, el("span", { class: "adv-vendor" }, "Microsoft"),
        ` ${r.items.length} CVE${r.items.length === 1 ? "" : "s"} released`, rce ? el("span", { class: "dim" }, ` · ${rce} remote code execution`) : null,
        rel ? relBadge(rel.key) : null),
      el("div", { class: "s" }, `${fmtDate(r.when)} · details on Microsoft's site ↗`));
  }
  const a = r.a, sev = advSeverity(a);
  return el("a", { class: "list-row adv-row", href: a.url, target: "_blank", rel: "noopener noreferrer", title: `${a.vendor} advisory (opens the vendor's site)` },
    el("div", { class: "t" }, sev ? el("span", { class: `sev ${sev === "informational" ? "low" : sev}` }, sev) : null,
      el("span", { class: "adv-vendor" }, a.vendor), " ", advLabel(a), ...marks(a.key)),
    el("div", { class: "s" }, `${fmtDate(a.published)}${a.cves.length ? " · " + a.cves.slice(0, 3).join(", ") + (a.cves.length > 3 ? ` +${a.cves.length - 3}` : "") : ""} ↗`));
}
function advSection(cveId) {
  const list = state.advByCve[cveId] || [];
  if (!list.length) return null;
  return el("section", {}, el("h4", {}, `Vendor advisories (${list.length})`),
    ...list.map((a) => el("a", { class: "list-row", href: a.url, target: "_blank", rel: "noopener noreferrer", style: { display: "block" } },
      el("div", { class: "t" }, el("span", { class: "adv-vendor" }, a.vendor), " ", advLabel(a)),
      el("div", { class: "s" }, `Published ${fmtDate(a.published)} · open the vendor's advisory ↗`))));
}

// ---------- indicators ----------
const iocHref = (i) => `#/e/${encodeURIComponent(`ioc:${i.kind}:${i.value}`)}`;
function confBadge(i) {
  if (i.confidence == null) return null;
  const cls = i.shared ? "shared" : i.expired ? "expired" : i.confidence >= 75 ? "high" : i.confidence >= 60 ? "ok" : "low";
  return el("span", { class: `conf ${cls}`, title: (i.confidence_why || []).join("\n") },
    i.shared ? "SHARED" : i.expired ? "EXPIRED" : `${i.confidence}`);
}
const CONFIRM_LABEL = { threatfox: "ThreatFox", urlhaus: "URLhaus", bazaar: "MalwareBazaar", otx: "OTX", vendor: "Vendor repo" };
function confirmChips(i) {
  return Object.entries(i.confirm || {}).filter(([, v]) => v).map(([k, v]) =>
    el("a", { class: "chip", style: { "--tc": "#7dffb3" }, href: safeUrl(v.url || "#"), target: "_blank", rel: "noopener noreferrer",
      title: k === "threatfox" ? `ThreatFox confidence ${v.confidence ?? "?"}${v.malware ? " · " + v.malware : ""}`
        : k === "otx" ? `${v.pulses} OTX pulse(s)` : k === "bazaar" ? (v.signature || "") : (v.threat || "") },
      `✓ ${CONFIRM_LABEL[k]}${k === "otx" ? " " + v.pulses : ""}`));
}
function openIoc(key) {
  const i = state.iocByKey[key];
  if (!i) return;
  const arts = i.articles.map((a) => state.arts[a]).filter(Boolean);
  openDrawer(
    el("div", { class: "head", style: { "--tc": "#7dffb3" } },
      el("div", { class: "kind" }, `Indicator · ${i.subtype} · ${i.role_label || "role unknown"}`),
      el("h2", { class: "mono", style: { wordBreak: "break-all" } }, i.display, " ", confBadge(i)),
      el("div", { class: "btnrow", style: { marginTop: "6px" } }, copyBtn(i.value, "Copy (refanged)"), copyBtn(i.display, "Copy (defanged)")),
      el("div", { class: "dim mono", style: { fontSize: "11px", marginTop: "4px" } },
        `First reported ${fmtDate(i.first_seen)} · last ${fmtDate(i.last_seen)} · expires ${i.expires || "–"}`)),
    relSection(`ioc:${key}`),
    el("section", {}, el("h4", {}, `Confidence ${i.confidence ?? "–"} / 100`),
      ...(i.confidence_why || []).map((w) => el("div", { class: "rel-reason" }, w)),
      i.shared ? el("div", { class: "warn" }, `Shared infrastructure (${i.shared}): kept out of the watchlist and exports.`) : null,
      i.expired ? el("div", { class: "warn" }, "Expired: not reported recently enough to hunt on.") : null,
      i.watchlist ? el("div", { class: "dim", style: { marginTop: "6px" } }, "✓ In the watchlist CSV, STIX bundle and live-feed KQL.") : null),
    el("section", {}, el("h4", {}, "Confirmed by"),
      ...(Object.keys(i.confirm || {}).length ? [el("div", {}, ...confirmChips(i))]
        : [el("div", { class: "dim" }, "No outside source has this indicator yet (or it hasn't been checked).")]),
      i.verdict ? el("div", { class: "dim", style: { marginTop: "6px" } }, `Claude check: ${i.verdict.verdict.replace("_", " ")}. ${i.verdict.reason || ""}`) : null),
    (i.actors.length || i.malware.length) ? el("section", {}, el("h4", {}, "Linked to"),
      el("div", {}, ...i.actors.map((n) => chip(`actor:${n}`)), ...i.malware.map((n) => chip(`malware:${n}`)))) : null,
    !i.shared && !i.expired ? sentinelSection(`Indicator ${i.display}`, { iocs: [i] }, `ioc-${i.kind}`) : null,
    el("section", {}, el("h4", {}, `Reported in (${arts.length})`), ...reportList(arts)));
}
function viewIocs() {
  const all = state.iocs;
  if (!all.length) return [el("h2", {}, "Indicators"), el("div", { class: "dim" }, "Indicators appear after the next pipeline run.")];
  const params = new URLSearchParams((location.hash.split("?")[1]) || "");
  const q = el("input", { placeholder: "Search indicator, actor, malware…", "aria-label": "Search indicators" });
  const kind = el("select", { "aria-label": "Type" }, el("option", { value: "" }, "All types"),
    ...["ip", "domain", "url", "hash", "email"].filter((k) => all.some((i) => i.kind === k)).map((k) => el("option", { value: k }, k.toUpperCase())));
  const roles = [...new Set(all.map((i) => i.role_label).filter(Boolean))].sort();
  const role = el("select", { "aria-label": "Role" }, el("option", { value: "" }, "Any role"), ...roles.map((r) => el("option", { value: r }, r)));
  const minC = el("select", { "aria-label": "Minimum confidence" }, el("option", { value: "0" }, "Any confidence"),
    el("option", { value: "40" }, "40+"), el("option", { value: "60" }, "60+ (watchlist level)"), el("option", { value: "75" }, "75+"));
  const show = el("select", { "aria-label": "Show" }, el("option", { value: "watch" }, "Watchlist-ready only"),
    el("option", { value: "active" }, "All active (not expired or shared)"), el("option", { value: "all" }, "Everything"),
    el("option", { value: "confirmed" }, "Confirmed by an outside source"));
  show.value = params.get("show") || "active";
  const body = el("tbody");
  const count = el("div", { class: "dim mono", style: { fontSize: "11px", margin: "4px 0 8px" } });
  let visible = [];
  const draw = () => {
    visible = relView(all, (i) => `ioc:${i.kind}:${i.value}`).filter((i) =>
      (!kind.value || i.kind === kind.value) && (!role.value || i.role_label === role.value) && (i.confidence ?? 0) >= Number(minC.value)
      && (show.value === "all" || (show.value === "watch" ? i.watchlist : show.value === "confirmed" ? Object.keys(i.confirm || {}).length : !i.shared && !i.expired))
      && matchesAll(q.value, i.value, i.display, i.actors, i.malware, i.role_label, i.sources));
    count.textContent = `${visible.length} of ${all.length} indicators`;
    body.replaceChildren(...visible.slice(0, 400).map((i) => el("tr", { onclick: () => (location.hash = iocHref(i)) },
      el("td", { class: "mono", style: { wordBreak: "break-all" } }, i.display, ...marks(`ioc:${i.kind}:${i.value}`)),
      el("td", { class: "dim" }, i.subtype),
      el("td", {}, confBadge(i)),
      el("td", { class: "dim" }, i.role_label || "–"),
      el("td", {}, ...(i.actors.length || i.malware.length ? [...i.actors, ...i.malware].slice(0, 3).map((n) => el("span", { class: "chip", style: { "--tc": "#c9b8ff" } }, n)) : ["–"])),
      el("td", {}, ...confirmChips(i).map((c) => { c.textContent = "✓"; c.title = c.title || "confirmed"; return c; }), ` ${i.sources.length}`),
      el("td", { class: "dim", title: new Date(i.last_seen).toUTCString() }, fmtDate(i.last_seen)),
      el("td", { class: "dim" }, i.expires || "–"))));
  };
  [kind, role, minC, show].forEach((x) => x.addEventListener("change", draw));
  q.addEventListener("input", draw);
  draw();
  const huntBtn = el("button", { class: "btn ghost", type: "button" }, "Copy hunt KQL (shown)");
  huntBtn.addEventListener("click", () => copyText(bundleKql("Indicators (filtered)", { iocs: visible.filter((i) => !i.shared && !i.expired).slice(0, 500) }), huntBtn));
  const listBtn = el("button", { class: "btn ghost", type: "button" }, "Copy values (shown)");
  listBtn.addEventListener("click", () => copyText(visible.map((i) => i.value).join("\n"), listBtn));
  const liveBtn = el("button", { class: "btn ghost", type: "button" }, "Copy live-feed KQL");
  liveBtn.addEventListener("click", () => copyText(externaldataKql(), liveBtn));
  return [el("h2", {}, "Indicators"),
    el("p", { class: "dim", style: { marginTop: "-6px" } },
      "Indicators from public reporting, scored 0–100 (hover a score for the reasons). Outside sources only confirm indicators we already found; their own lists aren't republished. ",
      "Watchlist-ready = confidence 60+, not expired, not shared infrastructure (cloud ranges, popular domains, sinkholes)."),
    el("div", { class: "toolbar" }, q, show, kind, role, minC), count,
    el("div", { class: "btnrow" }, huntBtn, listBtn, liveBtn,
      el("button", { class: "btn ghost", type: "button", onclick: () => download("ThreatIntelKit_IOCs_filtered.csv", iocCsv(visible)) }, "Download CSV (shown)")),
    el("table", { class: "ents" }, el("thead", {}, el("tr", {}, ...["Indicator", "Type", "Confidence", "Role", "Linked to", "Confirmed · sources", "Last reported", "Expires"].map((h) => el("th", {}, h)))), body)];
}

// ---------- board briefing (plain English, for leadership) ----------
// Verdict first, then what it is, whether it affects us, and what to ask for. Claude writes
// the wording; the urgency comes from fixed rules in brief.py. Profile matching stays in this browser.
const URGENCY = {
  today: { n: 3, label: "Act today", when: "Ask for this today", why: "Attacks are confirmed and recent." },
  week: { n: 2, label: "Check this week", when: "Ask for this within a week", why: "A real risk, but with a little more time." },
  watch: { n: 1, label: "Keep watching", when: "Ask for", why: "Worth knowing about. Nothing to do yet." },
  none: { n: 0, label: "No action needed", when: "Ask for", why: "Reported, but low impact." },
};
const FACTS = [["attacks", "Attackers are already using it"], ["cisa", "Confirmed by the US cyber agency"],
  ["ransomware", "Used in ransomware attacks"], ["code", "Attack code is public"]];
function boardItems(b) {
  const best = (it) => [`s:${it.story_id}`, ...(it.cves || []).map((c) => `cve:${c}`)].map(relOf).filter(Boolean)
    .sort((x, y) => (y.level === "high") - (x.level === "high"))[0];
  return b.items.map((it) => ({ ...it, u: URGENCY[it.urgency] || URGENCY.watch, rel: best(it),
    ask_for: String(it.ask_for || "").replace(/^ask for (.)/i, (_, c) => c.toUpperCase()) }))
    .sort((x, y) => y.u.n - x.u.n || !!y.rel - !!x.rel);
}
function boardVerdict(items) {
  const top = items[0] ? items[0].u : URGENCY.none;
  const n = items.filter((i) => i.u === top).length;
  const things = `${n} thing${n === 1 ? "" : "s"}`;
  return { top, text: top.n === 3 ? `${things} to check today` : top.n === 2 ? `${things} to check this week` : "Nothing urgent today" };
}
function boardText(b, items) {
  const L = [`BOARD BRIEFING · ${new Date(b.generated_at).toUTCString().slice(0, 16)}`, boardVerdict(items).text, "", b.plain_headline, b.plain_overview];
  items.forEach((it, i) => L.push("", `${i + 1}. ${it.u.label.toUpperCase()}: ${it.plain_title}`, it.plain_summary,
    `Why it matters: ${it.plain_impact}`, `Are we affected? Ask ${it.ask_who}: "${it.ask_question}"`, `${it.u.when}: ${it.ask_for}`));
  L.push("", `From public reporting, written with AI help. Check before acting. ${location.href.split("#")[0]}#/brief`);
  return L.join("\n");
}
function viewBoard() {
  const b = state.data.briefing;
  const tech = el("a", { class: "btn ghost", href: "#/technical" }, "Technical briefing");
  if (!b || !b.plain_headline) {
    return [el("h2", {}, "Board briefing"),
      el("p", {}, b ? "The plain-English briefing will appear after the next update." : "The briefing is written by Claude, which isn't set up on this copy yet."), tech];
  }
  const items = boardItems(b), v = boardVerdict(items);
  const copy = el("button", { class: "btn ghost", type: "button" }, "Copy as text");
  copy.addEventListener("click", () => copyText(boardText(b, items), copy));
  const cell = (title, ...kids) => el("div", {}, el("h4", {}, title), ...kids);
  return [
    el("div", { class: "btnrow no-print" },
      el("button", { class: "btn", type: "button", onclick: () => window.print() }, "Print / save as PDF"), copy, tech),
    el("article", { class: "brief board" },
      el("header", {}, el("div", { class: "brief-kicker" }, "Board briefing"),
        el("div", { class: "bd-date" }, new Date(b.generated_at).toUTCString().slice(0, 16)),
        el("div", { class: `bd-verdict u${v.top.n}` }, v.text),
        el("p", { class: "bd-lead" }, b.plain_headline), el("p", {}, b.plain_overview)),
      ...items.map((it) => el("section", { class: `bd-card u${it.u.n}` },
        el("div", { class: "bd-top" },
          el("span", { class: "bd-meter", "aria-hidden": "true" }, ...[0, 1, 2, 3].map((i) => el("i", { class: i <= it.u.n ? "on" : "" }))),
          el("b", { class: "bd-level" }, it.u.label),
          it.rel ? el("span", { class: "bd-us", title: it.rel.reasons.join("\n") }, it.rel.level === "high" ? "Likely affects us" : "May affect us") : null),
        el("h3", {}, it.plain_title),
        el("p", { class: "bd-sum" }, it.plain_summary),
        el("div", { class: "bd-grid" },
          cell("Why it matters", el("p", {}, it.plain_impact)),
          cell("Are we affected?", el("p", {}, `Ask ${it.ask_who}: `, el("b", {}, `“${it.ask_question}”`))),
          cell(it.u.when, el("p", {}, it.ask_for))),
        FACTS.some(([k]) => (it.facts || {})[k])
          ? el("ul", { class: "bd-facts" }, ...FACTS.filter(([k]) => it.facts[k]).map(([, t]) => el("li", {}, t))) : null,
        el("details", { class: "no-print" }, el("summary", {}, "Technical detail"),
          el("p", {}, el("b", {}, it.title)), el("p", {}, it.detail), el("p", { class: "brief-act" }, `Action: ${it.action}`),
          state.stories[it.story_id] ? el("a", { href: `#/s/${it.story_id}` }, "Sources") : null))),
      el("section", { class: "bd-key" }, el("h4", {}, "How urgency is decided"),
        el("ul", {}, ...Object.values(URGENCY).map((u) => el("li", {}, el("b", {}, u.label), `: ${u.why}`)))),
      el("footer", {}, "This page helps you ask the right questions. It can't tell you that you're safe. Built from public reporting and written with AI help, so check before acting.")),
  ];
}

// ---------- technical briefing (print view) ----------
// A one-page summary to print or save as PDF for security teams. Everything is drawn
// from data already on the page; the profile section stays in this browser.
function briefModel() {
  const d = state.data, f = freshness(), b = d.briefing;
  const w1 = state.changes && state.changes.windows && state.changes.windows["1d"];
  const stories = [...d.stories].sort((x, y) => (SEV_ORDER[y.severity] || 0) - (SEV_ORDER[x.severity] || 0) || y.score - x.score).slice(0, 5);
  const kev = state.cveList.filter((c) => c.kev).sort((x, y) => (y.kev.added || "").localeCompare(x.kev.added || "")).slice(0, 8);
  let rw = null;
  if (state.rw && state.rw.daily) {
    const dly = state.rw.daily;
    rw = { now7: dly.slice(-7).reduce((a, x) => a + x, 0), prev7: dly.slice(-14, -7).reduce((a, x) => a + x, 0),
      groups: state.rw.groups.slice(0, 5), sectors: (state.rw.sectors || []).filter(([n]) => n !== "Unknown").slice(0, 5) };
  }
  const actors = state.actorList.slice(0, 6);
  const relevant = profileEmpty(state.profile) ? null : [...state.rel.entries()]
    .filter(([k, v]) => v.level === "high" && (k.startsWith("s:") || k.startsWith("cve:") || k.startsWith("a:")))
    .slice(0, 8).map(([k, v]) => ({ k, v, label: k.startsWith("s:") ? (state.stories[k.slice(2)] || {}).title
      : k.startsWith("a:") ? (state.arts[k.slice(2)] || {}).title : k.slice(4) })).filter((x) => x.label);
  return { d, f, b, w1, stories, kev, rw, actors, relevant };
}
function briefText(m) {
  const L = [];
  const date = new Date(m.d.generated_at).toUTCString().slice(0, 16);
  L.push(`TECHNICAL BRIEFING · ${date}`, `Data as of ${new Date(m.d.generated_at).toUTCString()} (${m.f.label.toLowerCase()}).`, "");
  L.push("AT A GLANCE",
    `- Exploited vulnerabilities added to CISA KEV (7 days): ${m.d.stats.kev_7d}${m.w1 ? ` (+${m.w1.cves.kev_added.length} since yesterday)` : ""}`,
    m.rw ? `- Ransomware victims claimed (7 days): ${m.rw.now7} (previous 7 days: ${m.rw.prev7})` : "",
    `- Active threat actors (7 days): ${m.d.stats.actors_7d} · correlated stories: ${m.d.stats.stories}`, "");
  if (m.b) {
    L.push("SUMMARY", m.b.headline, m.b.overview, "");
    m.b.items.forEach((it, i) => L.push(`${i + 1}. ${it.title}`, `   ${it.detail}`, `   Action: ${it.action}`));
    L.push("");
  }
  L.push("TOP STORIES", ...m.stories.map((s) => `- [${s.severity.toUpperCase()}] ${s.title} (${s.sources.length} sources)`), "");
  L.push("RECENTLY EXPLOITED VULNERABILITIES", ...m.kev.map((c) => `- ${c.id} · ${c.kev.vendor} ${c.kev.product} · added ${c.kev.added}${c.kev.ransomware ? " · used by ransomware" : ""}`), "");
  if (m.rw) L.push("RANSOMWARE", `- Most active: ${m.rw.groups.map((g) => `${g.name} (${g.count_7d})`).join(", ")}`,
    `- Most hit sectors (30 days): ${m.rw.sectors.map(([n, c]) => `${n} (${c})`).join(", ")}`, "");
  if (m.relevant && m.relevant.length) L.push("RELEVANT TO US", ...m.relevant.map((r) => `- ${r.label}: ${r.v.reasons[0]}`), "");
  L.push(`Source: Threat Intel Kit (${location.href.split("#")[0]}), built from public reporting. AI-assisted; verify before acting.`);
  return L.filter((x) => x !== "").join("\n").replace(/\n(?=[A-Z ]{6,}\n)/g, "\n\n");
}
function viewBrief() {
  const m = briefModel();
  const sec = (title, ...kids) => el("section", { class: "brief-sec" }, el("h3", {}, title), ...kids);
  const date = new Date(m.d.generated_at).toUTCString().slice(0, 16);
  const copy = el("button", { class: "btn ghost", type: "button" }, "Copy as text");
  copy.addEventListener("click", () => copyText(briefText(m), copy));
  return [
    el("div", { class: "btnrow no-print" },
      el("button", { class: "btn", type: "button", onclick: () => window.print() }, "Print / save as PDF"), copy,
      el("span", { class: "dim", style: { fontSize: "12px" } }, "Prints in a light, one-page layout.")),
    el("article", { class: "brief" },
      el("header", {}, el("div", { class: "brief-kicker" }, "Technical briefing"), el("h2", {}, date),
        el("div", { class: `brief-fresh ${m.f.cls}` }, `Data as of ${new Date(m.d.generated_at).toUTCString()} · ${m.f.label}`)),
      el("div", { class: "brief-kpis" },
        el("div", {}, el("b", {}, `${m.d.stats.kev_7d}`), el("span", {}, "exploited vulnerabilities added to CISA KEV, 7 days"),
          m.w1 ? el("small", {}, `+${m.w1.cves.kev_added.length} since yesterday`) : null),
        m.rw ? el("div", {}, el("b", {}, `${m.rw.now7}`), el("span", {}, "ransomware victims claimed, 7 days"),
          el("small", {}, `${m.rw.now7 >= m.rw.prev7 ? "▲" : "▼"} ${Math.abs(m.rw.now7 - m.rw.prev7)} vs previous 7 days`)) : null,
        el("div", {}, el("b", {}, `${m.d.stats.actors_7d}`), el("span", {}, "active threat actors, 7 days")),
        el("div", {}, el("b", {}, `${m.d.stats.stories}`), el("span", {}, "multi-source stories"))),
      m.b ? sec("Summary", el("p", { class: "brief-head" }, m.b.headline), el("p", {}, m.b.overview),
        el("ol", {}, ...m.b.items.map((it) => el("li", {}, el("b", {}, it.title), el("div", {}, it.detail), el("div", { class: "brief-act" }, `Action: ${it.action}`))))) : null,
      sec("Top stories", el("ul", {}, ...m.stories.map((st) => el("li", {}, el("span", { class: `brief-sev ${st.severity}` }, st.severity), " ",
        el("a", { href: `#/s/${st.id}` }, st.title), el("span", { class: "dim" }, ` · ${st.sources.length} sources`))))),
      sec("Recently exploited vulnerabilities", el("table", { class: "brief-table" },
        el("thead", {}, el("tr", {}, ...["CVE", "Product", "Added to KEV", "EPSS", "Ransomware"].map((x) => el("th", {}, x)))),
        el("tbody", {}, ...m.kev.map((c) => el("tr", {}, el("td", {}, c.id), el("td", {}, `${c.kev.vendor} ${c.kev.product}`),
          el("td", {}, c.kev.added || ""), el("td", {}, pct(c.epss)), el("td", {}, c.kev.ransomware ? "Yes" : "")))))),
      m.rw ? sec("Ransomware", el("p", {}, `Most active groups: ${m.rw.groups.map((g) => `${g.name} (${g.count_7d})`).join(", ")}.`),
        el("p", {}, `Most hit sectors in 30 days: ${m.rw.sectors.map(([n, c]) => `${n} (${c})`).join(", ")}.`)) : null,
      m.actors.length ? sec("Most active threat actors", el("p", {}, m.actors.map((a) => `${a.name}${a.attributed_country ? ` (${a.attributed_country})` : ""}`).join(", ") + ".")) : null,
      m.relevant && m.relevant.length ? sec("Relevant to us", el("ul", {}, ...m.relevant.map((r) => el("li", {}, el("b", {}, r.label), el("span", { class: "dim" }, ` · ${r.v.reasons[0]}`))))) : null,
      el("footer", {}, `Threat Intel Kit · ${location.href.split("#")[0]} · built from public reporting; AI-assisted, verify before acting. TLP:CLEAR.`)),
  ];
}

function viewTechniques() {
  const tv = state.techView;
  if (!tv) return [el("h2", {}, "ATT&CK heatmap"), el("div", { class: "dim" }, "Technique data appears after the next pipeline run.")];
  const params = new URLSearchParams((location.hash.split("?")[1]) || "");
  const windowSel = el("select", { "aria-label": "Time window" }, el("option", { value: "30" }, "Last 30 days"), el("option", { value: "7" }, "Last 7 days"));
  const subs = el("select", { "aria-label": "Sub-techniques" }, el("option", { value: "roll" }, "Roll up sub-techniques"), el("option", { value: "show" }, "Show sub-techniques"));
  const actorSel = el("select", { "aria-label": "Actor overlay" }, el("option", { value: "" }, "No actor overlay"),
    ...state.actorList.filter((a) => a.techniques_seen.length || a.techniques_documented.length)
      .map((a) => el("option", { value: a.name }, a.name)));
  if (params.get("actor")) actorSel.value = params.get("actor");
  const matrix = el("div", { class: "matrix" });
  const legend = el("div", { class: "dim mono", style: { fontSize: "11px", margin: "6px 0 10px" } });

  const draw = () => {
    const days = Number(windowSel.value);
    const roll = subs.value === "roll";
    const actor = state.actors[actorSel.value];
    const seenByActor = new Set(actor ? actor.techniques_seen.map((t) => (roll ? t.id.split(".")[0] : t.id)) : []);
    const docNames = new Map(actor ? actor.techniques_documented.map((t) => [t.id, t.name]) : []);
    const docByActor = new Set(actor ? actor.techniques_documented.map((t) => (roll ? t.id.split(".")[0] : t.id)) : []);
    // aggregate per (possibly rolled-up) technique id
    const agg = new Map();
    for (const t of tv.techniques) {
      const id = roll ? t.id.split(".")[0] : t.id;
      const n = days === 7 ? t.count_7d : t.count_30d;
      const cur = agg.get(id) || { id, n: 0, prev: 0, now7: 0, tactics: new Set(), src: t };
      cur.n += n; cur.now7 += t.count_7d; cur.prev += t.prev_7d;
      t.tactics.forEach((x) => cur.tactics.add(x));
      if (id === t.id) cur.src = t;
      agg.set(id, cur);
    }
    if (actor) {  // documented-but-not-seen techniques as ghost cells
      for (const id of docByActor) {
        if (!agg.has(id)) {
          const meta = state.techs[id];
          agg.set(id, { id, n: 0, prev: 0, now7: 0, tactics: new Set(meta ? meta.tactics : []), src: meta, ghost: true });
        }
      }
    }
    const cells = [...agg.values()].filter((c) => c.n > 0 || (actor && docByActor.has(c.id)));
    const max = Math.max(...cells.map((c) => c.n), 1);
    matrix.replaceChildren(...tv.tactics.map((tac) => {
      const col = cells.filter((c) => c.tactics.has(tac.shortname)).sort((a, b) => b.n - a.n);
      return el("div", { class: "mcol" },
        el("div", { class: "mhead" }, TACTIC_LABEL(tac), el("span", { class: "dim" }, ` ${col.filter((c) => c.n).length}`)),
        ...col.map((c) => {
          const name = (state.techs[c.id] || c.src || {}).name || docNames.get(c.id) || c.id;
          const delta = c.now7 - c.prev;
          const cls = ["mcell"];
          if (actor && seenByActor.has(c.id)) cls.push("seen");
          else if (actor && docByActor.has(c.id)) cls.push("doc");
          if (actor && !seenByActor.has(c.id) && !docByActor.has(c.id)) cls.push("dimmed");
          const cell = el("div", { class: cls.join(" "), style: { background: heatColor(c.n, max) }, role: "button", tabindex: "0",
            title: `${c.id} ${name}: ${c.n} report(s) in ${days} days; last 7d ${c.now7} vs previous 7d ${c.prev}` },
            el("div", { class: "mid mono" }, c.id, c.n ? el("b", {}, ` ${c.n}`) : null,
              delta > 0 ? el("span", { class: "up" }, " ▲") : delta < 0 ? el("span", { class: "down" }, " ▼") : null),
            el("div", { class: "mname" }, name));
          const open = () => { if (state.techs[c.id]) location.hash = `#/e/${encodeURIComponent("technique:" + c.id)}`; else window.open(`https://attack.mitre.org/techniques/${c.id.replace(".", "/")}/`, "_blank", "noopener"); };
          cell.addEventListener("click", open);
          cell.addEventListener("keydown", (e) => { if (e.key === "Enter") open(); });
          return cell;
        }));
    }));
    legend.textContent = actor
      ? `Overlay: ${actor.name}. Pink outline = seen in recent reports; dashed = documented by MITRE only; ▲/▼ = 7-day trend.`
      : `Colour = number of reports in the last ${days} days; ▲/▼ = last 7 days vs the previous 7.`;
  };
  [windowSel, subs, actorSel].forEach((x) => x.addEventListener("change", draw));
  draw();
  const dl = el("a", { class: "btn", href: "exports/attack-navigator-layer.json", download: "threat-intel-kit-navigator-layer.json" }, "Download Navigator layer (30d)");
  return [el("h2", {}, "ATT&CK heatmap"),
    el("div", { class: "toolbar" }, windowSel, subs, actorSel, dl), legend, el("div", { class: "matrix-wrap" }, matrix)];
}

function viewActors() {
  const grid = el("div", { class: "actor-grid" });
  const q = el("input", { placeholder: "Search actors, aliases, sectors…", "aria-label": "Search actors" });
  const countries = [...new Set(state.actorList.map((a) => a.attributed_country).filter(Boolean))].sort();
  const motives = [...new Set(state.actorList.map((a) => a.motivation).filter(Boolean))].sort();
  const country = el("select", { "aria-label": "Attributed country" }, el("option", { value: "" }, "Any country"),
    ...countries.map((c) => el("option", { value: c }, c)));
  const motive = el("select", { "aria-label": "Motivation" }, el("option", { value: "" }, "Any motivation"),
    ...motives.map((m) => el("option", { value: m }, m)));
  const draw = () => {
    const term = q.value.toLowerCase();
    grid.replaceChildren(...relView(state.actorList, (a) => a.key).filter((a) =>
      (!country.value || a.attributed_country === country.value) &&
      (!motive.value || a.motivation === motive.value) &&
      (!term || [a.name, ...a.aliases, ...a.sectors.map((x) => x[0])].join(" ").toLowerCase().includes(term)))
      .map((a) => {
        const peak = Math.max(...a.activity, 1);
        return el("div", { class: "story actor-card", onclick: () => (location.hash = `#/e/${encodeURIComponent("actor:" + a.name)}`) },
          el("div", { class: "m" }, a.attack_id || "untracked", a.attributed_country ? ` · ${a.attributed_country}` : "", a.motivation ? ` · ${a.motivation}` : ""),
          el("div", { class: "t", style: { color: "var(--c-actor)" } }, a.name, relBadge(a.key)),
          a.aliases.length ? el("div", { class: "dim mono", style: { fontSize: "11px" } }, `aka ${a.aliases.slice(0, 3).join(", ")}`) : null,
          el("div", { class: "spark", style: { height: "26px", margin: "8px 0" } }, ...a.activity.map((d) => el("i", { style: { height: `${(d / peak) * 100}%` } }))),
          el("div", { class: "m" }, `${a.count_7d} this week · ${a.count_30d} in 30d · ${a.trend > 0 ? "▲" : a.trend < 0 ? "▼" : "→"}`),
          a.sectors.length ? el("div", { style: { marginTop: "4px" } }, ...a.sectors.slice(0, 3).map(([n]) => el("span", { class: "chip", style: { "--tc": "#c9b8ff" } }, n))) : null);
      }));
  };
  [q, country, motive].forEach((x) => x.addEventListener(x === q ? "input" : "change", draw));
  draw();
  return [el("h2", {}, "Threat actors"), el("div", { class: "toolbar" }, q, country, motive),
    state.actorList.length ? grid : el("div", { class: "dim" }, "Actor profiles appear after the next pipeline run.")];
}

function daysBetween(a, b) {
  if (!a || !b) return null;
  return Math.round((new Date(b) - new Date(a)) / 86400000);
}

function cveTimeline(t) {
  const steps = [
    ["Published (NVD)", t.disclosed], ["First PoC", t.first_poc],
    ["Exploited in the wild", t.exploited], ["Added to KEV", t.kev_added],
  ];
  const base = t.disclosed;
  return el("div", { class: "timeline" }, ...steps.map(([label, date], i) => {
    const gap = i && base && date ? daysBetween(base, date) : null;
    return el("div", { class: `step ${date ? "on" : ""}` },
      el("i", {}),
      el("div", { class: "lbl" }, label),
      el("div", { class: "date mono" }, date || "—"),
      gap != null ? el("div", { class: "gap mono" }, gap === 0 ? "same day" : `${gap > 0 ? "+" : ""}${gap}d`) : null);
  }));
}

function openCve(id) {
  const c = state.cves[id];
  if (!c) return;
  const arts = c.articles.map((a) => state.arts[a]).filter(Boolean);
  const cv = c.cvss || {};
  const trend = c.epss_trend ? (c.epss_trend > 0 ? ` ▲${pct(c.epss_trend, 2)}` : ` ▼${pct(-c.epss_trend, 2)}`) : "";
  const product = c.kev ? `${c.kev.vendor} ${c.kev.product}` : c.products.length ? `${c.products[0].vendor} ${c.products[0].product}` : "";
  openDrawer(
    el("div", { class: "head", style: tc("cve") },
      el("div", { class: "kind" }, "CVE", cv.score != null ? ` · CVSS ${cv.score} ${cv.severity || ""}` : ""),
      el("h2", {}, c.id, " ", copyBtn(c.id, "Copy ID")),
      product ? el("div", { class: "dim" }, product) : null,
      el("div", { class: "badges", style: { marginTop: "6px" } }, ...cveBadges(c)),
      el("div", { style: { marginTop: "6px", fontSize: "12px" } },
        el("a", { href: `https://nvd.nist.gov/vuln/detail/${c.id}`, target: "_blank", rel: "noopener noreferrer" }, "NVD ↗"), "  ·  ",
        el("a", { href: `https://www.cve.org/CVERecord?id=${c.id}`, target: "_blank", rel: "noopener noreferrer" }, "CVE.org ↗"), "  ·  ",
        el("a", { href: `https://www.first.org/epss/`, target: "_blank", rel: "noopener noreferrer" }, "About EPSS ↗"))),
    relSection(`cve:${c.id}`),
    advSection(c.id),
    el("section", {},
      el("div", { class: "kv" },
        el("div", {}, el("div", { class: "k" }, "EPSS"), el("div", { class: "v" }, pct(c.epss)),
          el("div", { class: "dim mono", style: { fontSize: "11px" } }, `${c.epss_percentile != null ? "top " + pct(1 - c.epss_percentile) : ""}${trend}`)),
        el("div", {}, el("div", { class: "k" }, `CVSS ${cv.version || ""}`), el("div", { class: "v" }, cv.score ?? "–"),
          el("div", { class: "dim mono", style: { fontSize: "11px" } }, cv.severity || (c.nvd_status ? `NVD: ${c.nvd_status}` : "not yet in NVD"))),
        el("div", {}, el("div", { class: "k" }, "Mentions"), el("div", { class: "v" }, `${c.mentions_7d}/${c.mentions_30d}`),
          el("div", { class: "dim mono", style: { fontSize: "11px" } }, "7d / 30d"))),
      el("h4", { style: { marginTop: "14px" } }, "Exploitation timeline"),
      cveTimeline(c.timeline)),
    c.description ? el("section", {}, el("h4", {}, "Description (NVD)"), el("div", { class: "dim" }, c.description),
      c.cwes.length ? el("div", { class: "mono dim", style: { fontSize: "11px", marginTop: "6px" } }, c.cwes.join(" · ")) : null) : null,
    c.products.length ? el("section", {}, el("h4", {}, "Affected products"),
      el("div", {}, ...c.products.map((p) => el("span", { class: "chip", style: { "--tc": "#c9b8ff" } }, `${p.vendor} ${p.product}`.trim())))) : null,
    c.kev ? el("section", {}, el("h4", {}, "CISA Known Exploited Vulnerability"), el("div", {}, c.kev.name),
      el("div", { class: "dim mono", style: { fontSize: "11.5px" } },
        `Added ${c.kev.added} · federal patch deadline ${c.kev.due}${c.kev.ransomware ? " · known ransomware use" : ""}`)) : null,
    (c.actors.length || c.malware.length) ? el("section", {}, el("h4", {}, "Linked actors & malware (from our correlations)"),
      el("div", {}, ...c.actors.map((n) => chip(`actor:${n}`)), ...c.malware.map((n) => chip(`malware:${n}`)))) : null,
    (c.exploits.length || c.pocs.length) ? el("section", {}, el("h4", {}, `Public exploits & PoCs (${c.poc_count})`),
      ...c.exploits.map((x) => el("div", { class: "list-row" },
        el("div", { class: "t" }, el("a", { href: x.url, target: "_blank", rel: "noopener noreferrer" }, `EDB-${x.id}`), ` ${x.title}`),
        el("div", { class: "s" }, `Exploit-DB · ${x.type || ""} · ${x.date || ""}${x.verified ? " · verified" : ""}`))),
      ...c.pocs.map((p) => el("div", { class: "list-row" },
        el("div", { class: "t" }, el("a", { href: p.url, target: "_blank", rel: "noopener noreferrer" }, p.repo)),
        el("div", { class: "s" }, `GitHub · ★${p.stars} · created ${(p.created || "").slice(0, 10)}${p.description ? " · " + p.description : ""}`))),
      el("div", { class: "dim", style: { fontSize: "11px", marginTop: "6px" } },
        "PoC repositories are unvetted third-party code. Review before running anything.")) : null,
    sentinelSection(c.id, { cves: [c.id], iocs: iocsForArticles(c.articles) }, c.id),
    arts.length ? el("section", {}, el("h4", {}, `Reports (${arts.length})`), ...reportList(arts)) : null,
  );
}

function openStory(id) {
  const s = state.stories[id];
  if (!s) return;
  const arts = s.articles.map((a) => state.arts[a]).filter(Boolean);
  openDrawer(
    el("div", { class: "head" },
      el("div", { class: "kind" }, "Correlated story · ", s.severity),
      el("h2", {}, s.title),
      el("div", { class: "dim mono", style: { fontSize: "11.5px" } }, `${arts.length} reports from ${s.sources.length} sources · ${fmtDate(s.first_seen)} – ${fmtDate(s.last_seen)}`)),
    relSection(`s:${s.id}`),
    s.summary ? el("section", {}, el("h4", {}, "Summary"), el("div", {}, s.summary)) : null,
    s.checked ? el("section", {}, el("h4", {}, "Claude check"),
      el("div", { class: "dim" }, s.checked.same_event ? "✓ Reports confirmed as the same event. " : "Some reports were removed as unrelated. ", s.checked.reason)) : null,
    el("section", {}, el("h4", {}, "Linked by"), el("div", {}, ...s.shared_entities.map(chip))),
    el("section", {}, el("h4", {}, "All entities"), el("div", {}, ...s.entities.map(chip))),
    sentinelSection(`Story: ${s.title}`, {
      cves: s.entities.filter((k) => k.startsWith("cve:")).map((k) => k.slice(4)),
      iocs: iocsForArticles(s.articles),
    }, `story-${s.id}`),
    el("section", {}, el("h4", {}, `Reports (${arts.length})`), ...reportList(arts)));
}

const PRE_LABEL = { internet_facing: "Internet-facing", auth_required: "Needs authentication", user_interaction: "Needs user interaction" };
function scopeSection(a) {
  const pre = Object.entries(a.preconditions || {}).filter(([, v]) => v === "yes" || v === "no");
  if (!(a.affected || []).length && !(a.platforms || []).length && !pre.length && !(a.regions || []).length) return null;
  return el("section", {}, el("h4", {}, "Affected scope"),
    ...(a.affected || []).map((p) => el("div", { class: "list-row", style: { cursor: "default" } },
      el("div", { class: "t" }, `${p.vendor} ${p.product}`), p.versions ? el("div", { class: "s" }, `Versions: ${p.versions}`) : null)),
    (a.platforms || []).length ? el("div", { style: { marginTop: "6px" } }, ...a.platforms.map((x) => el("span", { class: "chip", style: { "--tc": "#6fd6ff" } }, x))) : null,
    (a.regions || []).length ? el("div", { style: { marginTop: "6px" } }, ...a.regions.map((x) => el("span", { class: "chip", style: { "--tc": "#c9b8ff" } }, x))) : null,
    pre.length ? el("div", { style: { marginTop: "6px" } }, ...pre.map(([k, v]) =>
      el("span", { class: `badge ${v === "yes" ? "kev" : ""}`, style: { marginRight: "4px" } }, `${PRE_LABEL[k]}: ${v}`))) : null);
}
function openArticle(id) {
  const a = state.arts[id];
  if (!a) return;
  openDrawer(
    el("div", { class: "head" }, el("div", { class: "kind" }, a.source), el("h2", {}, a.title),
      el("div", { class: "dim mono", style: { fontSize: "11.5px" } }, `${fmtDate(a.published)} · ${a.method === "ai" ? "AI-extracted" : "keyword-extracted"}`),
      el("div", { style: { marginTop: "6px" } }, el("a", { href: a.url, target: "_blank", rel: "noopener noreferrer" }, "Read the original ↗"))),
    relSection(`a:${a.id}`),
    a.summary ? el("section", {}, el("h4", {}, "Summary"), el("div", {}, a.summary)) : null,
    scopeSection(a),
    a.entities.length ? el("section", {}, el("h4", {}, "Entities"), el("div", {}, ...a.entities.map(chip)),
      ...Object.entries(a.attribution || {}).filter(([, lvl]) => lvl && lvl !== "confirmed").map(([n, lvl]) =>
        el("div", { class: "dim", style: { fontSize: "11.5px", marginTop: "4px" } },
          `${n}: ${lvl === "suspected" ? "suspected attribution (hedged in the report)" : "mentioned only, not attributed"}`))) : null,
    a.iocs.length ? el("section", {}, el("h4", {}, "Indicators"), ...a.iocs.map((i) => {
      const rec = (state.iocsByArticle[a.id] || []).find((r) => r.value === refangText(i.value).toLowerCase() || r.value === refangText(i.value));
      return el("div", { class: "ioc" }, `${i.type}  ${i.value}  `,
        rec ? confBadge(rec) : null, " ",
        copyBtn(refangText(i.value), "Copy"), " ",
        rec ? el("a", { href: iocHref(rec), class: "mini-link" }, "details") : el("a", { href: `#/search?q=${encodeURIComponent(refangText(i.value))}`, class: "mini-link" }, "search"));
    })) : null);
}

// ---------- full-page views ----------
// Shared filters for list pages: minimum severity and time window.
function sevSelect() {
  return el("select", { "aria-label": "Minimum severity" }, el("option", { value: "0" }, "Any severity"),
    el("option", { value: "3" }, "Critical"), el("option", { value: "2" }, "High and above"), el("option", { value: "1" }, "Medium and above"));
}
function windowSelect() {
  return el("select", { "aria-label": "Time window" }, el("option", { value: "" }, "Last 30 days"),
    el("option", { value: "24" }, "Last 24 hours"), el("option", { value: "72" }, "Last 3 days"), el("option", { value: "168" }, "Last 7 days"));
}
const withinHours = (iso, hours) => !hours || Date.now() - Date.parse(iso) <= Number(hours) * 36e5;
const sevAtLeast = (sevName, min) => (SEV_ORDER[sevName] || 0) >= Number(min);

function viewStories() {
  const list = el("div", {});
  const q = el("input", { placeholder: "Filter stories…", "aria-label": "Filter stories" });
  const sevSel = sevSelect(), winSel = windowSelect();
  const draw = () => {
    const term = q.value.toLowerCase();
    list.replaceChildren(...relView(state.data.stories, (s) => `s:${s.id}`)
      .filter((s) => sevAtLeast(s.severity, sevSel.value) && withinHours(s.last_seen, winSel.value))
      .filter((s) => !term || s.title.toLowerCase().includes(term) || s.entities.some((k) => k.toLowerCase().includes(term)))
      .map((s) => el("div", { class: "story", title: `Latest report ${new Date(s.last_seen).toUTCString()}`, onclick: () => (location.hash = `#/s/${s.id}`) },
        el("div", { class: "m" }, sev(s.severity), `${s.articles.length} reports · ${s.sources.join(", ")} · ${ago(s.last_seen)}`),
        el("div", { class: "t" }, s.title, marks(`s:${s.id}`)),
        s.summary ? el("p", {}, s.summary) : null,
        el("div", {}, ...s.shared_entities.map(chip)))));
  };
  q.addEventListener("input", draw);
  [sevSel, winSel].forEach((x) => x.addEventListener("change", draw));
  draw();
  return [el("h2", {}, "Correlated stories"), el("div", { class: "toolbar" }, q, sevSel, winSel), list];
}

function viewEntities() {
  const body = el("tbody");
  const q = el("input", { placeholder: "Search actors, malware, CVEs, techniques…", "aria-label": "Search entities" });
  const type = el("select", { "aria-label": "Entity type" }, el("option", { value: "" }, "All types"),
    ...Object.entries(TYPE_LABEL).map(([v, l]) => el("option", { value: v }, l)));
  const draw = () => {
    const term = q.value.toLowerCase();
    body.replaceChildren(...relView(state.data.entities, (e) => e.key)
      .filter((e) => (!type.value || e.type === type.value) &&
        (!term || e.name.toLowerCase().includes(term) || e.aliases.some((a) => a.toLowerCase().includes(term)) || (e.detail.name || "").toLowerCase().includes(term)))
      .map((e) => el("tr", { onclick: () => (location.hash = `#/e/${encodeURIComponent(e.key)}`) },
        el("td", {}, el("span", { class: "chip", style: tc(e.type) }, TYPE_LABEL[e.type])),
        el("td", {}, e.name, e.type === "technique" ? el("span", { class: "dim" }, ` ${e.detail.name}`) : null, relBadge(e.key)),
        el("td", {}, e.count_7d), el("td", {}, e.count_30d), el("td", {}, e.sources.length), el("td", { class: "dim" }, ago(e.last_seen)))));
  };
  q.addEventListener("input", draw);
  type.addEventListener("change", draw);
  draw();
  return [el("h2", {}, "Entities"), el("div", { class: "toolbar" }, q, type),
    el("table", { class: "ents" }, el("thead", {}, el("tr", {}, ...["Type", "Name", "7d", "30d", "Sources", "Last seen"].map((h) => el("th", {}, h)))), body)];
}

function viewFeed() {
  const list = el("div", {});
  const q = el("input", { placeholder: "Search headlines and summaries…", "aria-label": "Search articles" });
  const src = el("select", { "aria-label": "Source" }, el("option", { value: "" }, "All sources"),
    ...Object.keys(state.data.feeds).map((s) => el("option", { value: s }, s)));
  const sevSel = sevSelect(), winSel = windowSelect();
  const kind = el("select", { "aria-label": "Report type" }, el("option", { value: "" }, "News and research"),
    el("option", { value: "research" }, "Vendor research only"), el("option", { value: "news" }, "News only"),
    el("option", { value: "ai" }, "AI-extracted only"));
  const draw = () => {
    const term = q.value.toLowerCase();
    list.replaceChildren(...relView([...state.data.articles]
      .sort((a, b) => b.published.localeCompare(a.published)), (a) => `a:${a.id}`)
      .filter((a) => sevAtLeast(a.severity, sevSel.value) && withinHours(a.published, winSel.value)
        && (!kind.value || (kind.value === "ai" ? a.method === "ai" : a.kind === kind.value)))
      .filter((a) => (!src.value || a.source === src.value) && (!term || a.title.toLowerCase().includes(term) || (a.summary || "").toLowerCase().includes(term)))
      .slice(0, 200)
      .map((a) => el("div", { class: "article", title: `Published ${new Date(a.published).toUTCString()}`, onclick: () => openArticle(a.id) },
        el("div", { class: "m" }, sev(a.severity), `${a.source} · ${ago(a.published)}`),
        el("div", { class: "t" }, a.title, ...marks(`a:${a.id}`)),
        a.summary ? el("p", {}, a.summary) : null,
        el("div", {}, ...a.entities.slice(0, 8).map(chip)))));
  };
  q.addEventListener("input", draw);
  [src, sevSel, winSel, kind].forEach((x) => x.addEventListener("change", draw));
  draw();
  return [el("h2", {}, "Feed"), el("div", { class: "toolbar" }, q, src, kind, sevSel, winSel), list];
}

function viewCves() {
  const body = el("tbody");
  const q = el("input", { placeholder: "Search CVE, vendor, product, actor…", "aria-label": "Search CVEs", value: state.cveSearch || "" });
  const filter = el("select", { "aria-label": "Filter" },
    el("option", { value: "" }, "All CVEs"), el("option", { value: "kev" }, "KEV only"),
    el("option", { value: "itw" }, "Exploited (KEV or news)"), el("option", { value: "poc" }, "Public PoC"),
    el("option", { value: "rw" }, "Ransomware"), el("option", { value: "epss10" }, "EPSS ≥ 10%"));
  const draw = () => {
    const term = q.value.toLowerCase();
    const f = filter.value;
    body.replaceChildren(...relView(state.cveList, (c) => `cve:${c.id}`).filter((c) => {
      if (f === "kev" && !c.kev) return false;
      if (f === "itw" && !c.exploited_reported) return false;
      if (f === "poc" && !c.poc_count) return false;
      if (f === "rw" && !(c.kev && c.kev.ransomware)) return false;
      if (f === "epss10" && !(c.epss >= 0.1)) return false;
      if (!term) return true;
      const hay = [c.id, c.description, ...c.products.map((p) => `${p.vendor} ${p.product}`), c.kev ? `${c.kev.vendor} ${c.kev.product}` : "", ...c.actors, ...c.malware].join(" ").toLowerCase();
      return hay.includes(term);
    }).slice(0, 300).map((c) => {
      const product = c.kev ? `${c.kev.vendor} ${c.kev.product}` : c.products.length ? `${c.products[0].vendor} ${c.products[0].product}` : "";
      return el("tr", { onclick: () => (location.hash = `#/e/${encodeURIComponent("cve:" + c.id)}`) },
        el("td", { style: { color: "var(--c-cve)" } }, c.id, marks(`cve:${c.id}`)),
        el("td", { class: "dim" }, product),
        el("td", {}, pct(c.epss)),
        el("td", {}, c.cvss ? `${c.cvss.score}` : "–"),
        el("td", {}, ...cveBadges(c)),
        el("td", {}, `${c.mentions_7d}/${c.mentions_30d}`),
        el("td", { class: "dim" }, c.timeline.exploited || "–"),
        el("td", {}, Math.round(c.score)));
    }));
  };
  q.addEventListener("input", () => { state.cveSearch = q.value; draw(); });
  filter.addEventListener("change", draw);
  draw();
  return [el("h2", {}, "CVE intelligence"),
    el("p", { class: "dim", style: { marginTop: "-6px" } },
      "Ranked by exploit likelihood (EPSS), confirmed exploitation (CISA KEV, ransomware), news mentions, public exploits and CVSS."),
    el("div", { class: "toolbar" }, q, filter),
    state.cveList.length ? el("table", { class: "ents" },
      el("thead", {}, el("tr", {}, ...["CVE", "Product", "EPSS", "CVSS", "Signals", "Mentions 7d/30d", "Exploited", "Rank"].map((h) => el("th", {}, h)))), body)
      : el("div", { class: "dim" }, "CVE intelligence will appear after the next pipeline run.")];
}

function glossarySection() {
  const groups = [...new Set(GLOSSARY.map((g) => g.group))];
  return el("div", { id: "glossary" }, el("h3", { style: { marginTop: "14px" } }, "Glossary"),
    el("p", { class: "dim" }, "Hover (or tap) any underlined label on the site for these explanations."),
    ...groups.map((grp) => el("div", { class: "gloss-group" }, el("h4", {}, grp),
      el("dl", { class: "gloss" }, ...GLOSSARY.filter((g) => g.group === grp).flatMap((g) => [el("dt", {}, g.title), el("dd", {}, g.text)])))));
}
function qualitySection(d) {
  const q = d.quality;
  if (!q) return null;
  const pctOrDash = (x) => (x == null ? "not measured yet" : `${Math.round(x * 100)}%`);
  const rows = [
    ["Keyword engine precision (14 days)", q.keyword_precision == null ? "not measured yet"
      : `${pctOrDash(q.keyword_precision)} of ${q.keyword_found} finds were right, across ${q.spot_articles_14d} spot-checked reports; ${q.keyword_missed} missed`],
    ["Stories checked by Claude", `${q.stories_checked} (${q.stories_split} split or removed)`],
    ["Actor attributions checked", `${q.attribution_checked} (${q.attribution_rejected} downgraded to mentions)`],
    ["CVE IDs unknown to NVD and KEV", `${q.unverified_cves} (ranked lower and marked "NOT IN NVD")`],
    ["Check tokens so far", `${q.usage.requests} checks · ${q.usage.input_tokens.toLocaleString()} in / ${q.usage.output_tokens.toLocaleString()} out (batched, half price)`],
  ];
  return el("div", {}, el("h3", { style: { marginTop: "14px" } }, "Data quality"),
    el("p", { class: "dim" }, "Claude double-checks a sample of the pipeline's work each day: whether grouped reports really are one event, whether hedged actor attributions hold up, and how often the free keyword engine is wrong. Actors only count as attributed when a report quotes evidence; passing mentions don't shape actor profiles."),
    el("table", { class: "ents" }, el("tbody", {}, ...rows.map(([k, v]) => el("tr", { style: { cursor: "default" } }, el("td", { class: "dim" }, k), el("td", {}, v))))),
    q.pending_batch ? el("p", { class: "dim" }, "A batch of checks is in progress; its results are applied on the next update.") : null,
    d.source_weights ? el("p", { class: "dim", style: { fontSize: "11.5px" } },
      "Source weights in scoring: ", Object.entries(d.source_weights).map(([n, w]) => `${n} ×${w}`).join(", "), ".") : null);
}
function viewAbout() {
  const d = state.data;
  return [el("h2", {}, "About"),
    el("div", { class: "story", style: { cursor: "default" } },
      el("p", {}, "Threat Intel Kit reads public security news and vendor threat research, extracts threat actors, malware, CVEs and MITRE ATT&CK techniques from each report, and links reports that describe the same activity into correlated stories."),
      el("p", {}, `Engine: ${d.mode === "ai" ? "Claude (structured extraction and a daily briefing)" : "keyword matching against the MITRE ATT&CK catalogue"}. Updated ${ago(d.generated_at)}. Exploited vulnerabilities come from the CISA KEV catalogue.`),
      el("p", {}, "Everything links back to its original source. AI-extracted details can be wrong, so verify before acting."),
      authEnabled() ? el("p", {}, el("b", {}, "Accounts: "),
        "signing in is optional. If you sign in with GitHub, the site's Supabase database stores your GitHub user ID, username and the email address GitHub shares, your team memberships, your teams' shared profiles and their audit logs, and your display settings. Only members of a team can read its data. Team profiles are never put in public files or sent to Claude. Use Settings > Delete my account data to remove your memberships and settings; to remove the sign-in itself, ask the site owner.") : null,
      el("p", {}, el("b", {}, "Privacy: "), "your organisation profile (", el("a", { href: "#/profile" }, "Profile"),
        ") is stored only in your browser's local storage. It isn't uploaded, sent to Claude, put in links or shared with anyone, and matching runs in your browser. Delete it from the Profile page at any time. The site sets no cookies and has no analytics."),
      el("p", {}, el("b", {}, "Sources and licences: "),
        "headlines link to the original publishers; summaries and extracted details are generated here, and article text is never republished. Contains public sector information from the UK National Cyber Security Centre licensed under the ",
        el("a", { href: "https://www.nationalarchives.gov.uk/doc/open-government-licence/version/3/", target: "_blank", rel: "noopener noreferrer" }, "Open Government Licence v3.0"),
        ". Includes information from CERT-EU (© European Union), reused under ",
        el("a", { href: "https://creativecommons.org/licenses/by/4.0/", target: "_blank", rel: "noopener noreferrer" }, "CC BY 4.0"),
        "; summaries are adapted from the original advisories. Vendor advisories: Cisco PSIRT (Cisco Public Information) and Google Chrome Releases are shown with their titles and links; for Microsoft, Fortinet, Palo Alto Networks and Ivanti only facts (CVE IDs, product, severity, dates) are used, with links to their advisories, and none of their text is reproduced."),
      el("p", {}, el("b", {}, "Indicator confirmation: "),
        "indicators are looked up (never bulk-imported) in abuse.ch ThreatFox, URLhaus and MalwareBazaar, AlienVault OTX, and the ESET and Unit 42 IOC repositories on GitHub. A match raises the confidence score and links to that source; their own indicator lists are not republished here. Thanks to abuse.ch/Spamhaus, LevelBlue OTX, ESET and Palo Alto Networks Unit 42."),
      qualitySection(d),
      glossarySection(),
      el("p", {}, el("a", { href: "https://github.com/Paul-Codes/threat-intel-dashboard", target: "_blank", rel: "noopener noreferrer" }, "Source code on GitHub ↗")))];
}

// ---------- routing ----------
function route(fromNav = true) {
  const h = decodeURIComponent(location.hash || "#/");
  if (state.rw && !state.rw.victimsLoaded && needsVictims(h)) {
    ensureVictims().then(() => route(fromNav));
    return;
  }
  const views = { "#/stories": viewStories, "#/actors": viewActors, "#/techniques": viewTechniques, "#/ransomware": viewRansomware, "#/iocs": viewIocs, "#/brief": viewBoard, "#/technical": viewBrief, "#/team": viewTeam, "#/settings": viewSettings, "#/new": viewNew, "#/search": viewSearch, "#/profile": viewProfile, "#/cves": viewCves, "#/entities": viewEntities, "#/feed": viewFeed, "#/about": viewAbout };
  if (h.startsWith("#/join/")) {  // invite links: #/join/<token>
    closeDrawerSilently();
    $("overview").classList.add("hidden");
    $("view").classList.remove("hidden");
    $("view").replaceChildren(...viewJoin(h.slice(7)));
    return;
  }
  const detail = h.startsWith("#/e/") || h.startsWith("#/s/") || h.startsWith("#/t/");
  if (!detail) {
    state.returnTo = h;
    closeDrawerSilently();
    const page = views[h.split("?")[0]];
    $("overview").classList.toggle("hidden", !!page);
    $("view").classList.toggle("hidden", !page);
    if (page) { $("view").replaceChildren(...page().filter(Boolean)); window.scrollTo(0, 0); }
    else { if (fromNav) requestAnimationFrame(() => streams && streams.relayout()); resumeAnims(); }
    for (const a of document.querySelectorAll(".brand nav a")) {
      const on = (a.getAttribute("href") === h.split("?")[0]) || (h === "#/" && a.dataset.view === "overview");
      a.classList.toggle("active", on);
      // On phones the tabs scroll sideways: keep the current one visible.
      if (on && a.parentElement.scrollWidth > a.parentElement.clientWidth) {
        a.parentElement.scrollTo({ left: a.offsetLeft - 16, behavior: reduced ? "auto" : "smooth" });
      }
    }
    return;
  }
  if (h.startsWith("#/e/")) openEntity(h.slice(4));
  else if (h.startsWith("#/t/")) openTarget(h.slice(4));
  else openStory(h.slice(4));
}
function closeDrawerSilently() {
  $("drawer").classList.remove("open");
  $("scrim").classList.remove("open");
}

// ---------- boot ----------
async function boot() {
  let rest;
  try {
    ({ rest } = await load());
  } catch (err) {
    $("stats").replaceChildren(el("div", { class: "stat" }, el("span", { class: "k" }, "Error"), el("span", { class: "v hot" }, String(err.message))));
    return;
  }
  renderStats();
  state.settings = readSettings();
  initLite();
  if (typeof state.settings.lite === "boolean") { state.lite = state.settings.lite; document.body.classList.toggle("lite", state.lite); }
  applySettings();
  const startHash = state.settings.start;
  if ((!location.hash || location.hash === "#/") && !new URLSearchParams(location.search).has("code") && startHash !== "#/") {
    history.replaceState(null, "", startHash);
  }
  streams = startStreams($("streams"), $("stage"), { reduced, isActive: animActive });
  startCoreOnce();
  // Restart the loops when the map scrolls back into view (they stop themselves when it leaves).
  new IntersectionObserver(() => resumeAnims()).observe($("stage"));
  renderStage();
  renderPanels();
  renderBriefing();
  renderSummary();
  initTips();
  applyExtras(await rest);
  initProfile();
  // Opening the CVE page from a link shows everything; only a vendor click carries a search over.
  document.addEventListener("click", (e) => { if (e.target.closest && e.target.closest('a[href="#/cves"]')) state.cveSearch = ""; }, true);
  renderStats();
  renderStage();
  renderPanels();
  renderSummary();
  initSearch();
  route();
  applySettings();  // panels exist now
  initAccount().then(() => { renderStage(); renderPanels(); renderSummary(); route(false); });
  // Fetch the victim list once the page is idle, so ransomware search and relevance are ready.
  (window.requestIdleCallback || ((f) => setTimeout(f, 1500)))(() => ensureVictims().then(() => { renderSummary(); }));
  // Redraw the map when its size changes, and straight away when it becomes visible after a skipped redraw.
  let t;
  new ResizeObserver(() => {
    const st = $("stage"), size = `${st.clientWidth}x${st.clientHeight}`;
    clearTimeout(t);
    if (!st.clientWidth || size === stageSize) return;
    if (!stageSize) renderStage(); else t = setTimeout(renderStage, 200);
  }).observe($("stage"));
  if (document.fonts) document.fonts.ready.then(renderStage);  // the web font changes the cards' heights
  window.addEventListener("hashchange", () => route());
  $("scrim").addEventListener("click", closeDrawer);
  document.addEventListener("keydown", (e) => { if (e.key === "Escape") closeDrawer(); });
  setInterval(renderStats, 60_000);
}
boot();
