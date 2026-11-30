// Threat Intel Kit front end. Plain ES modules, no build step.
// Security note: every string from the data file came from the internet, so it
// is only ever inserted with textContent (never innerHTML), and links are
// restricted to http(s).
import { startStreams } from "./streams.js";

const TYPE_COLOR = { actor: "#ff4fb0", malware: "#a184ff", cve: "#ffc46b", technique: "#6fd6ff" };
const TYPE_LABEL = { actor: "Actor", malware: "Malware", cve: "CVE", technique: "Technique" };
const reduced = matchMedia("(prefers-reduced-motion: reduce)").matches;

const state = { data: null, ents: {}, arts: {}, stories: {}, related: {} };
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
  return node;
}
function safeUrl(u) {
  if (typeof u !== "string") return "#";
  if (u.startsWith("#")) return u;
  try {
    const p = new URL(u);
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
async function load() {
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
}

// ---------- header ----------
function renderStats() {
  const s = state.data.stats;
  const items = [
    ["Feeds", `${s.feeds_ok}/${s.feeds_total}`, s.feeds_ok === s.feeds_total ? "ok" : "hot"],
    ["Items 24h", s.articles_24h],
    ["Items 30d", s.articles_30d],
    ["Actors 7d", s.actors_7d, "hot"],
    ["Malware 7d", s.malware_7d],
    ["KEV 7d", s.kev_7d, s.kev_7d ? "hot" : ""],
    ["Stories", s.stories],
    ["Engine", state.data.mode === "ai" ? "Claude" : "Keyword"],
    ["Updated", ago(state.data.generated_at)],
  ];
  $("stats").replaceChildren(...items.map(([k, v, cls]) =>
    el("div", { class: "stat" }, el("span", { class: "k" }, k), el("span", { class: `v ${cls || ""}` }, v))));
}

// ---------- stage ----------
let streams;
function renderStage() {
  const stage = $("stage");
  const wrap = $("cards");
  const small = stage.clientWidth < 720;
  const picks = [];
  const quotas = small ? { actor: 2, malware: 1, cve: 1 } : { actor: 6, malware: 4, cve: 3, technique: 3 };
  for (const [type, n] of Object.entries(quotas)) {
    picks.push(...state.data.entities.filter((e) => e.type === type).slice(0, n));
  }
  picks.sort((a, b) => b.score - a.score);
  const maxScore = Math.max(...picks.map((e) => e.score), 1);

  // Lay cards on an ellipse, alternating near/far so they don't collide.
  const W = stage.clientWidth, H = stage.clientHeight;
  const cardW = small ? 132 : 176, cardH = small ? 70 : 104;
  const n = picks.length;
  wrap.replaceChildren();
  const targets = [];
  const cards = picks.map((e, i) => {
    const card = renderCard(e);
    card.style.animationDelay = `${i * 60}ms`;
    wrap.append(card);
    return card;
  });
  // Measure the real rendered size before laying out.
  const realH = Math.max(cardH, ...cards.map((c) => c.offsetHeight));
  const realW = Math.max(cardW, ...cards.map((c) => c.offsetWidth));
  const boxes = layoutCards(n, W, H, realW, realH);
  picks.forEach((e, i) => {
    cards[i].style.left = `${Math.round(boxes[i].x)}px`;
    cards[i].style.top = `${Math.round(boxes[i].y)}px`;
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

  const keys = new Set(picks.map((e) => e.key));
  const links = state.data.edges.filter((l) => keys.has(l.a) && keys.has(l.b));
  streams.setTargets(targets, links);
}

// Start cards on two ellipses around the core, then nudge them apart until
// nothing overlaps (or we give up), keeping them out of the core's circle.
function layoutCards(n, W, H, cw, ch) {
  const cx = W / 2, cy = H / 2;
  const coreR = Math.min(H * 0.34, W * 0.3) * 0.95;
  const boxes = [];
  for (let i = 0; i < n; i++) {
    const a = -Math.PI / 2 + (i / n) * Math.PI * 2 + 0.2;
    const far = i % 2 === 0;
    const rx = (W / 2 - cw / 2 - 12) * (far ? 0.97 : 0.66);
    const ry = (H / 2 - ch / 2 - 12) * (far ? 0.95 : 0.72);
    boxes.push({ x: cx + Math.cos(a) * rx - cw / 2, y: cy + Math.sin(a) * ry - ch / 2 });
  }
  const pad = 10;
  for (let iter = 0; iter < 160; iter++) {
    let moved = false;
    for (let i = 0; i < n; i++) {
      const b = boxes[i];
      for (let j = i + 1; j < n; j++) {
        const o = boxes[j];
        const dx = (b.x + cw / 2) - (o.x + cw / 2), dy = (b.y + ch / 2) - (o.y + ch / 2);
        const ox = cw + pad - Math.abs(dx), oy = ch + pad - Math.abs(dy);
        if (ox > 0 && oy > 0) {
          moved = true;
          if (ox < oy * 1.4) { const s = (ox / 2) * Math.sign(dx || 1); b.x += s; o.x -= s; }
          else { const s = (oy / 2) * Math.sign(dy || 1); b.y += s; o.y -= s; }
        }
      }
      // push out of the core circle (nearest point of the box to the centre)
      const nx = Math.max(b.x, Math.min(cx, b.x + cw)), ny = Math.max(b.y, Math.min(cy, b.y + ch));
      const d = Math.hypot(nx - cx, ny - cy);
      if (d < coreR) {
        moved = true;
        const ux = (b.x + cw / 2 - cx) || 1, uy = b.y + ch / 2 - cy, ul = Math.hypot(ux, uy);
        b.x += (ux / ul) * (coreR - d + 2); b.y += (uy / ul) * (coreR - d + 2);
      }
      b.x = Math.max(6, Math.min(W - cw - 6, b.x));
      b.y = Math.max(6, Math.min(H - ch - 6, b.y));
    }
    if (!moved) break;
  }
  return boxes;
}

function renderCard(e) {
  const meta = [];
  meta.push(`${e.count_7d} this week · ${e.count_30d} in 30d`);
  if (e.type === "actor") meta.push(e.aliases.length ? `aka ${e.aliases.slice(0, 2).join(", ")}` : (e.detail.motivation || "group"));
  else if (e.type === "cve") meta.push(e.detail.kev ? `KEV · ${e.detail.kev.vendor} ${e.detail.kev.product}` : `${e.sources.length} sources`);
  else if (e.type === "technique") meta.push(e.detail.name || "");
  else meta.push(`${e.sources.length} sources`);
  // Activity bars: articles per day over the last 14 days.
  const days = activity(e, 14);
  const peak = Math.max(...days, 1);
  const card = el("div", { class: "card", style: tc(e.type), role: "button", tabindex: "0", "aria-label": `${TYPE_LABEL[e.type]} ${e.name}` },
    el("div", { class: "tab" }, el("span", {}, `${TYPE_LABEL[e.type]}${e.attack_id && e.type !== "technique" ? " / " + e.attack_id : ""}`), el("span", {}, e.score.toFixed(0))),
    el("div", { class: "name" }, e.type === "technique" ? `${e.name}` : e.name),
    el("div", { class: "meta" }, ...meta.map((m) => el("div", {}, m))),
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
function barList(target, entities, valueOf) {
  const max = Math.max(...entities.map(valueOf), 1);
  target.replaceChildren(...entities.map((e) =>
    el("div", { class: "bar-row", onclick: () => (location.hash = `#/e/${encodeURIComponent(e.key)}`) },
      el("span", { class: "lbl" }, e.name),
      el("span", { class: "track" }, el("i", { style: { width: `${(valueOf(e) / max) * 100}%` } })),
      el("span", { class: "n" }, valueOf(e)))));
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
    el("div", { class: "dim mono", style: { fontSize: "10.5px" } }, `Generated by Claude ${ago(b.generated_at)} from correlated stories. Verify against sources.`));
  typewriter(head, b.headline, 18);
  setTimeout(() => typewriter(over, b.overview, 6), 400);
}

function renderPanels() {
  const d = state.data;
  const actors = d.entities.filter((e) => e.type === "actor").slice(0, 12);
  const malware = d.entities.filter((e) => e.type === "malware").slice(0, 12);
  barList($("p-actors"), actors, (e) => e.count_30d);
  barList($("p-malware"), malware, (e) => e.count_30d);
  $("actors-n").textContent = d.stats.actors_7d;
  $("malware-n").textContent = d.stats.malware_7d;

  $("stories-n").textContent = d.stories.length;
  $("p-stories").replaceChildren(...d.stories.slice(0, 10).map((s) =>
    el("div", { class: "list-row", onclick: () => (location.hash = `#/s/${s.id}`) },
      el("div", { class: "t" }, sev(s.severity), s.title),
      el("div", { class: "s" }, `${s.articles.length} reports · ${s.sources.slice(0, 3).join(", ")} · ${ago(s.last_seen)}`))));

  $("kev-n").textContent = d.kev.length;
  $("p-kev").replaceChildren(...d.kev.slice(0, 14).map((k) =>
    el("div", { class: "list-row", onclick: () => (location.hash = `#/e/${encodeURIComponent("cve:" + k.cve)}`) },
      el("div", { class: "t mono" }, k.ransomware ? el("span", { class: "sev critical" }, "ransomware") : null, k.cve),
      el("div", { class: "s" }, `${k.vendor} ${k.product} · added ${k.added}`))));

  const tactics = Object.entries(d.tactics).slice(0, 10).map(([name, n]) => ({ key: "", name, count_30d: n }));
  const tmax = Math.max(...tactics.map((t) => t.count_30d), 1);
  $("p-tactics").replaceChildren(
    ...(tactics.length ? tactics.map((t) => el("div", { class: "bar-row" },
      el("span", { class: "lbl" }, t.name.replace(/-/g, " ")),
      el("span", { class: "track" }, el("i", { style: { width: `${(t.count_30d / tmax) * 100}%` } })),
      el("span", { class: "n" }, t.count_30d))) : [el("div", { class: "dim" }, "Technique mapping fills in as the Claude engine reads articles.")]),
    ...d.techniques_top.slice(0, 6).map((t) => el("div", { class: "s mono dim", style: { fontSize: "11px", marginTop: "4px" } },
      el("a", { href: `#/e/${encodeURIComponent("technique:" + t.id)}` }, t.id), ` ${t.name} ×${t.count}`)));

  const feeds = Object.entries(d.feeds);
  $("feeds-n").textContent = `${d.stats.feeds_ok}/${d.stats.feeds_total}`;
  $("p-feeds").replaceChildren(...feeds.map(([name, f]) =>
    el("div", { class: "feed-row", title: f.error || "" },
      el("span", {}, el("i", { class: "st", style: { background: f.ok ? "var(--ok)" : "var(--red)", boxShadow: `0 0 8px ${f.ok ? "var(--ok)" : "var(--red)"}` } }), name),
      el("span", { class: "dim" }, f.ok ? f.items : "down"))));

  const wire = [...d.articles].sort((a, b) => b.published.localeCompare(a.published)).slice(0, 40);
  $("p-wire").replaceChildren(...wire.map((a) =>
    el("div", { class: "list-row", onclick: () => openArticle(a.id) },
      el("span", { class: "ts" }, `[${new Date(a.published).toISOString().slice(5, 16).replace("T", " ")}] `),
      el("span", { class: "src" }, `${a.source.toUpperCase()} `), a.title)));

  const sectors = Object.entries(d.sectors), countries = Object.entries(d.countries);
  const mk = (pairs) => pairs.map(([n, c]) => el("span", { class: "chip", style: { "--tc": "#c9b8ff" } }, `${n} ${c}`));
  $("p-targets").replaceChildren(
    el("div", { class: "mono dim", style: { fontSize: "10px", letterSpacing: ".15em" } }, "SECTORS"), el("div", {}, ...mk(sectors)),
    el("div", { class: "mono dim", style: { fontSize: "10px", letterSpacing: ".15em", marginTop: "10px" } }, "COUNTRIES"),
    el("div", {}, ...(countries.length ? mk(countries) : [el("span", { class: "dim" }, "Country targeting fills in with the Claude engine.")])));
}

// ---------- drawer (analyst detail) ----------
function openDrawer(...content) {
  $("drawer").replaceChildren(el("button", { class: "close", "aria-label": "Close", onclick: closeDrawer }, "✕"),
    ...content.filter((c) => c != null && c !== false));
  $("drawer").classList.add("open");
  $("scrim").classList.add("open");
  $("drawer").scrollTop = 0;
}
function closeDrawer() {
  $("drawer").classList.remove("open");
  $("scrim").classList.remove("open");
  if (location.hash.startsWith("#/e/") || location.hash.startsWith("#/s/")) {
    history.replaceState(null, "", state.returnTo || "#/");
    route(false);
  }
}

function articleRow(a) {
  return el("div", { class: "list-row" },
    el("div", { class: "t" }, sev(a.severity), el("a", { href: a.url, target: "_blank", rel: "noopener noreferrer" }, a.title)),
    el("div", { class: "s" }, `${a.source} · ${fmtDate(a.published)}${a.method === "ai" ? " · AI-extracted" : ""}`),
    a.summary ? el("div", { class: "dim", style: { fontSize: "12.5px", marginTop: "3px" } }, a.summary) : null);
}

function openEntity(key) {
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
      el("div", { class: "s mono dim", style: { fontSize: "10.5px", marginTop: "4px" } }, `First seen ${fmtDate(e.first_seen)} · last seen ${fmtDate(e.last_seen)}`)),
    e.detail.kev ? el("section", {}, el("h4", {}, "CISA Known Exploited Vulnerability"),
      el("div", {}, e.detail.kev.name),
      el("div", { class: "dim mono", style: { fontSize: "11.5px" } },
        `Added ${e.detail.kev.added} · federal patch deadline ${e.detail.kev.due}${e.detail.kev.ransomware ? " · used in ransomware" : ""}`)) : null,
    e.type === "actor" && (e.detail.motivation || e.detail.countries) ? el("section", {}, el("h4", {}, "Profile"),
      el("div", { class: "dim" }, [e.detail.motivation && `Motivation: ${e.detail.motivation}`, e.detail.countries && `Attributed to: ${e.detail.countries.join(", ")}`].filter(Boolean).join(" · "))) : null,
    related.length ? el("section", {}, el("h4", {}, "Correlated with"), el("div", {}, ...related.map((r) => chip(r.key)))) : null,
    iocs.length ? el("section", {}, el("h4", {}, "Indicators (as published, defanged)"),
      ...iocs.map((i) => el("div", { class: "ioc" }, `${i.type}  ${i.value}`))) : null,
    el("section", {}, el("h4", {}, `Reports (${arts.length})`), ...arts.map(articleRow)),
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
    s.summary ? el("section", {}, el("h4", {}, "Summary"), el("div", {}, s.summary)) : null,
    el("section", {}, el("h4", {}, "Linked by"), el("div", {}, ...s.shared_entities.map(chip))),
    el("section", {}, el("h4", {}, "All entities"), el("div", {}, ...s.entities.map(chip))),
    el("section", {}, el("h4", {}, "Reports"), ...arts.map(articleRow)));
}

function openArticle(id) {
  const a = state.arts[id];
  if (!a) return;
  openDrawer(
    el("div", { class: "head" }, el("div", { class: "kind" }, a.source), el("h2", {}, a.title),
      el("div", { class: "dim mono", style: { fontSize: "11.5px" } }, `${fmtDate(a.published)} · ${a.method === "ai" ? "AI-extracted" : "keyword-extracted"}`),
      el("div", { style: { marginTop: "6px" } }, el("a", { href: a.url, target: "_blank", rel: "noopener noreferrer" }, "Read the original ↗"))),
    a.summary ? el("section", {}, el("h4", {}, "Summary"), el("div", {}, a.summary)) : null,
    a.entities.length ? el("section", {}, el("h4", {}, "Entities"), el("div", {}, ...a.entities.map(chip))) : null,
    a.iocs.length ? el("section", {}, el("h4", {}, "Indicators"), ...a.iocs.map((i) => el("div", { class: "ioc" }, `${i.type}  ${i.value}`))) : null);
}

// ---------- full-page views ----------
function viewStories() {
  const list = el("div", {});
  const q = el("input", { placeholder: "Filter stories…", "aria-label": "Filter stories" });
  const draw = () => {
    const term = q.value.toLowerCase();
    list.replaceChildren(...state.data.stories
      .filter((s) => !term || s.title.toLowerCase().includes(term) || s.entities.some((k) => k.toLowerCase().includes(term)))
      .map((s) => el("div", { class: "story", onclick: () => (location.hash = `#/s/${s.id}`) },
        el("div", { class: "m" }, sev(s.severity), `${s.articles.length} reports · ${s.sources.join(", ")} · ${ago(s.last_seen)}`),
        el("div", { class: "t" }, s.title),
        s.summary ? el("p", {}, s.summary) : null,
        el("div", {}, ...s.shared_entities.map(chip)))));
  };
  q.addEventListener("input", draw);
  draw();
  return [el("h2", {}, "Correlated stories"), el("div", { class: "toolbar" }, q), list];
}

function viewEntities() {
  const body = el("tbody");
  const q = el("input", { placeholder: "Search actors, malware, CVEs, techniques…", "aria-label": "Search entities" });
  const type = el("select", { "aria-label": "Entity type" }, el("option", { value: "" }, "All types"),
    ...Object.entries(TYPE_LABEL).map(([v, l]) => el("option", { value: v }, l)));
  const draw = () => {
    const term = q.value.toLowerCase();
    body.replaceChildren(...state.data.entities
      .filter((e) => (!type.value || e.type === type.value) &&
        (!term || e.name.toLowerCase().includes(term) || e.aliases.some((a) => a.toLowerCase().includes(term)) || (e.detail.name || "").toLowerCase().includes(term)))
      .map((e) => el("tr", { onclick: () => (location.hash = `#/e/${encodeURIComponent(e.key)}`) },
        el("td", {}, el("span", { class: "chip", style: tc(e.type) }, TYPE_LABEL[e.type])),
        el("td", {}, e.name, e.type === "technique" ? el("span", { class: "dim" }, ` ${e.detail.name}`) : null),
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
  const draw = () => {
    const term = q.value.toLowerCase();
    list.replaceChildren(...[...state.data.articles]
      .sort((a, b) => b.published.localeCompare(a.published))
      .filter((a) => (!src.value || a.source === src.value) && (!term || a.title.toLowerCase().includes(term) || (a.summary || "").toLowerCase().includes(term)))
      .slice(0, 200)
      .map((a) => el("div", { class: "article", onclick: () => openArticle(a.id) },
        el("div", { class: "m" }, sev(a.severity), `${a.source} · ${ago(a.published)}`),
        el("div", { class: "t" }, a.title),
        a.summary ? el("p", {}, a.summary) : null,
        el("div", {}, ...a.entities.slice(0, 8).map(chip)))));
  };
  q.addEventListener("input", draw);
  src.addEventListener("change", draw);
  draw();
  return [el("h2", {}, "Feed"), el("div", { class: "toolbar" }, q, src), list];
}

function viewAbout() {
  const d = state.data;
  return [el("h2", {}, "About"),
    el("div", { class: "story", style: { cursor: "default" } },
      el("p", {}, "Threat Intel Kit reads public security news and vendor threat research, extracts threat actors, malware, CVEs and MITRE ATT&CK techniques from each report, and links reports that describe the same activity into correlated stories."),
      el("p", {}, `Engine: ${d.mode === "ai" ? "Claude (structured extraction and a daily briefing)" : "keyword matching against the MITRE ATT&CK catalogue"}. Updated ${ago(d.generated_at)}. Exploited vulnerabilities come from the CISA KEV catalogue.`),
      el("p", {}, "Everything links back to its original source. AI-extracted details can be wrong, so verify before acting."),
      el("p", {}, el("a", { href: "https://github.com/Paul-Codes/threat-intel-dashboard", target: "_blank", rel: "noopener noreferrer" }, "Source code on GitHub ↗")))];
}

// ---------- routing ----------
function route(fromNav = true) {
  const h = decodeURIComponent(location.hash || "#/");
  const views = { "#/stories": viewStories, "#/entities": viewEntities, "#/feed": viewFeed, "#/about": viewAbout };
  const detail = h.startsWith("#/e/") || h.startsWith("#/s/");
  if (!detail) {
    state.returnTo = h;
    closeDrawerSilently();
    const page = views[h];
    $("overview").classList.toggle("hidden", !!page);
    $("view").classList.toggle("hidden", !page);
    if (page) { $("view").replaceChildren(...page()); window.scrollTo(0, 0); }
    else if (fromNav) requestAnimationFrame(() => streams && streams.relayout());
    for (const a of document.querySelectorAll(".brand nav a")) {
      a.classList.toggle("active", (a.getAttribute("href") === h) || (h === "#/" && a.dataset.view === "overview"));
    }
    return;
  }
  if (h.startsWith("#/e/")) openEntity(h.slice(4));
  else openStory(h.slice(4));
}
function closeDrawerSilently() {
  $("drawer").classList.remove("open");
  $("scrim").classList.remove("open");
}

// ---------- boot ----------
async function boot() {
  try {
    await load();
  } catch (err) {
    $("stats").replaceChildren(el("div", { class: "stat" }, el("span", { class: "k" }, "Error"), el("span", { class: "v hot" }, String(err.message))));
    return;
  }
  renderStats();
  streams = startStreams($("streams"), $("stage"), { reduced });
  import("./core.js").then(({ startCore }) => startCore($("core"), { reduced })).catch(() => {});
  renderStage();
  renderPanels();
  renderBriefing();
  route();
  let t;
  window.addEventListener("resize", () => { clearTimeout(t); t = setTimeout(renderStage, 200); });
  window.addEventListener("hashchange", () => route());
  $("scrim").addEventListener("click", closeDrawer);
  document.addEventListener("keydown", (e) => { if (e.key === "Escape") closeDrawer(); });
  setInterval(renderStats, 60_000);
}
boot();
