// Explanatory tooltips. Labels, badges and headings whose text matches the glossary
// get a dotted underline and a tooltip on hover, keyboard focus (where the element
// can take focus) or a tap on touch screens. New content is picked up automatically.
import { GLOSSARY, lookup } from "./glossary.js?v=20261201u";

// Where to look for terms: short labels only, never body text.
const SELECTORS = [
  ".stat .k", ".panel > header b", ".panel > header > span", ".sum-h", ".badge", ".sev", ".rel-badge", ".new-badge",
  ".conf.shared", ".conf.expired", "table.ents th", ".brief-table th", ".drawer h4", ".drawer .kv .k", ".drawer .kind",
  ".sr-kind", ".mhead", ".brief-sec h3", ".brief-kicker", ".pf-field > label", "#view h2", ".new-kv .k", ".tb-nav nav a",
].join(",");

let tip, showTimer, current = null;

function annotate(root) {
  const nodes = root.matches && root.matches(SELECTORS) ? [root, ...root.querySelectorAll(SELECTORS)] : root.querySelectorAll(SELECTORS);
  for (const el of nodes) {
    if (el.dataset.tip !== undefined) continue;
    const entry = lookup(el.textContent);
    if (!entry) { el.dataset.tip = ""; continue; }
    el.dataset.tip = String(GLOSSARY.indexOf(entry));
    if (el.title) { el.dataset.tipExtra = el.title; el.removeAttribute("title"); }  // one tooltip, not two
    el.classList.add("has-tip");
  }
}

function render(el) {
  const entry = GLOSSARY[Number(el.dataset.tip)];
  if (!entry) return false;
  const extra = el.dataset.tipExtra && el.dataset.tipExtra !== entry.text ? el.dataset.tipExtra : "";
  const h = document.createElement("b");
  h.textContent = entry.title;
  const p = document.createElement("span");
  p.textContent = entry.text;
  tip.replaceChildren(h, p);
  if (extra) { const x = document.createElement("span"); x.className = "tip-extra"; x.textContent = extra; tip.append(x); }
  return true;
}

function place(el) {
  const r = el.getBoundingClientRect();
  tip.hidden = false;
  tip.style.left = "0px"; tip.style.top = "0px";
  const w = tip.offsetWidth, h = tip.offsetHeight, m = 8;
  let left = Math.min(Math.max(m, r.left + r.width / 2 - w / 2), window.innerWidth - w - m);
  let top = r.bottom + 8;
  if (top + h > window.innerHeight - m) top = Math.max(m, r.top - h - 8);  // flip above when there's no room below
  tip.style.left = `${Math.round(left)}px`;
  tip.style.top = `${Math.round(top)}px`;
}

function show(el, delay = 220) {
  clearTimeout(showTimer);
  showTimer = setTimeout(() => {
    if (!el.isConnected || !render(el)) return;
    current = el;
    el.setAttribute("aria-describedby", "tip");
    place(el);
  }, delay);
}
function hide() {
  clearTimeout(showTimer);
  if (current) current.removeAttribute("aria-describedby");
  current = null;
  if (tip) tip.hidden = true;
}

export function initTips() {
  tip = document.createElement("div");
  tip.id = "tip";
  tip.className = "tip";
  tip.setAttribute("role", "tooltip");
  tip.hidden = true;
  document.body.append(tip);

  annotate(document.body);
  // Collect added nodes across every mutation batch, then annotate once per frame.
  const pending = new Set();
  let queued = false;
  new MutationObserver((muts) => {
    for (const m of muts) for (const n of m.addedNodes) if (n.nodeType === 1 && n !== tip && !tip.contains(n)) pending.add(n);
    if (queued || !pending.size) return;
    queued = true;
    requestAnimationFrame(() => {
      queued = false;
      for (const n of pending) if (n.isConnected) annotate(n);
      pending.clear();
    });
  }).observe(document.body, { childList: true, subtree: true });

  const target = (e) => (e.target.closest ? e.target.closest(".has-tip") : null);
  document.addEventListener("mouseover", (e) => { const el = target(e); if (el && el !== current) show(el); else if (!el) hide(); });
  document.addEventListener("mouseout", (e) => { if (target(e) && !e.relatedTarget?.closest?.(".has-tip")) hide(); });
  document.addEventListener("focusin", (e) => { const el = target(e); if (el) show(el, 0); });
  document.addEventListener("focusout", hide);
  document.addEventListener("keydown", (e) => { if (e.key === "Escape") hide(); });
  window.addEventListener("scroll", hide, { passive: true });
  // Touch: a tap on a plain label shows its tip for a few seconds (links and buttons keep working normally).
  document.addEventListener("click", (e) => {
    const el = target(e);
    if (!el || !matchMedia("(hover: none)").matches) return;
    if (el.closest("a, button, [role=button], input, select")) return;
    show(el, 0);
    setTimeout(() => { if (current === el) hide(); }, 4000);
  });
}
