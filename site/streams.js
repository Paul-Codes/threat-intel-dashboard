// 2D overlay: the pink starburst around the core and the particle streams that
// flow from the core to each entity card. Stronger entities get brighter,
// busier streams. Hovering a card draws its correlations to other cards.

const TAU = Math.PI * 2;

export function startStreams(canvas, stage, { reduced = false, isActive = () => true } = {}) {
  let running = false;
  const ctx = canvas.getContext("2d");
  let W = 0, H = 0, dpr = 1, cx = 0, cy = 0, ringR = 0;
  let targets = []; // {el, color, weight, key}
  let links = [];   // [{a, b, w}] between card keys, shown on hover
  let focusKey = null;
  let spikes = [], bundles = [];

  function resize() {
    dpr = Math.min(window.devicePixelRatio || 1, 2);
    W = stage.clientWidth; H = stage.clientHeight;
    canvas.width = W * dpr; canvas.height = H * dpr;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    cx = W / 2; cy = H / 2;
    ringR = Math.min(H * 0.34, W * 0.3) * (2.05 / 2.4) * 1.0;
    buildSpikes();
    buildBundles();
  }

  function buildSpikes() {
    spikes = [];
    const n = W < 720 ? 260 : 700;
    for (let i = 0; i < n; i++) {
      const a = Math.random() * TAU;
      spikes.push({
        a, len: 16 + Math.pow(Math.random(), 1.8) * Math.min(W, H) * 0.5,
        phase: Math.random() * TAU, speed: 0.4 + Math.random() * 1.6,
        hue: Math.random() < 0.65 ? "pink" : "violet", w: Math.random() < 0.12 ? 1.2 : 0.6,
      });
    }
  }

  function cardAnchor(el) {
    const r = el.getBoundingClientRect(), s = stage.getBoundingClientRect();
    const x = r.left - s.left + r.width / 2, y = r.top - s.top + r.height / 2;
    // Point on the card edge facing the core.
    const dx = cx - x, dy = cy - y;
    const tx = Math.abs(dx) > 1e-3 ? (r.width / 2) / Math.abs(dx) : Infinity;
    const ty = Math.abs(dy) > 1e-3 ? (r.height / 2) / Math.abs(dy) : Infinity;
    const t = Math.min(tx, ty, 1);
    return { x: x + dx * t, y: y + dy * t, cxm: x, cym: y };
  }

  function buildBundles() {
    bundles = targets.map((t) => {
      const anchor = cardAnchor(t.el);
      const ang = Math.atan2(anchor.y - cy, anchor.x - cx);
      const n = 4 + Math.round(t.weight * 10);
      const lines = [];
      for (let i = 0; i < n; i++) {
        const spread = (Math.random() - 0.5) * 0.5;
        const sx = cx + Math.cos(ang + spread) * ringR, sy = cy + Math.sin(ang + spread) * ringR;
        const mx = (sx + anchor.x) / 2, my = (sy + anchor.y) / 2;
        const nx = -(anchor.y - sy), ny = anchor.x - sx, nl = Math.hypot(nx, ny) || 1;
        const off = (Math.random() - 0.5) * 70;
        lines.push({
          sx, sy, ex: anchor.x + (Math.random() - 0.5) * 18, ey: anchor.y + (Math.random() - 0.5) * 10,
          qx: mx + (nx / nl) * off, qy: my + (ny / nl) * off, phase: Math.random(),
          speed: 0.08 + Math.random() * 0.18,
        });
      }
      return { t, anchor, lines };
    });
  }

  const quad = (l, u) => {
    const v = 1 - u;
    return [v * v * l.sx + 2 * v * u * l.qx + u * u * l.ex, v * v * l.sy + 2 * v * u * l.qy + u * u * l.ey];
  };

  let last = performance.now(), time = 0;
  function frame(now) {
    const dt = Math.min(0.05, (now - last) / 1000); last = now;
    if (!reduced) time += dt;
    ctx.clearRect(0, 0, W, H);
    ctx.globalCompositeOperation = "lighter";

    // starburst
    for (const s of spikes) {
      const flicker = 0.55 + 0.45 * Math.sin(time * s.speed + s.phase);
      const r0 = ringR * 1.02, r1 = r0 + s.len * (0.75 + 0.25 * flicker);
      const c = Math.cos(s.a), sn = Math.sin(s.a);
      const g = ctx.createLinearGradient(cx + c * r0, cy + sn * r0, cx + c * r1, cy + sn * r1);
      const col = s.hue === "pink" ? "255,79,176" : "161,132,255";
      g.addColorStop(0, `rgba(${col},${0.8 * flicker})`);
      g.addColorStop(0.35, `rgba(${col},${0.35 * flicker})`);
      g.addColorStop(1, `rgba(${col},0)`);
      ctx.strokeStyle = g; ctx.lineWidth = s.w;
      ctx.beginPath(); ctx.moveTo(cx + c * r0, cy + sn * r0); ctx.lineTo(cx + c * r1, cy + sn * r1); ctx.stroke();
    }

    // streams to cards
    for (const b of bundles) {
      const dim = focusKey && focusKey !== b.t.key && !links.some((l) => (l.a === focusKey && l.b === b.t.key) || (l.b === focusKey && l.a === b.t.key));
      const alpha = (0.12 + b.t.weight * 0.35) * (dim ? 0.25 : 1);
      ctx.strokeStyle = hexA(b.t.color, alpha);
      ctx.lineWidth = 0.7;
      for (const l of b.lines) {
        ctx.beginPath(); ctx.moveTo(l.sx, l.sy); ctx.quadraticCurveTo(l.qx, l.qy, l.ex, l.ey); ctx.stroke();
        const u = (l.phase + time * l.speed) % 1;
        const [px, py] = quad(l, u);
        ctx.fillStyle = hexA(b.t.color, dim ? 0.2 : 0.95);
        ctx.beginPath(); ctx.arc(px, py, 1.4, 0, TAU); ctx.fill();
      }
    }

    // correlations of the hovered card
    if (focusKey) {
      const byKey = Object.fromEntries(bundles.map((b) => [b.t.key, b]));
      const from = byKey[focusKey];
      if (from) {
        for (const l of links) {
          const other = l.a === focusKey ? l.b : l.b === focusKey ? l.a : null;
          if (!other || !byKey[other]) continue;
          const to = byKey[other];
          ctx.strokeStyle = "rgba(255,255,255,0.75)";
          ctx.lineWidth = Math.min(3, 0.8 + l.w * 0.5);
          ctx.setLineDash([4, 4]);
          ctx.lineDashOffset = -time * 30;
          ctx.beginPath(); ctx.moveTo(from.anchor.cxm, from.anchor.cym); ctx.lineTo(to.anchor.cxm, to.anchor.cym); ctx.stroke();
          ctx.setLineDash([]);
        }
      }
    }
    ctx.globalCompositeOperation = "source-over";
    if (!document.hidden && isActive()) requestAnimationFrame(frame);
    else running = false;
  }
  const resume = () => {
    if (!running && !document.hidden && isActive()) { running = true; last = performance.now(); requestAnimationFrame(frame); }
  };

  new ResizeObserver(resize).observe(stage);
  document.addEventListener("visibilitychange", resume);
  resize();
  resume();

  return {
    setTargets(list, edgeList) { targets = list; links = edgeList; buildBundles(); },
    relayout() { buildBundles(); },
    resume,
    focus(key) { focusKey = key; },
  };
}

function hexA(hex, a) {
  const n = parseInt(hex.slice(1), 16);
  return `rgba(${(n >> 16) & 255},${(n >> 8) & 255},${n & 255},${a.toFixed(3)})`;
}
