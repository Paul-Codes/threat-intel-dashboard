// The "threat core": a slowly turning faceted crystal inside a ring, with a
// drifting particle field. Pure decoration, drawn with three.js (WebGL).
import * as THREE from "./vendor/three-0.160.0.module.min.js";  // served from this site (see vendor/README.md)

// isActive(): false while the overview is off screen, so the loop stops (saves battery).
export function startCore(canvas, { reduced = false, isActive = () => true } = {}) {
  let running = false;
  let renderer;
  try {
    renderer = new THREE.WebGLRenderer({ canvas, antialias: true, alpha: true });
  } catch {
    return { pulse() {} }; // no WebGL: the 2D streams still render
  }
  renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
  const scene = new THREE.Scene();
  const camera = new THREE.PerspectiveCamera(40, 1, 0.1, 100);
  camera.position.set(0, 0, 9);

  // Crystal
  const geo = new THREE.OctahedronGeometry(1, 0);
  geo.scale(0.82, 1.25, 0.82);
  const crystal = new THREE.Mesh(
    geo,
    new THREE.MeshStandardMaterial({
      color: 0xb7a2ff, emissive: 0x3b1f86, emissiveIntensity: 0.9,
      roughness: 0.18, metalness: 0.35, flatShading: true, transparent: true, opacity: 0.94,
    })
  );
  const edges = new THREE.LineSegments(
    new THREE.EdgesGeometry(geo),
    new THREE.LineBasicMaterial({ color: 0xffb3e3, transparent: true, opacity: 0.85, blending: THREE.AdditiveBlending })
  );
  crystal.add(edges);
  scene.add(crystal);

  // Inner glow
  const glowTex = (() => {
    const c = document.createElement("canvas");
    c.width = c.height = 128;
    const g = c.getContext("2d");
    const grad = g.createRadialGradient(64, 64, 0, 64, 64, 64);
    grad.addColorStop(0, "rgba(255,140,220,0.9)");
    grad.addColorStop(0.35, "rgba(160,110,255,0.35)");
    grad.addColorStop(1, "rgba(0,0,0,0)");
    g.fillStyle = grad;
    g.fillRect(0, 0, 128, 128);
    return new THREE.CanvasTexture(c);
  })();
  const glow = new THREE.Sprite(new THREE.SpriteMaterial({ map: glowTex, blending: THREE.AdditiveBlending, depthWrite: false }));
  glow.scale.set(4.2, 4.2, 1);
  scene.add(glow);

  // Rings
  const ringGroup = new THREE.Group();
  const ringMat = (opacity) => new THREE.LineBasicMaterial({ color: 0xa184ff, transparent: true, opacity });
  const circle = (r, segs = 160) => {
    const pts = [];
    for (let i = 0; i <= segs; i++) {
      const a = (i / segs) * Math.PI * 2;
      pts.push(new THREE.Vector3(Math.cos(a) * r, Math.sin(a) * r, 0));
    }
    return new THREE.BufferGeometry().setFromPoints(pts);
  };
  ringGroup.add(new THREE.Line(circle(2.05), ringMat(0.9)));
  ringGroup.add(new THREE.Line(circle(2.18), ringMat(0.25)));
  const ticks = [];
  for (let i = 0; i < 72; i++) {
    const a = (i / 72) * Math.PI * 2, r1 = 2.18, r2 = i % 6 === 0 ? 2.34 : 2.25;
    ticks.push(new THREE.Vector3(Math.cos(a) * r1, Math.sin(a) * r1, 0), new THREE.Vector3(Math.cos(a) * r2, Math.sin(a) * r2, 0));
  }
  const tickLines = new THREE.LineSegments(new THREE.BufferGeometry().setFromPoints(ticks), ringMat(0.5));
  ringGroup.add(tickLines);
  scene.add(ringGroup);

  // Particle field
  const N = 1400;
  const pos = new Float32Array(N * 3), col = new Float32Array(N * 3);
  const pink = new THREE.Color(0xff4fb0), violet = new THREE.Color(0xa184ff);
  for (let i = 0; i < N; i++) {
    const r = 2.6 + Math.random() * 9, th = Math.random() * Math.PI * 2, ph = Math.acos(2 * Math.random() - 1);
    pos[i * 3] = r * Math.sin(ph) * Math.cos(th);
    pos[i * 3 + 1] = r * Math.sin(ph) * Math.sin(th) * 0.6;
    pos[i * 3 + 2] = r * Math.cos(ph) - 3;
    const c = Math.random() < 0.55 ? pink : violet;
    col.set([c.r, c.g, c.b], i * 3);
  }
  const pgeo = new THREE.BufferGeometry();
  pgeo.setAttribute("position", new THREE.BufferAttribute(pos, 3));
  pgeo.setAttribute("color", new THREE.BufferAttribute(col, 3));
  const field = new THREE.Points(pgeo, new THREE.PointsMaterial({
    size: 0.035, vertexColors: true, transparent: true, opacity: 0.75, blending: THREE.AdditiveBlending, depthWrite: false,
  }));
  scene.add(field);

  scene.add(new THREE.AmbientLight(0x6a4aa0, 0.8));
  const l1 = new THREE.PointLight(0xff4fb0, 40, 20); l1.position.set(3, 2, 4); scene.add(l1);
  const l2 = new THREE.PointLight(0x7f6bff, 40, 20); l2.position.set(-3, -2, 3); scene.add(l2);

  function resize() {
    const w = canvas.clientWidth, h = canvas.clientHeight;
    if (!w || !h) return;
    renderer.setSize(w, h, false);
    camera.aspect = w / h;
    // Keep the core roughly the same pixel size on any screen.
    const target = Math.min(h * 0.34, w * 0.3);
    camera.position.z = (2.4 * h) / (2 * Math.tan((camera.fov * Math.PI) / 360) * target);
    camera.updateProjectionMatrix();
  }
  new ResizeObserver(resize).observe(canvas);
  resize();

  let pulseT = 0;
  const clock = new THREE.Clock();
  function frame() {
    const t = clock.getElapsedTime();
    if (!reduced) {
      crystal.rotation.y = t * 0.35;
      crystal.rotation.x = Math.sin(t * 0.3) * 0.15;
      ringGroup.rotation.z = -t * 0.05;
      tickLines.rotation.z = t * 0.12;
      field.rotation.y = t * 0.015;
    }
    pulseT = Math.max(0, pulseT - 0.02);
    const s = 1 + Math.sin(t * 1.6) * 0.04 + pulseT * 0.25;
    glow.scale.set(4.2 * s, 4.2 * s, 1);
    crystal.material.emissiveIntensity = 0.85 + pulseT;
    renderer.render(scene, camera);
    if (!document.hidden && isActive()) requestAnimationFrame(frame);
    else running = false;
  }
  const resume = () => { if (!running && !document.hidden && isActive()) { running = true; requestAnimationFrame(frame); } };
  document.addEventListener("visibilitychange", resume);
  resume();
  return { pulse() { pulseT = 1; }, resume };
}
