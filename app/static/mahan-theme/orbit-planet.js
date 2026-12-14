// Mahan-Orbit sign-in planet: a sphere of coloured dots turning on its axis, satellites passing in front of and
// behind it, and now and then a comet landing on it. No dependencies. Pauses when the tab is hidden; still with
// "reduce motion". Use: const stop = mountOrbitPlanet(canvas, { x: .5, y: .44, size: .21 }); … stop();
// x, y = centre as a share of the canvas width / height; size = radius as a share of the shorter side.
const PALETTE = ["#5c67f7", "#22d3ee", "#a78bfa", "#fbbf24", "#f472b6", "#34d399"];

export function mountOrbitPlanet(c, opts = {}) {
  const ctx = c.getContext("2d");
  if (!ctx) return () => {};
  const place = typeof opts === "function" ? opts : () => opts;
  const still = matchMedia("(prefers-reduced-motion: reduce)").matches;
  const gauss = () => { let u = 0; for (let i = 0; i < 4; i++) u += Math.random(); return (u - 2) / 2; };
  const dots = [];
  const add = (g, born = -99) => dots.push({ lat: Math.asin(Math.random() * 2 - 1) * 0.93, lon: g * Math.PI / 3 + gauss() * 0.6, g, s: 1 + Math.random() * 1.3, ph: Math.random() * 6.3, born });
  for (let i = 0; i < 1800; i++) add(i % 6);
  const sats = [{ r: 1.42, tilt: -0.32, speed: 0.42, ph: 0.4, size: 4, color: "#e6e9ff" }, { r: 1.7, tilt: 0.22, speed: -0.3, ph: 2.2, size: 3.4, color: "#22d3ee" }, { r: 2.0, tilt: -0.1, speed: 0.22, ph: 4.1, size: 3, color: "#a78bfa" }];
  let comets = [], w = 0, h = 0, raf = 0, lastComet = 0;
  const t0 = performance.now() / 1000;
  const ease = (x) => 1 - Math.pow(1 - Math.min(1, Math.max(0, x)), 3);
  const size = () => {
    const r = c.getBoundingClientRect(), dpr = Math.min(2, window.devicePixelRatio || 1);
    w = r.width; h = r.height;
    c.width = Math.max(1, Math.round(w * dpr)); c.height = Math.max(1, Math.round(h * dpr));
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    if (still) frame();
  };
  function frame() {
    const now = performance.now() / 1000, t = still ? 0 : now - t0;
    const p = place(w, h);
    ctx.clearRect(0, 0, w, h);
    const cx = w * (p.x ?? 0.5), cy = h * (p.y ?? 0.44), R = Math.min(w, h) * (p.size ?? 0.21), rot = t * 0.25, tilt = 0.38, ct = Math.cos(tilt), st = Math.sin(tilt);
    const intro = still ? 1 : ease(t / 1.6);
    const halo = ctx.createRadialGradient(cx, cy, R * 0.6, cx, cy, R * 2.2);
    halo.addColorStop(0, "rgba(92,103,247,0.38)"); halo.addColorStop(0.45, "rgba(34,211,238,0.08)"); halo.addColorStop(1, "rgba(0,0,0,0)");
    ctx.fillStyle = halo; ctx.fillRect(0, 0, w, h);
    const satAt = (s) => {
      const a = s.ph + t * s.speed, ex = Math.cos(a) * R * s.r, ey = Math.sin(a) * R * s.r * 0.27;
      return { x: cx + ex * Math.cos(s.tilt) - ey * Math.sin(s.tilt), y: cy + ex * Math.sin(s.tilt) + ey * Math.cos(s.tilt), front: Math.sin(a) > 0 };
    };
    for (const s of sats) {
      ctx.save(); ctx.translate(cx, cy); ctx.rotate(s.tilt); ctx.beginPath(); ctx.ellipse(0, 0, R * s.r, R * s.r * 0.27, 0, 0, Math.PI * 2);
      ctx.strokeStyle = "rgba(148,163,255,0.16)"; ctx.lineWidth = 1.2; ctx.stroke(); ctx.restore();
    }
    const drawSat = (s, q) => {
      ctx.beginPath(); ctx.arc(q.x, q.y, s.size, 0, Math.PI * 2);
      ctx.fillStyle = s.color; ctx.globalAlpha = q.front ? 1 : 0.4; ctx.shadowColor = s.color; ctx.shadowBlur = 14; ctx.fill(); ctx.shadowBlur = 0; ctx.globalAlpha = 1;
    };
    const pos = sats.map((s) => ({ s, q: satAt(s) }));
    for (const { s, q } of pos) if (!q.front) drawSat(s, q);
    const body = ctx.createRadialGradient(cx - R * 0.35, cy - R * 0.4, R * 0.1, cx, cy, R);
    body.addColorStop(0, "rgba(44,53,127,0.95)"); body.addColorStop(0.7, "rgba(13,19,54,0.97)"); body.addColorStop(1, "rgba(7,11,31,1)");
    ctx.beginPath(); ctx.arc(cx, cy, R * intro, 0, Math.PI * 2); ctx.fillStyle = body; ctx.fill();
    const age = now - t0;
    for (const d of dots) {
      const lon = d.lon + rot, cl = Math.cos(d.lat), x = cl * Math.sin(lon), y = Math.sin(d.lat), z = cl * Math.cos(lon);
      const y2 = y * ct - z * st, z2 = y * st + z * ct;
      if (z2 < -0.05) continue;
      const fresh = still ? 0 : Math.max(0, 1 - (age - d.born) / 1.5);
      const depth = (z2 + 1) / 2, tw = still ? 1 : 0.75 + 0.25 * Math.sin(t * 2 + d.ph);
      ctx.globalAlpha = (0.25 + 0.75 * depth) * tw; ctx.fillStyle = fresh > 0 ? "#ffffff" : PALETTE[d.g];
      const sz = d.s * (0.6 + depth * 0.9) * (1 + fresh);
      ctx.fillRect(cx + x * R * intro - sz / 2, cy - y2 * R * intro - sz / 2, sz, sz);
    }
    ctx.globalAlpha = 1;
    ctx.beginPath(); ctx.arc(cx, cy, R * intro, 0, Math.PI * 2); ctx.strokeStyle = "rgba(124,134,255,0.45)"; ctx.lineWidth = 1.4; ctx.stroke();
    for (const { s, q } of pos) if (q.front) drawSat(s, q);
    if (!still && now - lastComet > 3.2) { lastComet = now; comets.push({ a: -Math.PI / 2 + (Math.random() - 0.5) * 2.4, start: now, g: Math.floor(Math.random() * 6), landed: false }); }
    comets = comets.filter((m) => {
      const k = (now - m.start) / 1.3;
      if (k > 1.6) return false;
      const color = PALETTE[m.g];
      const surf = { x: cx + Math.cos(m.a) * R * 0.97, y: cy + Math.sin(m.a) * R * 0.97 }, far = { x: cx + Math.cos(m.a) * Math.max(w, h) * 0.7, y: cy + Math.sin(m.a) * Math.max(w, h) * 0.7 };
      if (k <= 1) {
        const e = ease(k), x = far.x + (surf.x - far.x) * e, y = far.y + (surf.y - far.y) * e, tl = Math.max(0, e - 0.16);
        const tx = far.x + (surf.x - far.x) * tl, ty = far.y + (surf.y - far.y) * tl, g = ctx.createLinearGradient(tx, ty, x, y);
        g.addColorStop(0, "rgba(0,0,0,0)"); g.addColorStop(1, color); ctx.strokeStyle = g; ctx.lineWidth = 2.4; ctx.beginPath(); ctx.moveTo(tx, ty); ctx.lineTo(x, y); ctx.stroke();
        ctx.beginPath(); ctx.arc(x, y, 3, 0, Math.PI * 2); ctx.fillStyle = "#fff"; ctx.shadowColor = color; ctx.shadowBlur = 14; ctx.fill(); ctx.shadowBlur = 0;
      } else {
        if (!m.landed) {
          m.landed = true;
          for (let i = 0; i < 6; i++) add(m.g, age);
          while (dots.length > 1900) { const at = dots.findIndex((d) => d.born > -99); dots.splice(at >= 0 ? at : 0, 1); }
        }
        const r = (k - 1) / 0.6;
        ctx.beginPath(); ctx.arc(surf.x, surf.y, 4 + r * 28, 0, Math.PI * 2); ctx.strokeStyle = color; ctx.globalAlpha = Math.max(0, 1 - r); ctx.lineWidth = 1.5; ctx.stroke(); ctx.globalAlpha = 1;
      }
      return true;
    });
  }
  const loop = () => { raf = 0; if (document.hidden) return; frame(); raf = requestAnimationFrame(loop); };
  const kick = () => { if (still) { frame(); return; } if (!raf && !document.hidden) raf = requestAnimationFrame(loop); };
  const ro = new ResizeObserver(size); ro.observe(c); size();
  document.addEventListener("visibilitychange", kick); kick();
  return () => { cancelAnimationFrame(raf); ro.disconnect(); document.removeEventListener("visibilitychange", kick); };
}
