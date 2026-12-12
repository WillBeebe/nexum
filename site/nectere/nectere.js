'use strict';
/* ========================================================================= *
 * NECTERE v1.2.3 — Verbatim AGY Plugin Elemental SVGs, 3D Gyro Atoms,       *
 * Living ASCII Plasma Flow-Field, and Interactive Sections 01–05.           *
 * Zero external dependencies.                                               *
 * ========================================================================= */
(() => {
  const SVG_NS = 'http://www.w3.org/2000/svg';

  const prefersReducedMotion = () => Boolean(
    typeof window.matchMedia === 'function' && window.matchMedia('(prefers-reduced-motion: reduce)').matches
  );

  // =========================================================================
  // 1. VERBATIM ELEMENT_PLASMA & MODEL CATALOG (from plugins/nectere)
  // =========================================================================
  const ELEMENT_PLASMA = {
    h:            { z: 1,  shells: [1],               colors: ['#f43f5e', '#38bdf8', '#ffe4e6'] },
    he:           { z: 2,  shells: [2],               colors: ['#fbbf24', '#fb923c', '#fef3c7'] },
    li:           { z: 3,  shells: [2, 1],            colors: ['#e11d48', '#fb7185', '#ffe4e6'] },
    b:            { z: 5,  shells: [2, 3],            colors: ['#22c55e', '#4ade80', '#dcfce7'] },
    c:            { z: 6,  shells: [2, 4],            colors: ['#2dd4bf', '#38bdf8', '#ccfbf1'] },
    ne:           { z: 10, shells: [2, 8],            colors: ['#ff5722', '#ff9800', '#fff3c4'] },
    si:           { z: 14, shells: [2, 8, 4],         colors: ['#93c5fd', '#818cf8', '#eff6ff'] },
    ar:           { z: 18, shells: [2, 8, 8],         colors: ['#a855f7', '#6366f1', '#f3e8ff'] },
    ti:           { z: 22, shells: [2, 8, 10, 2],     colors: ['#60a5fa', '#38bdf8', '#f8fafc'] },
    ga:           { z: 31, shells: [2, 8, 18, 3],     colors: ['#8b5cf6', '#c084fc', '#ede9fe'] },
    kr:           { z: 36, shells: [2, 8, 18, 8],     colors: ['#34d399', '#c084fc', '#f0fdf4'] },
    xe:           { z: 54, shells: [2, 8, 18, 18, 8], colors: ['#818cf8', '#38bdf8', '#eef2ff'] },
    'pro-next':   { z: 4,  shells: [4], core: 'nova',      colors: ['#f59e0b', '#fde047', '#fffbeb'] },
    'flash-next': { z: 5,  shells: [5], core: 'bolt',      colors: ['#fb923c', '#fde047', '#fffbeb'] },
    'flash-lite': { z: 4,  shells: [4], core: 'bolt',      colors: ['#14b8a6', '#5eead4', '#f0fdfa'] },
    '3p':         { z: 6,  shells: [6], core: 'starburst', colors: ['#e07a5f', '#f4a261', '#fff5eb'] },
    electron:     { z: 1,  shells: [1], core: 'nucleus',   colors: ['#06b6d4', '#38bdf8', '#ecfeff'] },
    gluon:        { z: 3,  shells: [3], core: 'nucleus',   colors: ['#10b981', '#38bdf8', '#ecfdf5'] },
  };

  const ELEMENT_CATALOG = [
    { key: 'h',          tone: 'h',     kind: 'element',    symbol: 'H',  atomicNum: 1,  name: 'Hydrogen',   tag: 'hydro',  role: 'Z=1 · Complex worker' },
    { key: 'ne',         tone: 'ne',    kind: 'element',    symbol: 'Ne', atomicNum: 10, name: 'Neon',       tag: 'neon',   role: 'Z=10 · Coordinator / Critical' },
    { key: 'kr',         tone: 'kr',    kind: 'element',    symbol: 'Kr', atomicNum: 36, name: 'Krypton',    tag: 'kr',     role: 'Z=36 · Default plasma grid' },
    { key: 'ti',         tone: 'ti',    kind: 'element',    symbol: 'Ti', atomicNum: 22, name: 'Titanium',   tag: 'ti',     role: 'Z=22 · Systems & integration' },
    { key: 'ar',         tone: 'ar',    kind: 'element',    symbol: 'Ar', atomicNum: 18, name: 'Argon',      tag: 'ar',     role: 'Z=18 · Sealed Accord gate' },
    { key: 'xe',         tone: 'xe',    kind: 'element',    symbol: 'Xe', atomicNum: 54, name: 'Xenon',      tag: 'xe',     role: 'Z=54 · Heavy 64c mesh track' },
    { key: 'c',          tone: 'c',     kind: 'element',    symbol: 'C',  atomicNum: 6,  name: 'Carbon',     tag: 'c',      role: 'Z=6 · Core scaffold' },
    { key: 'pro-next',   tone: 'pro',   kind: 'pro-next',   symbol: '✦',  atomicNum: '', name: 'Pro Next',   tag: 'pro',    role: 'Octagon Nova · BuildBroker' },
    { key: 'flash-next', tone: 'flash', kind: 'flash-next', symbol: '⚡', atomicNum: '', name: 'Flash Next', tag: 'flash',  role: 'Wide / Verifier sweep' },
    { key: 'flash-lite', tone: 'lite',  kind: 'flash-next', symbol: '⚡', atomicNum: '', name: 'Flash Lite', tag: 'lite',   role: 'Ultra-fast docs & triage' },
    { key: '3p',         tone: '3p',    kind: '3p',         symbol: 'Op', atomicNum: '', name: 'Opus 5.5',   tag: 'opus',   role: 'Cross-family witness (3P)' },
  ];
  const BY_KEY = Object.fromEntries(ELEMENT_CATALOG.map((x) => [x.key, x]));

  // =========================================================================
  // 2. VERBATIM SVG PATH GENERATORS (from 04_graph.js)
  // =========================================================================
  const NUM_GLYPHS_3X5 = {
    0: [7, 5, 5, 5, 7], 1: [2, 6, 2, 2, 7], 2: [7, 1, 7, 4, 7], 3: [7, 1, 7, 1, 7], 4: [5, 5, 7, 1, 1],
    5: [7, 4, 7, 1, 7], 6: [7, 4, 7, 5, 7], 7: [7, 1, 1, 1, 1], 8: [7, 5, 7, 5, 7], 9: [7, 5, 7, 1, 7],
  };
  function bitmapNumPath(numStr, startX, startY, s = 0.8) {
    let d = '';
    let cx = startX;
    for (const ch of String(numStr ?? '').trim()) {
      const rows = NUM_GLYPHS_3X5[ch];
      if (!rows) continue;
      rows.forEach((bits, r) => {
        for (let c = 0; c < 3; c++) {
          if (bits & (1 << (2 - c))) d += `M${(cx + c * s).toFixed(2)},${(startY + r * s).toFixed(2)}h${s}v${s}h-${s}z`;
        }
      });
      cx += 4 * s;
    }
    return d;
  }
  function novaPath(cx, cy, r, pinch = 0.27) {
    const d = r * pinch * Math.SQRT1_2;
    const f = (v) => v.toFixed(2);
    return `M ${cx} ${cy - r} L ${f(cx + d)} ${f(cy - d)} L ${cx + r} ${cy} L ${f(cx + d)} ${f(cy + d)} `
      + `L ${cx} ${cy + r} L ${f(cx - d)} ${f(cy + d)} L ${cx - r} ${cy} L ${f(cx - d)} ${f(cy - d)} Z`;
  }
  function boltPath(x, y, w, h) {
    const p = (fx, fy) => `${(x + fx * w).toFixed(2)},${(y + fy * h).toFixed(2)}`;
    return `M${p(0.58, 0)} L${p(0, 0.56)} L${p(0.45, 0.56)} L${p(0.36, 1)} L${p(1, 0.42)} L${p(0.54, 0.42)}Z`;
  }
  const OCT_PTS = '7,1.1 17,1.1 22.9,7 22.9,17 17,22.9 7,22.9 1.1,17 1.1,7';
  const OCT_SHEEN = '8.1,3.2 15.9,3.2 20.8,8.1 20.8,15.9 15.9,20.8 8.1,20.8 3.2,15.9 3.2,8.1';

  function svgEl(tag, attrs = {}, txt) {
    const el = typeof document.createElementNS === 'function'
      ? document.createElementNS(SVG_NS, tag)
      : document.createElement(tag);
    for (const [k, v] of Object.entries(attrs)) if (v != null) el.setAttribute(k, String(v));
    if (txt !== undefined) el.textContent = txt;
    return el;
  }

  function glyphInner(id) {
    if (id === 'g-running') {
      return '<circle cx="6" cy="6" r="4.1" fill="none" stroke="currentColor" stroke-width="1.35" opacity="0.24"/>'
        + '<path class="glyph-spinner-arc" d="M6 1.9A4.1 4.1 0 1 1 2.2 7.5" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/>'
        + '<circle class="glyph-spinner-static" cx="6" cy="6" r="1.8" fill="currentColor"/>';
    }
    if (id === 'g-superseded') {
      return '<path d="M2.5 3.2V6.6C2.5 7.4 3.1 8 3.9 8H9.2" fill="none" stroke="currentColor" stroke-width="1.45" stroke-linecap="round" stroke-linejoin="round"/>'
        + '<path d="M7.1 5.8L9.5 8L7.1 10.2" fill="none" stroke="currentColor" stroke-width="1.45" stroke-linecap="round" stroke-linejoin="round"/>';
    }
    if (id === 'g-hold') {
      return '<circle cx="6" cy="6" r="4.3" fill="none" stroke="currentColor" stroke-width="1.25" opacity="0.55"/>'
        + '<line x1="4.6" y1="4.1" x2="4.6" y2="7.9" stroke="currentColor" stroke-width="1.45" stroke-linecap="round"/>'
        + '<line x1="7.4" y1="4.1" x2="7.4" y2="7.9" stroke="currentColor" stroke-width="1.45" stroke-linecap="round"/>';
    }
    return `<use href="#${id}"/>`;
  }
  function glyphSvg(id, size = 12) {
    return `<svg class="glyph" width="${size}" height="${size}" viewBox="0 0 12 12" aria-hidden="true">${glyphInner(id)}</svg>`;
  }

  // =========================================================================
  // 3. VERBATIM 3D GYROSCOPIC PRECESSION ENGINE (from 04_graph.js)
  // =========================================================================
  const GYRO_PLANES_PRESET = {
    h: [{ rFrac: 0.35, count: 1, tiltX: 0.98, tiltZ: -0.52, speed: 2.35, prec: 0.22, lum: 1.0, outer: true }],
    ne: [
      { rFrac: 0.175, count: 2, tiltX: 1.10, tiltZ: 0.20, speed: 3.1, prec: -0.18, lum: 0.60, outer: false },
      { rFrac: 0.365, count: 4, tiltX: 0.92, tiltZ: -0.68, speed: 1.55, prec: 0.14, lum: 1.0, outer: true },
      { rFrac: 0.365, count: 4, tiltX: 0.92, tiltZ: 0.89, speed: -1.55, prec: 0.14, lum: 1.0, outer: true },
    ],
    ti: [
      { rFrac: 0.120, count: 2, tiltX: 1.05, tiltZ: 0.0, speed: 3.6, prec: -0.20, lum: 0.38, outer: false },
      { rFrac: 0.205, count: 4, tiltX: 0.88, tiltZ: 0.55, speed: 2.35, prec: 0.12, lum: 0.50, outer: false },
      { rFrac: 0.205, count: 4, tiltX: 0.88, tiltZ: -1.02, speed: -2.35, prec: 0.12, lum: 0.50, outer: false },
      { rFrac: 0.305, count: 5, tiltX: 0.96, tiltZ: -0.45, speed: 1.65, prec: -0.10, lum: 0.76, outer: false },
      { rFrac: 0.305, count: 5, tiltX: 0.96, tiltZ: 1.12, speed: -1.65, prec: -0.10, lum: 0.76, outer: false },
      { rFrac: 0.395, count: 2, tiltX: 0.78, tiltZ: 0.28, speed: 1.15, prec: 0.16, lum: 1.0, outer: true },
    ],
    kr: [
      { rFrac: 0.110, count: 2, tiltX: 1.08, tiltZ: 0.10, speed: 3.8, prec: -0.22, lum: 0.30, outer: false },
      { rFrac: 0.190, count: 4, tiltX: 0.92, tiltZ: 0.40, speed: 2.5, prec: 0.14, lum: 0.42, outer: false },
      { rFrac: 0.190, count: 4, tiltX: 0.92, tiltZ: 0.40 + Math.PI / 2, speed: -2.5, prec: 0.14, lum: 0.42, outer: false },
      { rFrac: 0.295, count: 6, tiltX: 0.96, tiltZ: 0.0, speed: 1.65, prec: -0.10, lum: 0.68, outer: false },
      { rFrac: 0.295, count: 6, tiltX: 0.96, tiltZ: Math.PI / 3, speed: -1.65, prec: -0.10, lum: 0.68, outer: false },
      { rFrac: 0.295, count: 6, tiltX: 0.96, tiltZ: 2 * Math.PI / 3, speed: 1.65, prec: -0.10, lum: 0.68, outer: false },
      { rFrac: 0.395, count: 4, tiltX: 0.84, tiltZ: -0.58, speed: 1.15, prec: 0.13, lum: 1.0, outer: true },
      { rFrac: 0.395, count: 4, tiltX: 0.84, tiltZ: -0.58 + Math.PI / 2, speed: -1.15, prec: 0.13, lum: 1.0, outer: true },
    ],
    xe: [
      { rFrac: 0.095, count: 2, tiltX: 1.06, tiltZ: 0.15, speed: 4.1, prec: -0.24, lum: 0.24, outer: false },
      { rFrac: 0.160, count: 4, tiltX: 0.90, tiltZ: 0.35, speed: 2.8, prec: 0.15, lum: 0.32, outer: false },
      { rFrac: 0.160, count: 4, tiltX: 0.90, tiltZ: 0.35 + Math.PI / 2, speed: -2.8, prec: 0.15, lum: 0.32, outer: false },
      { rFrac: 0.235, count: 6, tiltX: 0.98, tiltZ: 0.20, speed: 2.0, prec: -0.12, lum: 0.46, outer: false },
      { rFrac: 0.235, count: 6, tiltX: 0.98, tiltZ: 0.20 + Math.PI / 3, speed: -2.0, prec: -0.12, lum: 0.46, outer: false },
      { rFrac: 0.235, count: 6, tiltX: 0.98, tiltZ: 0.20 + 2 * Math.PI / 3, speed: 2.0, prec: -0.12, lum: 0.46, outer: false },
      { rFrac: 0.320, count: 6, tiltX: 0.92, tiltZ: 0.72, speed: -1.45, prec: 0.09, lum: 0.70, outer: false },
      { rFrac: 0.320, count: 6, tiltX: 0.92, tiltZ: 0.72 + Math.PI / 3, speed: 1.45, prec: 0.09, lum: 0.70, outer: false },
      { rFrac: 0.320, count: 6, tiltX: 0.92, tiltZ: 0.72 + 2 * Math.PI / 3, speed: -1.45, prec: 0.09, lum: 0.70, outer: false },
      { rFrac: 0.405, count: 4, tiltX: 0.82, tiltZ: -0.42, speed: 1.05, prec: -0.11, lum: 1.0, outer: true },
      { rFrac: 0.405, count: 4, tiltX: 0.82, tiltZ: -0.42 + Math.PI / 2, speed: -1.05, prec: -0.11, lum: 1.0, outer: true },
    ],
    'pro-next': [
      { rFrac: 0.37, count: 2, tiltX: 0.94, tiltZ: -0.78, speed: 2.2, prec: 0.16, lum: 1.0, outer: true },
      { rFrac: 0.37, count: 2, tiltX: 0.94, tiltZ: 0.78, speed: -2.2, prec: -0.16, lum: 1.0, outer: true },
    ],
    'flash-next': [
      { rFrac: 0.27, count: 2, tiltX: 1.04, tiltZ: 0.42, speed: -3.2, prec: -0.22, lum: 0.68, outer: false },
      { rFrac: 0.38, count: 3, tiltX: 0.86, tiltZ: -0.46, speed: 4.4, prec: 0.28, lum: 1.0, outer: true },
    ],
    'flash-lite': [
      { rFrac: 0.27, count: 2, tiltX: 1.02, tiltZ: 0.40, speed: -3.0, prec: -0.20, lum: 0.68, outer: false },
      { rFrac: 0.38, count: 2, tiltX: 0.86, tiltZ: -0.46, speed: 4.1, prec: 0.25, lum: 1.0, outer: true },
    ],
    '3p': [
      { rFrac: 0.365, count: 3, tiltX: 0.90, tiltZ: -0.52, speed: 1.75, prec: 0.14, lum: 1.0, outer: true },
      { rFrac: 0.365, count: 3, tiltX: 0.90, tiltZ: -0.52 + Math.PI / 2, speed: -1.75, prec: -0.14, lum: 1.0, outer: true },
    ],
  };

  function buildGyroPlanes(shells) {
    const arr = Array.isArray(shells) && shells.length ? shells : [2];
    const m = arr.length;
    const minR = m >= 5 ? 0.095 : (m === 4 ? 0.115 : (m === 3 ? 0.145 : (m === 2 ? 0.175 : 0.35)));
    const maxR = m === 1 ? 0.35 : 0.395;
    const out = [];
    for (let i = 0; i < m; i++) {
      const n = Math.max(1, arr[i] || 1);
      const frac = m === 1 ? 1 : (i / (m - 1));
      const rFrac = m === 1 ? 0.35 : (minR + frac * (maxR - minR));
      const outer = i === m - 1;
      const lum = outer ? 1.0 : Number((0.30 + 0.48 * Math.pow(frac, 1.35)).toFixed(2));
      const baseSpd = 3.5 - frac * 2.25;
      const prec = (i % 2 === 0 ? -1 : 1) * (0.20 - frac * 0.08);
      const tiltX = outer ? 0.88 : (0.94 + (i % 2) * 0.08);
      const baseZ = (i * 0.62) - 0.38;
      const k = n <= 3 ? 1 : (n <= 10 ? 2 : (n <= 18 ? 3 : 4));
      let rem = n;
      for (let p = 0; p < k; p++) {
        const cnt = Math.ceil(rem / (k - p));
        rem -= cnt;
        if (cnt <= 0) continue;
        out.push({ rFrac, count: cnt, tiltX, tiltZ: baseZ + (p * Math.PI) / k, speed: (p % 2 === 0 ? 1 : -1) * baseSpd, prec, lum, outer });
      }
    }
    return out;
  }

  const hexRgb = (hex) => {
    const h = String(hex || '#60a5fa').replace('#', '');
    return [parseInt(h.slice(0, 2), 16) || 96, parseInt(h.slice(2, 4), 16) || 165, parseInt(h.slice(4, 6), 16) || 250];
  };
  const rgbA = (rgb, a) => `rgba(${rgb[0]},${rgb[1]},${rgb[2]},${Math.max(0, Math.min(1, a)).toFixed(3)})`;
  const gyroSpecCache = new Map();
  function resolveGyroSpec(elKey) {
    const key = String(elKey || '').toLowerCase();
    if (gyroSpecCache.has(key)) return gyroSpecCache.get(key);
    const plasma = ELEMENT_PLASMA[key] || ELEMENT_PLASMA.ti;
    const [c1Hex, c2Hex, coreHex] = plasma.colors;
    const spec = {
      key,
      z: plasma.z || 10,
      coreType: plasma.core || 'nucleus',
      c1: hexRgb(c1Hex),
      c2: hexRgb(c2Hex),
      core: hexRgb(coreHex),
      coreHex,
      planes: GYRO_PLANES_PRESET[key] || buildGyroPlanes(plasma.shells),
    };
    gyroSpecCache.set(key, spec);
    return spec;
  }
  function gyroProject(r, theta, tiltX, tiltZ) {
    const x0 = r * Math.cos(theta), y0 = r * Math.sin(theta);
    const y1 = y0 * Math.cos(tiltX), z1 = y0 * Math.sin(tiltX);
    return { x: x0 * Math.cos(tiltZ) - y1 * Math.sin(tiltZ), y: x0 * Math.sin(tiltZ) + y1 * Math.cos(tiltZ), z: z1 };
  }
  function gyroRoundRect(ctx, x, y, w, h, r) {
    ctx.beginPath();
    if (typeof ctx.roundRect === 'function') { ctx.roundRect(x, y, w, h, r); return; }
    const rr = Math.min(r, w / 2, h / 2);
    ctx.moveTo(x + rr, y); ctx.arcTo(x + w, y, x + w, y + h, rr); ctx.arcTo(x + w, y + h, x, y + h, rr);
    ctx.arcTo(x, y + h, x, y, rr); ctx.arcTo(x, y, x + w, y, rr); ctx.closePath();
  }
  function liftPlasmaRgb(rgb, b) {
    if (b <= 1) return rgb;
    const lift = (b - 1) * 0.36;
    return [
      Math.min(255, Math.round(rgb[0] + (255 - rgb[0]) * lift)),
      Math.min(255, Math.round(rgb[1] + (255 - rgb[1]) * lift)),
      Math.min(255, Math.round(rgb[2] + (255 - rgb[2]) * lift)),
    ];
  }
  function drawGyroElectron(ctx, x, y, r, col, core, coreHex, alpha, glowMul) {
    ctx.save(); ctx.globalAlpha = Math.max(0.05, Math.min(1, alpha));
    const g = ctx.createRadialGradient(x, y, 0, x, y, r * glowMul);
    g.addColorStop(0, rgbA(core, 0.96)); g.addColorStop(0.38, rgbA(col, 0.72)); g.addColorStop(1, rgbA(col, 0));
    ctx.fillStyle = g; ctx.beginPath(); ctx.arc(x, y, r * glowMul, 0, Math.PI * 2); ctx.fill();
    ctx.fillStyle = coreHex; ctx.beginPath(); ctx.arc(x, y, r, 0, Math.PI * 2); ctx.fill();
    ctx.restore();
  }
  function drawGyroElement(ctx, s, spec, t, b) {
    const hi = Math.max(0, b - 1);
    const c1 = liftPlasmaRgb(spec.c1, b), c2 = liftPlasmaRgb(spec.c2, b);
    const { core, coreHex } = spec;
    const haloBoost = b <= 1 ? (0.72 + 0.28 * b) : (1 + hi * 0.32);
    const [cx, cy, pad, rad] = [s / 2, s / 2, s * 0.035, s * 0.20];

    ctx.save();
    gyroRoundRect(ctx, pad, pad, s - pad * 2, s - pad * 2, rad);
    ctx.fillStyle = '#090c14'; ctx.fill();
    const bgGrad = ctx.createRadialGradient(cx, cy, s * 0.04, cx, cy, s * 0.54);
    bgGrad.addColorStop(0, rgbA(c1, 0.17 * b)); bgGrad.addColorStop(0.68, rgbA(c2, 0.05 * b)); bgGrad.addColorStop(1, rgbA(c1, 0));
    ctx.fillStyle = bgGrad; ctx.fill();
    ctx.lineWidth = Math.max(1.15, s * 0.025) * (1 + hi * 0.14);
    ctx.strokeStyle = rgbA(c1, 0.68 * b); ctx.stroke();
    ctx.restore();

    const isSmall = s <= 36, isDense = spec.z >= 36;
    const backRings = [], frontRings = [], particles = [], trails = [];
    for (let pi = 0; pi < spec.planes.length; pi++) {
      const pl = spec.planes[pi];
      const r = s * pl.rFrac, tz = pl.tiltZ + t * pl.prec, col = pl.outer ? c1 : c2;
      if (!isSmall || pl.lum >= 0.45) {
        const ringSteps = isSmall ? 26 : 52;
        const pts = [];
        for (let k = 0; k <= ringSteps; k++) pts.push(gyroProject(r, (2 * Math.PI * k) / ringSteps, pl.tiltX, tz));
        const lw = Math.max(0.55, s * (pl.outer ? 0.012 : (isDense ? 0.006 : 0.008)));
        for (let k = 0; k < ringSteps; k++) {
          const a = pts[k], bp = pts[k + 1];
          const seg = { x1: cx + a.x, y1: cy + a.y, x2: cx + bp.x, y2: cy + bp.y, col, lw, lum: pl.lum, outer: pl.outer };
          if ((a.z + bp.z) * 0.5 < 0) backRings.push(seg); else frontRings.push(seg);
        }
      }
      const outerDotFrac = pl.count <= 2 ? 0.036 : 0.026;
      const innerDotFrac = spec.z >= 50 ? 0.0125 : (spec.z >= 30 ? 0.0145 : (spec.z > 15 ? 0.017 : 0.022));
      const baseDot = Math.max(isSmall ? 0.85 : 1.15, s * (pl.outer ? outerDotFrac : innerDotFrac));
      const trailSpan = Math.min(0.56, (Math.PI * 0.82) / Math.max(pl.count, 1.5));
      const trailSteps = isSmall ? 3 : 6;
      const enableTrail = !isSmall || pl.lum >= 0.65;
      for (let e = 0; e < pl.count; e++) {
        const theta = (2 * Math.PI * e) / pl.count + t * pl.speed + pi * 1.17;
        const pt = gyroProject(r, theta, pl.tiltX, tz);
        particles.push({ x: cx + pt.x, y: cy + pt.y, z: pt.z, maxR: r, baseDot, col, lum: pl.lum });
        if (enableTrail) {
          const dir = pl.speed >= 0 ? 1 : -1;
          for (let ts = 0; ts < trailSteps; ts++) {
            const f0 = ts / trailSteps, f1 = (ts + 1) / trailSteps;
            const p0 = gyroProject(r, theta - dir * trailSpan * f0, pl.tiltX, tz);
            const p1 = gyroProject(r, theta - dir * trailSpan * f1, pl.tiltX, tz);
            trails.push({ x1: cx + p0.x, y1: cy + p0.y, x2: cx + p1.x, y2: cy + p1.y, z: (p0.z + p1.z) * 0.5, maxR: r, f: f0, col, lum: pl.lum, lw: baseDot * (1.35 - f0 * 0.98) });
          }
        }
      }
    }

    ctx.save(); ctx.lineCap = 'round';
    for (const seg of backRings) { ctx.beginPath(); ctx.moveTo(seg.x1, seg.y1); ctx.lineTo(seg.x2, seg.y2); ctx.strokeStyle = rgbA(seg.col, (seg.outer ? 0.16 : 0.07) * seg.lum * b); ctx.lineWidth = seg.lw * 0.85; ctx.stroke(); }
    for (const tr of trails) { if (tr.z >= 0) continue; const d = (tr.z / Math.max(1, tr.maxR) + 1) * 0.5; ctx.beginPath(); ctx.moveTo(tr.x1, tr.y1); ctx.lineTo(tr.x2, tr.y2); ctx.strokeStyle = rgbA(tr.col, (1 - tr.f) * 0.36 * tr.lum * (0.4 + d * 0.6) * b); ctx.lineWidth = Math.max(0.55, tr.lw * (0.6 + d * 0.4)); ctx.stroke(); }
    ctx.restore();

    const pAlphaMul = Math.min(1.45, b);
    particles.sort((a, bp) => a.z - bp.z);
    for (const pt of particles) { if (pt.z >= 0) break; const d = (pt.z / Math.max(1, pt.maxR) + 1) * 0.5; drawGyroElectron(ctx, pt.x, pt.y, pt.baseDot * (0.64 + d * 0.52), pt.col, core, coreHex, pt.lum * (0.24 + d * 0.52) * pAlphaMul, 2.0 * haloBoost); }

    ctx.save();
    if (b < 1) ctx.globalAlpha = 0.28 + 0.72 * b;
    if (spec.coreType === 'nova') {
      const r = s * (0.21 + 0.012 * Math.sin(t * 2.4)), d = r * 0.27 * Math.SQRT1_2;
      const halo = ctx.createRadialGradient(cx, cy, 0, cx, cy, r * 2.1); halo.addColorStop(0, rgbA(core, 0.94)); halo.addColorStop(0.4, rgbA(c2, 0.54)); halo.addColorStop(1, rgbA(c1, 0));
      ctx.fillStyle = halo; ctx.beginPath(); ctx.arc(cx, cy, r * 2.1, 0, Math.PI * 2); ctx.fill();
      ctx.beginPath(); ctx.moveTo(cx, cy - r); ctx.lineTo(cx + d, cy - d); ctx.lineTo(cx + r, cy); ctx.lineTo(cx + d, cy + d); ctx.lineTo(cx, cy + r); ctx.lineTo(cx - d, cy + d); ctx.lineTo(cx - r, cy); ctx.lineTo(cx - d, cy - d); ctx.closePath();
      ctx.fillStyle = coreHex; ctx.fill();
    } else if (spec.coreType === 'bolt') {
      const [w, h] = [s * 0.36, s * 0.56], [x0, y0] = [cx - w * 0.5, cy - h * 0.5];
      const halo = ctx.createRadialGradient(cx, cy, 0, cx, cy, s * 0.36); halo.addColorStop(0, rgbA(core, 0.9)); halo.addColorStop(0.45, rgbA(c2, 0.5)); halo.addColorStop(1, rgbA(c1, 0));
      ctx.fillStyle = halo; ctx.beginPath(); ctx.arc(cx, cy, s * 0.36, 0, Math.PI * 2); ctx.fill();
      ctx.beginPath(); ctx.moveTo(x0 + 0.58 * w, y0); ctx.lineTo(x0, y0 + 0.56 * h); ctx.lineTo(x0 + 0.45 * w, y0 + 0.56 * h); ctx.lineTo(x0 + 0.36 * w, y0 + h); ctx.lineTo(x0 + w, y0 + 0.42 * h); ctx.lineTo(x0 + 0.54 * w, y0 + 0.42 * h); ctx.closePath();
      ctx.fillStyle = coreHex; ctx.fill();
    } else if (spec.coreType === 'starburst') {
      const r = s * 0.20, rot = t * 0.32;
      ctx.lineCap = 'round';
      for (let i = 0; i < 3; i++) {
        const a = rot + (i * Math.PI) / 3, dx = Math.cos(a) * r, dy = Math.sin(a) * r;
        ctx.beginPath(); ctx.moveTo(cx - dx, cy - dy); ctx.lineTo(cx + dx, cy + dy);
        ctx.lineWidth = Math.max(1.5, s * 0.072); ctx.strokeStyle = rgbA(c1, 0.88); ctx.stroke();
        ctx.lineWidth = Math.max(0.85, s * 0.036); ctx.strokeStyle = coreHex; ctx.stroke();
      }
      ctx.fillStyle = coreHex; ctx.beginPath(); ctx.arc(cx, cy, Math.max(1.3, s * 0.056), 0, Math.PI * 2); ctx.fill();
    } else {
      const r = Math.max(2.2, s * 0.070);
      const halo = ctx.createRadialGradient(cx, cy, 0, cx, cy, r * 3.3); halo.addColorStop(0, rgbA(core, 0.94)); halo.addColorStop(0.36, rgbA(c1, 0.56)); halo.addColorStop(1, rgbA(c1, 0));
      ctx.fillStyle = halo; ctx.beginPath(); ctx.arc(cx, cy, r * 3.3, 0, Math.PI * 2); ctx.fill();
      ctx.fillStyle = coreHex; ctx.beginPath(); ctx.arc(cx, cy, r, 0, Math.PI * 2); ctx.fill();
    }
    ctx.restore();

    ctx.save(); ctx.lineCap = 'round';
    for (const seg of frontRings) { ctx.beginPath(); ctx.moveTo(seg.x1, seg.y1); ctx.lineTo(seg.x2, seg.y2); ctx.strokeStyle = rgbA(seg.col, (seg.outer ? 0.34 : 0.15) * seg.lum * b); ctx.lineWidth = seg.lw * 1.1; ctx.stroke(); }
    for (const tr of trails) { if (tr.z < 0) continue; const d = (tr.z / Math.max(1, tr.maxR) + 1) * 0.5; ctx.beginPath(); ctx.moveTo(tr.x1, tr.y1); ctx.lineTo(tr.x2, tr.y2); ctx.strokeStyle = rgbA(tr.col, (1 - tr.f) * 0.64 * tr.lum * (0.5 + d * 0.5) * b); ctx.lineWidth = Math.max(0.65, tr.lw * (0.75 + d * 0.45)); ctx.stroke(); }
    ctx.restore();

    for (const pt of particles) { if (pt.z < 0) continue; const d = (pt.z / Math.max(1, pt.maxR) + 1) * 0.5; drawGyroElectron(ctx, pt.x, pt.y, pt.baseDot * (0.70 + d * 0.56), pt.col, core, coreHex, pt.lum * (0.52 + d * 0.48) * pAlphaMul, (2.35 + d * 0.85) * haloBoost); }
  }

  const HAS_CANVAS = (() => {
    try {
      const c = typeof document !== 'undefined' && typeof document.createElement === 'function' ? document.createElement('canvas') : null;
      return Boolean(c && typeof c.getContext === 'function' && c.getContext('2d'));
    } catch (_) { return false; }
  })();

  const uiState = {
    pack: 'elements',
    bg: 'krypton',
    brightness: 100,
    prog: 'breakout',
    heroMode: 'live',
    heroOrient: 'TD',
    selectedNodeId: 'shards',
    nc3Mode: 'shared',
    nc3Step: 1,
    nc4Live: true,
    nc4Policy: 'auto_resource',
    nc4HeavySim: false,
    nc1Scenario: 'clean',
    nc5Card: 'swarm',
  };

  const gyroItems = new Map();
  let gyroTime = 1.4, gyroLast = 0, gyroRaf = 0;

  function registerGyro(cv, elKey, size, seed = 1) {
    if (!HAS_CANVAS || !cv || typeof cv.getContext !== 'function') return;
    const dpr = Math.min(Math.max(window.devicePixelRatio || 1, 2), 2.5);
    cv.width = Math.round(size * dpr);
    cv.height = Math.round(size * dpr);
    cv.style.width = `${size}px`;
    cv.style.height = `${size}px`;
    const ctx = cv.getContext('2d');
    if (!ctx) return;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    const spec = resolveGyroSpec(elKey);
    const item = { ctx, size, spec, tOffset: seed * 7.3, speedMul: 0.9 + ((seed * 17) % 10) * 0.025 };
    gyroItems.set(cv, item);
    drawGyroElement(ctx, size, spec, gyroTime * item.speedMul + item.tOffset, uiState.brightness / 100);
    if (!gyroRaf && !prefersReducedMotion() && typeof window.requestAnimationFrame === 'function') {
      gyroRaf = window.requestAnimationFrame(tickGyro);
    }
  }
  function tickGyro(now) {
    gyroRaf = 0;
    if (gyroLast) gyroTime += Math.min(0.05, Math.max(0, (now - gyroLast) / 1000));
    gyroLast = now;
    const b = uiState.brightness / 100;
    for (const [cv, item] of gyroItems.entries()) {
      if (!cv.isConnected) { gyroItems.delete(cv); continue; }
      item.ctx.clearRect(0, 0, item.size, item.size);
      drawGyroElement(item.ctx, item.size, item.spec, gyroTime * item.speedMul + item.tOffset, b);
    }
    if (gyroItems.size && !document.hidden && !prefersReducedMotion() && typeof window.requestAnimationFrame === 'function') {
      gyroRaf = window.requestAnimationFrame(tickGyro);
    }
  }
  function redrawAllGyros() {
    const b = uiState.brightness / 100;
    for (const [cv, item] of gyroItems.entries()) {
      if (!cv.isConnected) { gyroItems.delete(cv); continue; }
      item.ctx.clearRect(0, 0, item.size, item.size);
      drawGyroElement(item.ctx, item.size, item.spec, gyroTime * item.speedMul + item.tOffset, b);
    }
  }
  if (typeof document !== 'undefined' && typeof document.addEventListener === 'function') {
    document.addEventListener('visibilitychange', () => {
      if (!document.hidden && gyroItems.size && !gyroRaf && !prefersReducedMotion() && typeof window.requestAnimationFrame === 'function') {
        gyroLast = 0;
        gyroRaf = window.requestAnimationFrame(tickGyro);
      }
    });
  }

  // =========================================================================
  // 4. VERBATIM MODEL BADGE RENDERER (SVG Group + Standalone DOM Chip)
  // =========================================================================
  function populateBadgeG(host, item, pack, size = 24, seed = 1) {
    host.innerHTML = '';
    host.classList.remove('is-gyro');
    host.setAttribute('data-model-tone', item.tone);
    const add = (t, a, txt) => host.appendChild(svgEl(t, a, txt));

    if (pack === 'text') {
      const txt = item.tag;
      const w = Math.max(36, Math.round(txt.length * 7.2 + 12));
      add('rect', { class: 'node-model-bg', width: w, height: 18, rx: 5 });
      add('text', { class: 'node-model-text', x: w / 2, y: 12.8, 'text-anchor': 'middle' }, txt);
      return { w, h: 18 };
    }
    if (pack === 'physics' && HAS_CANVAS) {
      host.classList.add('is-gyro');
      const fo = svgEl('foreignObject', { class: 'gyro-fo', x: 0, y: 0, width: size, height: size });
      const cv = document.createElement('canvas');
      cv.className = 'gyro-atom-canvas';
      fo.appendChild(cv);
      host.appendChild(fo);
      registerGyro(cv, item.key, size, seed);
      return { w: size, h: size };
    }
    if (pack === 'physics') {
      // Pure SVG Bohr orbital fallback (when canvas unavailable)
      add('rect', { class: 'node-model-bg', x: 0.6, y: 0.6, width: 22.8, height: 22.8, rx: 5 });
      add('circle', { class: 'node-model-orbit', cx: 12, cy: 12, r: 7.4, 'stroke-width': 0.95, opacity: 0.78 });
      add('circle', { class: 'node-model-glyph', cx: 12, cy: 12, r: 2.3 });
      add('circle', { class: 'node-model-glyph', cx: 17.2, cy: 6.8, r: 1.6 });
      return { w: 24, h: 24 };
    }

    // Elements SVG Pack (verbatim 04_graph.js geometry)
    let rawW = 24, rawH = 24;
    if (item.kind === 'pro-next') {
      add('polygon', { class: 'node-model-bg', points: OCT_PTS });
      add('polygon', { class: 'node-model-sheen', points: OCT_SHEEN, 'stroke-width': 0.75, opacity: 0.42 });
      add('path', { class: 'node-model-glyph', d: novaPath(12, 12, 6.0, 0.27) });
    } else if (item.kind === 'flash-next') {
      rawW = 29; rawH = 22;
      add('polygon', { class: 'node-model-bg', points: '5.8,1.1 27.9,1.1 23.2,20.9 1.1,20.9' });
      [[5.0, 8.0, 9.4, 0.62], [3.8, 12.5, 8.4, 0.45]].forEach(([x1, y, x2, op]) =>
        add('line', { class: 'node-model-orbit', x1, y1: y, x2, y2: y, 'stroke-width': 1.35, 'stroke-linecap': 'round', opacity: op }));
      add('path', { class: 'node-model-glyph', d: boltPath(10.6, 3.6, 10.2, 14.8) });
    } else if (item.kind === '3p') {
      rawW = 26;
      add('rect', { class: 'node-model-bg', x: 0.6, y: 0.6, width: 24.8, height: 22.8, rx: 5 });
      add('rect', { class: 'node-model-sheen', x: 2.2, y: 2.2, width: 21.6, height: 19.6, rx: 3.5, opacity: 0.24 });
      add('path', { class: 'node-model-orbit', d: 'M5.4,3.3 V7.5 M3.58,4.35 L7.22,6.45 M7.22,4.35 L3.58,6.45', 'stroke-width': 0.95, 'stroke-linecap': 'round', opacity: 0.85 });
      add('text', { class: 'node-model-symbol', x: 13.6, y: 17.8, 'text-anchor': 'middle' }, item.symbol);
    } else {
      rawW = 26;
      add('rect', { class: 'node-model-bg', x: 0.6, y: 0.6, width: 24.8, height: 22.8, rx: 5 });
      add('rect', { class: 'node-model-sheen', x: 2.2, y: 2.2, width: 21.6, height: 19.6, rx: 3.5, opacity: 0.24 });
      const numPath = bitmapNumPath(item.atomicNum, 3.3, 3.1, 0.8);
      if (numPath) add('path', { class: 'node-model-num', d: numPath });
      add('text', { class: 'node-model-symbol', x: 13.6, y: 17.8, 'text-anchor': 'middle' }, item.symbol);
    }
    return { w: rawW, h: rawH };
  }

  function createHtmlBadge(elKey, pack, size = 30, seed = 1) {
    const item = BY_KEY[elKey] || BY_KEY.h;
    if (pack === 'physics' && HAS_CANVAS) {
      const wrap = document.createElement('div');
      wrap.className = 'node-model-pill is-gyro';
      wrap.setAttribute('data-model-tone', item.tone);
      const cv = document.createElement('canvas');
      cv.className = 'gyro-atom-canvas';
      wrap.appendChild(cv);
      registerGyro(cv, item.key, size, seed);
      return wrap;
    }
    const isText = pack === 'text';
    const vw = isText ? 48 : 30;
    const vh = isText ? 20 : 24;
    const svg = svgEl('svg', { width: isText ? 48 : Math.round(size * 1.15), height: isText ? 20 : size, viewBox: `0 0 ${vw} ${vh}`, overflow: 'visible', 'aria-hidden': 'true' });
    const g = svgEl('g', { class: 'node-model-pill', transform: isText ? 'translate(1,1)' : '' });
    populateBadgeG(g, item, pack, size, seed);
    svg.appendChild(g);
    return svg;
  }

  // =========================================================================
  // 5. LIVING ASCII ELEMENTAL FLOW-FIELD CANVAS (from 04_graph.js)
  // =========================================================================
  const BG_SPECTRUM = {
    krypton:  { hue: '#34d399', c1: [52, 211, 153],  c2: [192, 132, 252] },
    hydrogen: { hue: '#f43f5e', c1: [244, 63, 94],   c2: [56, 189, 248] },
    neon:     { hue: '#ff5722', c1: [255, 87, 34],   c2: [255, 152, 0] },
    titanium: { hue: '#60a5fa', c1: [96, 165, 250],  c2: [56, 189, 248] },
    argon:    { hue: '#a855f7', c1: [168, 85, 247],  c2: [99, 102, 241] },
    off:      { hue: '#4f8cff', c1: null, c2: null },
  };
  let gridCanvas = null, gridCtx = null, gridW = 0, gridH = 0, gridTime = 4.2, gridLast = 0;
  let mx = -9999, my = -9999, mEnergy = 0, px = 0, py = 0, pr = 0, pStr = 0;

  function initLivingGrid() {
    if (!HAS_CANVAS) return;
    const surface = document.getElementById('hero-graph-surface');
    if (!surface || typeof surface.insertBefore !== 'function') return;
    gridCanvas = document.createElement('canvas');
    gridCanvas.className = 'living-grid-canvas';
    gridCanvas.setAttribute('aria-hidden', 'true');
    surface.insertBefore(gridCanvas, surface.firstChild);
    gridCtx = gridCanvas.getContext('2d');
    const resize = () => {
      const r = typeof surface.getBoundingClientRect === 'function' ? surface.getBoundingClientRect() : { width: 960, height: 520 };
      gridW = Math.max(300, Math.floor(r.width || 960));
      gridH = Math.max(460, Math.floor(r.height || 520));
      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      gridCanvas.width = Math.round(gridW * dpr);
      gridCanvas.height = Math.round(gridH * dpr);
      if (gridCtx) gridCtx.setTransform(dpr, 0, 0, dpr, 0, 0);
    };
    resize();
    if (typeof window.addEventListener === 'function') window.addEventListener('resize', resize);
    surface.addEventListener('pointermove', (e) => {
      const r = surface.getBoundingClientRect();
      mx = e.clientX - r.left; my = e.clientY - r.top; mEnergy = 1;
    });
    surface.addEventListener('pointerleave', () => { mx = -9999; my = -9999; });
    if (typeof window.requestAnimationFrame === 'function') window.requestAnimationFrame(tickGrid);
  }
  function emitGridPulse(x, y) { px = x; py = y; pr = 10; pStr = 1; }
  function tickGrid(now) {
    if (gridLast && !prefersReducedMotion()) {
      const dt = Math.min(0.05, Math.max(0, (now - gridLast) / 1000));
      gridTime += dt;
      mEnergy = Math.max(0, mEnergy - dt * 1.4);
      if (pStr > 0.01) { pr += dt * 360; pStr = Math.max(0, pStr - dt * 1.15); }
    }
    gridLast = now;
    if (gridCtx && uiState.bg !== 'off' && !document.hidden) {
      const spec = BG_SPECTRUM[uiState.bg] || BG_SPECTRUM.krypton;
      const b = uiState.brightness / 100;
      const brGain = b > 1 ? (1 + (b - 1) * 0.42) : 1;
      gridCtx.fillStyle = '#151820';
      gridCtx.fillRect(0, 0, gridW, gridH);
      const stepX = 12, stepY = 16, wx = Math.cos(0.62), wy = Math.sin(0.62), t = gridTime * 0.18;
      gridCtx.lineCap = 'round';
      for (let y = 8; y < gridH; y += stepY) {
        for (let x = 8; x < gridW; x += stepX) {
          const qx = x / 440, qy = y / 440;
          const rqx = qx * wx + qy * wy, rqy = -qx * wy + qy * wx;
          const sub = Math.sin(rqx * 6.2 - t * 2.1) * Math.cos(rqy * 5.4 + t * 0.9);
          const wave = Math.sin(6.283 * (1.2 * rqx + 0.32 * rqy) - t * 6.0 + 1.8 * sub);
          const gust = 0.5 + 0.5 * Math.sin(6.283 * 1.4 * rqx - t * 6.4 + sub);
          let ang = 0.62 + (0.6 * wave + 0.35 * sub) * (0.9 + 0.5 * gust);
          let extra = 0;
          if (mEnergy > 0.01) {
            const dm = Math.hypot(x - mx, y - my);
            const mInf = mEnergy * Math.exp(-(dm * dm) / (140 * 140));
            ang += mInf * 0.85; extra += mInf * 0.35;
          }
          if (pStr > 0.01) {
            const dp = Math.hypot(x - px, y - py);
            const ring = Math.exp(-Math.pow((dp - pr) / 42, 2)) * pStr;
            ang += ring * 0.95; extra += ring * 0.52;
          }
          const v = Math.max(0.08, Math.min(1, 0.32 + 0.42 * (0.5 + 0.5 * wave) + 0.24 * gust + extra));
          const len = 2.1 + v * 3.8;
          const dx = Math.cos(ang) * len, dy = Math.sin(ang) * len;
          const ms = Math.min(1, v * 0.58);
          const cr = Math.min(255, Math.round((spec.c1[0] * (1 - ms) + spec.c2[0] * ms) * brGain));
          const cg = Math.min(255, Math.round((spec.c1[1] * (1 - ms) + spec.c2[1] * ms) * brGain));
          const cb = Math.min(255, Math.round((spec.c1[2] * (1 - ms) + spec.c2[2] * ms) * brGain));
          const a = Math.max(0.04, Math.min(0.92, (0.14 + 0.44 * v) * b)).toFixed(2);
          gridCtx.strokeStyle = `rgba(${cr},${cg},${cb},${a})`;
          gridCtx.lineWidth = 0.9 + v * 1.05;
          gridCtx.beginPath(); gridCtx.moveTo(x - dx * 0.5, y - dy * 0.5); gridCtx.lineTo(x + dx * 0.5, y + dy * 0.5); gridCtx.stroke();
        }
      }
    }
    if (!prefersReducedMotion() && typeof window.requestAnimationFrame === 'function') {
      window.requestAnimationFrame(tickGrid);
    }
  }

  // =========================================================================
  // 6. SECTION 01: LIVE DYNAMIC GRAPHS & ALL 6 DAG SURGERY SCENARIOS
  // =========================================================================
  const STRIPE = { ok: '#22c55e', running: '#4f8cff', waiting: '#f59e0b', sealed: '#a855f7', superseded: '#4b8a8e', waiting_hold: '#c96f0a' };
  const GLYPH_FOR = { ok: 'g-ok', running: 'g-running', waiting: 'g-waiting', sealed: 'g-lock', superseded: 'g-superseded', waiting_hold: 'g-hold' };

  const HERO_GRAPHS = {
    live: {
      metrics: '<span class="m-ok">3/7 done</span> · <span class="m-active">2 running</span> · <span class="m-warn">1 review</span><span class="v-sep"></span><span>48.2k tok</span><span class="v-sep"></span><span>3 hosts</span>',
      segs: ['ok', 'ok', 'ok', 'work', 'work', 'blocked', 'sealed'],
      nodes: [
        { id: 'goal',   layer: 0, slot: 1,   title: 'GoalPlan · Rev #1', sub: '3 ready @ t=0',        bucket: 'ok',      model: 'ne',         host: 'coord',     tok: '0 tok', meta: 'rev 1',   paths: 'root coordinator',     pips: [],                       detail: 'Pinned goal spec dispatching 3 parallel tracks with exclusive owned_paths.' },
        { id: 'auth',   layer: 1, slot: 0,   title: 'auth_tokens',       sub: 'Accepted · Gen 1',     bucket: 'ok',      model: 'h',          host: 'local',     tok: '14.2k', meta: '42s · g1', paths: 'internal/auth/**',     pips: ['approve', 'approve'],   detail: 'Approved by @ver-claude + @ver-google; write lease auto-downgraded to read.' },
        { id: 'shards', layer: 1, slot: 1,   title: 'shard_index',       sub: 'Running · 84%',        bucket: 'running', model: 'flash-next', host: 'local',     tok: '8.7k',  meta: '1m 04s',   paths: 'internal/store/**',    pips: [],                       detail: 'Active worker editing sharded index in shared checkout (zero worktrees).' },
        { id: 'mesh',   layer: 1, slot: 2,   title: 'mesh_bridge',       sub: 'In review · 1/2',      bucket: 'waiting', model: '3p',         host: 'linux-64c', tok: '11.4k', meta: '58s · g1', paths: 'internal/comlink/**',  pips: ['approve', 'pending'],   detail: 'Reported on remote Linux Build Box (fuse-overlayfs CoW); dual-family witnesses verifying.' },
        { id: 'tests',  layer: 2, slot: 0.4, title: 'integ_auth_db',     sub: 'Running · Unblocked',  bucket: 'running', model: 'ti',         host: 'local',     tok: '6.1k',  meta: '24s · g1', paths: 'tests/integration/**', pips: [],                       detail: 'Unblocked immediately when auth_tokens downgraded its path lease on report.' },
        { id: 'gate',   layer: 2, slot: 1.6, title: 'Accord Gate',       sub: 'Sealed Paillier 2/2',  bucket: 'sealed',  shape: 'hex', accord: 'sealed', model: 'ar', host: 'accord', tok: '0 tok', meta: '3072b', paths: 'read-only witnesses', pips: [], detail: 'Independent cross-family witnesses enforce workers ∩ witnesses = ∅.' },
        { id: 'ship',   layer: 3, slot: 1,   title: 'release_bundle',    sub: 'Auto-dispatch ready',  bucket: 'ok',      model: 'kr',         host: 'local',     tok: '7.8k',  meta: 'g1',       paths: 'dist/**',              pips: ['approve', 'approve'],   detail: 'Auto-dispatches <5ms after upstream witnesses settle — Verified by Nexum v3.1.0.' },
      ],
      edges: [
        { from: 'goal', to: 'auth', cls: '' }, { from: 'goal', to: 'shards', cls: 'is-feeding' }, { from: 'goal', to: 'mesh', cls: '' },
        { from: 'auth', to: 'tests', cls: 'is-feeding' }, { from: 'shards', to: 'tests', cls: 'is-feeding' },
        { from: 'shards', to: 'gate', cls: 'is-gate' }, { from: 'mesh', to: 'gate', cls: 'is-gate' },
        { from: 'tests', to: 'ship', cls: '' }, { from: 'gate', to: 'ship', cls: 'is-gate' },
      ],
    },
    split: {
      metrics: '<span class="m-ok">3/6 done</span> · <span class="m-active">2 split active</span> · <span class="m-warn">1 rewired</span><span class="v-sep"></span><span>PlanRevision #2</span><span class="v-sep"></span><span>&lt;4ms</span>',
      segs: ['ok', 'work', 'work', 'blocked', 'ok', 'ok'],
      nodes: [
        { id: 'goal',   layer: 0, slot: 1,    title: 'GoalPlan · Rev #2', sub: 'DAG Surgery · Split',  bucket: 'running',    model: 'ne',         host: 'coord',     tok: '<4ms',  meta: 'rev 2',    paths: 'PlanRevision #2',          pips: [],                     detail: 'Atomic nex_task_mutate(action="split") re-anchored without pausing running peers.' },
        { id: 'old',    layer: 1, slot: 0,    title: 'shard_index',       sub: 'Superseded by 2',      bucket: 'superseded', model: 'flash-next', host: 'local',     tok: '0 tok', meta: 'split',    paths: 'superseded_by:[2]',        pips: [],                     detail: 'Original coarse task replaced mid-flight; dimmed ghost-teal & omitted from EffectiveTotal.' },
        { id: 'sub1',   layer: 1, slot: 1,    title: 'shard_idx_read',    sub: 'New · readDB',         bucket: 'running',    model: 'h',          host: 'local',     tok: '5.2k',  meta: '19s · g1', paths: 'internal/store/read.go',   pips: [],                     detail: 'Replacement subtask #1 targeting zero-lock snapshot reads (Nexum v3.1.0 readDB).' },
        { id: 'sub2',   layer: 1, slot: 2,    title: 'shard_idx_wal',     sub: 'New · 64c Mesh',       bucket: 'running',    model: 'xe',         host: 'linux-64c', tok: '4.9k',  meta: '21s · g1', paths: 'internal/store/wal.go',    pips: [],                     detail: 'Flagged heavy_compute=true → Mode A ScoreHost routed to 64c box.' },
        { id: 'tests',  layer: 2, slot: 0.65, title: 'integ_auth_db',     sub: 'Auto-rewired deps',    bucket: 'waiting',    model: '3p',         host: 'local',     tok: '7.3k',  meta: 'rewired',  paths: 'tests/integration/**',     pips: ['approve', 'pending'], detail: 'PendingDeps automatically rewired from shard_index → [shard_idx_read, shard_idx_wal].' },
        { id: 'broker', layer: 2, slot: 1.75, title: 'nex_verify_run',    sub: 'Single-flight ✓',      bucket: 'ok',         model: 'pro-next',   host: 'local',     tok: '0 tok', meta: 'Ed25519',  paths: 'ExecutionReceipt Ed25519', pips: ['approve', 'approve'], detail: 'BuildBroker coalesced race tests across workers + witnesses on tree_sha256.' },
        { id: 'ship',   layer: 3, slot: 1,    title: 'release_bundle',    sub: 'DFS acyclic ✓',        bucket: 'ok',         model: 'kr',         host: 'local',     tok: '6.4k',  meta: 'g1',       paths: 'dist/**',                  pips: ['approve'],            detail: 'Re-anchored PlanRevision verifies DFS acyclicity before dispatching downstream.' },
      ],
      edges: [
        { from: 'goal', to: 'old', cls: 'is-recovery' }, { from: 'goal', to: 'sub1', cls: 'is-feeding' }, { from: 'goal', to: 'sub2', cls: 'is-feeding' },
        { from: 'old', to: 'sub1', cls: 'is-recovery' }, { from: 'sub1', to: 'tests', cls: 'is-feeding' }, { from: 'sub2', to: 'tests', cls: 'is-feeding' },
        { from: 'sub2', to: 'broker', cls: '' }, { from: 'tests', to: 'ship', cls: '' }, { from: 'broker', to: 'ship', cls: '' },
      ],
    },
    gate: {
      metrics: '<span class="m-ok">3/6 done</span> · <span style="color:var(--sealed-fg);font-weight:600">Accord PASS</span> · <span class="m-active">2 actuated</span><span class="v-sep"></span><span>3072-bit Paillier</span>',
      segs: ['ok', 'ok', 'ok', 'sealed', 'work', 'work'],
      nodes: [
        { id: 'goal',   layer: 0, slot: 1,   title: 'GoalPlan · Gated', sub: 'Evidence-guarded',      bucket: 'ok',      model: 'ne',         host: 'coord',     tok: '0 tok', meta: 'plan',     paths: 'root coordinator',     pips: [],                     detail: 'Policy-gated rollout with cryptographic evidence preconditions.' },
        { id: 'bench',  layer: 1, slot: 0.3, title: 'perf_benchmarks',  sub: 'Accepted · p99 4.2ms',  bucket: 'ok',      model: 'flash-next', host: 'linux-64c', tok: '9.8k',  meta: '31s · g1', paths: 'bench/**',             pips: ['approve', 'approve'], detail: 'SHA-256 benchmark report attached as AccordGate evidence.' },
        { id: 'audit',  layer: 1, slot: 1.7, title: 'security_audit',   sub: 'Accepted · 0 findings', bucket: 'ok',      model: '3p',         host: 'local',     tok: '12.1k', meta: '54s · g1', paths: 'read-only audit',      pips: ['approve', 'approve'], detail: 'Red-team audit signed off with zero blocking advisories.' },
        { id: 'accord', layer: 2, slot: 1,   title: 'Accord Gate',      sub: 'EvaluateGuards PASS',   bucket: 'sealed',  shape: 'hex', accord: 'sealed', model: 'ar', host: 'accord', tok: '0 tok', meta: '3072b', paths: 'auto_actuate_binding', pips: [], detail: 'Sealed Accord passed; automatically spawns gated successor tasks.' },
        { id: 'canary', layer: 3, slot: 0.4, title: 'canary_deploy',    sub: 'Auto-actuated',         bucket: 'running', model: 'h',          host: 'local',     tok: '3.4k',  meta: '12s · g1', paths: 'deploy/canary/**',     pips: [],                     detail: 'Spawned automatically when AccordGate reached decided state.' },
        { id: 'docs',   layer: 3, slot: 1.6, title: 'release_notes',    sub: 'Auto-actuated',         bucket: 'running', model: 'flash-lite', host: 'local',     tok: '2.9k',  meta: '9s · g1',  paths: 'CHANGELOG.md',         pips: [],                     detail: 'Drafts release notes grounded in verified benchmark + audit receipts.' },
      ],
      edges: [
        { from: 'goal', to: 'bench', cls: '' }, { from: 'goal', to: 'audit', cls: '' },
        { from: 'bench', to: 'accord', cls: 'is-gate' }, { from: 'audit', to: 'accord', cls: 'is-gate' },
        { from: 'accord', to: 'canary', cls: 'is-feeding' }, { from: 'accord', to: 'docs', cls: 'is-feeding' },
      ],
    },
    tournament: {
      metrics: '<span class="m-ok">Winner 3.8×</span> · <span style="color:var(--superseded-fg)">1 pruned (-62% tok)</span> · <span class="m-active">1 fuzzing</span><span class="v-sep"></span><span>Surgical Worktrees</span>',
      segs: ['ok', 'ok', 'work', 'ok'],
      cluster: { ids: ['childA', 'childB'], label: 'NESTED CHILD SWARMS · SURGICAL WORKTREES · BOUNDED BUDGET' },
      nodes: [
        { id: 'goal',   layer: 0, slot: 1,   title: 'perf_architecture', sub: 'Sprouted 2 children',  bucket: 'running',    model: 'ne',         host: 'coord',     tok: '2 sub',  meta: 'race',     paths: 'internal/codec/**',    pips: [],                     detail: 'Competing child swarms racing on surgical scoped worktrees.' },
        { id: 'childA', layer: 1, slot: 0.3, title: 'child: zero_copy',  sub: 'Winner · 3.8× faster', bucket: 'ok',         model: 'h',          host: 'linux-64c', tok: '18.4k',  meta: 'won',      paths: 'codec/zerocopy/**',    pips: ['approve', 'approve'], stack: true, detail: 'Passed benchmark + witness review first; merged cleanly via merge_child.' },
        { id: 'childB', layer: 1, slot: 1.7, title: 'child: pool_v2',    sub: 'Pruned · saved 62%',   bucket: 'superseded', model: 'flash-next', host: 'local',     tok: 'pruned', meta: '-62%',     paths: 'tournament_eliminated', pips: [],                     stack: true, detail: 'Pruned early cleanly; partial artifacts archived, budget returned.' },
        { id: 'verify', layer: 2, slot: 0.3, title: 'fuzz_regression',   sub: 'Running on winner',    bucket: 'running',    model: 'xe',         host: 'linux-64c', tok: '6.4k',   meta: '26s · g1', paths: 'codec/*_test.go',      pips: [],                     detail: 'Fuzzing winning branch over Mode A remote build box.' },
        { id: 'ship',   layer: 3, slot: 1,   title: 'merge_codec_v3',    sub: 'Ready to land',        bucket: 'ok',         model: 'kr',         host: 'local',     tok: 'ready',  meta: 'g1',       paths: 'internal/codec/**',    pips: ['approve'],            detail: 'Lands winning architecture cleanly onto base checkout.' },
      ],
      edges: [
        { from: 'goal', to: 'childA', cls: '' }, { from: 'goal', to: 'childB', cls: 'is-recovery' },
        { from: 'childA', to: 'verify', cls: 'is-feeding' }, { from: 'verify', to: 'ship', cls: 'is-feeding' },
      ],
    },
    hold: {
      metrics: '<span class="m-warn">Swarm HOLD</span> · <span style="color:var(--superseded-fg)">1 remote cancel (&lt;20ms)</span> · <span class="m-active">1 continue</span>',
      segs: ['ok', 'blocked', 'work', 'ok'],
      nodes: [
        { id: 'goal', layer: 0, slot: 1, title: 'GoalPlan · Hold',  sub: 'swarm_wide=true',     bucket: 'waiting_hold', model: 'ne',         host: 'coord',     tok: '0 tok',  meta: 'paused', paths: 'auto_dispatch=HOLD',     pips: [],                     detail: 'nex_task_mutate(action="hold", swarm_wide=true) freezes new claims cleanly.' },
        { id: 'auth', layer: 1, slot: 0, title: 'auth_tokens',      sub: 'Accepted ✓',          bucket: 'ok',           model: 'h',          host: 'local',     tok: '14.2k',  meta: 'g1',     paths: 'internal/auth/**',       pips: ['approve', 'approve'], detail: 'Already settled — unaffected by swarm hold.' },
        { id: 'rem',  layer: 1, slot: 1, title: 'remote_fuzz_v1',   sub: 'Cancelled · remote',  bucket: 'superseded',   model: 'flash-next', host: 'linux-64c', tok: '0 tok',  meta: '<20ms',  paths: 'lease freed <20ms',      pips: [],                     detail: 'Mode A RemoteTaskCanceler stopped remote worker over Comlink & freed owned_paths.' },
        { id: 'held', layer: 1, slot: 2, title: 'db_migration',     sub: 'On hold · free path', bucket: 'waiting_hold', model: 'ti',         host: 'local',     tok: '0 tok',  meta: 'held',   paths: 'migrations/** (free)',   pips: [],                     detail: 'Held safely before claim; call resume to re-evaluate live deps & gates.' },
        { id: 'cont', layer: 2, slot: 1, title: 'integ_smoke',      sub: 'on_skip="continue"',  bucket: 'running',      model: 'c',          host: 'local',     tok: '5.5k',   meta: '18s · g1', paths: 'tests/smoke/**',       pips: [],                     detail: 'Rewired with on_skip="continue" so cancelled optional fuzz never stalls the DAG.' },
        { id: 'ship', layer: 3, slot: 1, title: 'release_bundle',   sub: 'Ready on resume',     bucket: 'ok',           model: 'kr',         host: 'local',     tok: 'queued', meta: 'g1',     paths: 'dist/**',                pips: [],                     detail: 'Cancelled & superseded tasks omitted cleanly from EffectiveTotal progress.' },
      ],
      edges: [
        { from: 'goal', to: 'auth', cls: '' }, { from: 'goal', to: 'rem', cls: 'is-recovery' }, { from: 'goal', to: 'held', cls: 'is-gate' },
        { from: 'auth', to: 'cont', cls: '' }, { from: 'rem', to: 'cont', cls: 'is-recovery' }, { from: 'held', to: 'ship', cls: 'is-gate' }, { from: 'cont', to: 'ship', cls: 'is-feeding' },
      ],
    },
    recover: {
      metrics: '<span class="m-ok">Gen-2 Recovered</span> · <span style="color:var(--superseded-fg)">2 dimmed ghost</span> · <span class="m-active">1 verifying</span><span class="v-sep"></span><span>Immutable Lineage</span>',
      segs: ['ok', 'ok', 'work', 'ok'],
      nodes: [
        { id: 'goal',  layer: 0, slot: 1,    title: 'GoalPlan · Recovery', sub: 'Immutable lineage',   bucket: 'ok',         model: 'ne',         host: 'coord', tok: '0 tok', meta: 'rev 2',    paths: 'root coordinator',  pips: [],                     detail: 'History is never erased — superseded branches dim into calm ghost-teal.' },
        { id: 'old1',  layer: 1, slot: 0.25, title: 'parser_v1',           sub: 'Superseded',          bucket: 'superseded', model: 'flash-next', host: 'local', tok: '0 tok', meta: 'closed',   paths: 'parser/v1 (closed)', pips: [],                    detail: 'Closed incomplete on edge case; superseded cleanly by parser_v2_fix.' },
        { id: 'fix1',  layer: 1, slot: 1.75, title: 'parser_v2_fix',       sub: 'Accepted · Gen 2',    bucket: 'ok',         model: 'h',          host: 'local', tok: '10.6k', meta: '36s · g2', paths: 'internal/parser/**', pips: ['approve', 'approve'], detail: 'Clean replacement track verified by dual-family witnesses.' },
        { id: 'old2',  layer: 2, slot: 0.25, title: 'old_downstream',      sub: 'Bypassed',            bucket: 'superseded', model: 'flash-lite', host: 'local', tok: '0 tok', meta: 'skipped',  paths: 'skipped cleanly',    pips: [],                    detail: 'Automatically marked bypassed rather than staining the dashboard red.' },
        { id: 'integ', layer: 2, slot: 1.75, title: 'integ_verify',        sub: 'Running · Active',    bucket: 'running',    model: '3p',         host: 'local', tok: '5.1k',  meta: '17s · g1', paths: 'tests/parser/**',    pips: [],                    detail: 'Consumes verified parser_v2_fix handoff cleanly.' },
        { id: 'ship',  layer: 3, slot: 1,    title: 'final_build',         sub: 'Unblocked ✓',         bucket: 'ok',         model: 'kr',         host: 'local', tok: 'ready', meta: 'g1',       paths: 'bin/**',             pips: ['approve'],           detail: 'Green path completes with full forensic lineage preserved.' },
      ],
      edges: [
        { from: 'goal', to: 'old1', cls: 'is-recovery' }, { from: 'goal', to: 'fix1', cls: '' },
        { from: 'old1', to: 'old2', cls: 'is-recovery' }, { from: 'old1', to: 'fix1', cls: 'is-recovery' },
        { from: 'fix1', to: 'integ', cls: 'is-feeding' }, { from: 'integ', to: 'ship', cls: 'is-feeding' },
      ],
    },
  };

  function renderHeroProgressBar() {
    const sc = HERO_GRAPHS[uiState.heroMode];
    const bar = document.getElementById('hero-step-bar');
    const metrics = document.getElementById('hero-board-metrics');
    if (metrics) metrics.innerHTML = sc.metrics;
    if (!bar) return;
    bar.setAttribute('data-progress-style', uiState.prog);
    bar.style.gridTemplateColumns = `repeat(${sc.segs.length}, minmax(0, 1fr))`;
    bar.innerHTML = sc.segs.map((kind) => {
      const cls = kind === 'ok' ? 'is-ok' : (kind === 'work' ? 'is-work' : (kind === 'sealed' ? 'is-sealed' : 'is-blocked'));
      let inner = '';
      if (uiState.prog === 'breakout' && kind === 'work') inner = '<span class="ps-ball"></span>';
      else if (uiState.prog === 'pulse' && kind === 'work') inner = '<span class="ps-orb"></span>';
      else if (uiState.prog === 'equalizer') inner = '<span class="ps-eq-p3"></span><span class="ps-eq-p2"></span><span class="ps-eq-p1"></span>';
      else if (uiState.prog === 'charge' && kind === 'work') inner = '<span class="ps-chg-1"></span><span class="ps-chg-2"></span><span class="ps-chg-3"></span>';
      return `<div class="board-step-seg ${cls}">${inner}</div>`;
    }).join('');
  }

  function renderHeroGraph() {
    const graph = HERO_GRAPHS[uiState.heroMode];
    const svg = document.getElementById('hero-dag-svg');
    if (!svg) return;
    const isTD = uiState.heroOrient === 'TD';
    const W = isTD ? 940 : 1090;
    const H = isTD ? 488 : 400;
    const nw = isTD ? 236 : 216;
    const nh = 74;
    svg.setAttribute('viewBox', `0 0 ${W} ${H}`);
    svg.style.minWidth = isTD ? '680px' : '820px';

    if (!graph.nodes.find((n) => n.id === uiState.selectedNodeId)) {
      uiState.selectedNodeId = graph.nodes.find((n) => n.bucket === 'running')?.id || graph.nodes[0].id;
    }

    const pos = new Map();
    const layerY = [18, 142, 266, 390];
    const layerX = [18, 294, 570, 846];
    graph.nodes.forEach((n) => {
      const x = isTD ? 44 + n.slot * 304 : layerX[n.layer];
      const y = isTD ? layerY[n.layer] : 26 + n.slot * 124;
      pos.set(n.id, { x, y, w: nw, h: nh });
    });

    svg.innerHTML = '';
    const defs = svgEl('defs');
    defs.innerHTML = '<marker id="hero-arr" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="6" markerHeight="6" orient="auto" markerUnits="userSpaceOnUse"><path d="M0.5 1 L7.2 4 L0.5 7 Z" fill="#9aa0a6"/></marker>';
    svg.appendChild(defs);

    // Optional child-swarm cluster container
    if (graph.cluster) {
      const boxes = graph.cluster.ids.map((id) => pos.get(id)).filter(Boolean);
      const minX = Math.min(...boxes.map((b) => b.x)) - 18;
      const minY = Math.min(...boxes.map((b) => b.y)) - 28;
      const maxX = Math.max(...boxes.map((b) => b.x + b.w)) + 18;
      const maxY = Math.max(...boxes.map((b) => b.y + b.h)) + 16;
      svg.appendChild(svgEl('rect', {
        x: minX, y: minY, width: maxX - minX, height: maxY - minY, rx: 10,
        fill: 'rgba(79,140,255,0.06)', stroke: 'rgba(79,140,255,0.44)', 'stroke-width': 1.25, 'stroke-dasharray': '6 5',
      }));
      svg.appendChild(svgEl('text', {
        x: minX + 12, y: minY + 17, fill: '#7cb0ff', 'font-size': 11, 'font-family': 'ui-monospace,monospace', 'font-weight': 600,
      }, graph.cluster.label));
    }

    // Edges
    graph.edges.forEach((e) => {
      const a = pos.get(e.from), b = pos.get(e.to);
      if (!a || !b) return;
      let d;
      if (isTD) {
        const same = Math.abs(a.y - b.y) < 10;
        if (same) {
          const x1 = a.x + a.w, y1 = a.y + a.h / 2, x2 = b.x, y2 = b.y + b.h / 2, mx2 = (x1 + x2) / 2;
          d = `M ${x1} ${y1} C ${mx2} ${y1}, ${mx2} ${y2}, ${x2 - 4} ${y2}`;
        } else {
          const x1 = a.x + a.w / 2, y1 = a.y + a.h, x2 = b.x + b.w / 2, y2 = b.y, my2 = (y1 + y2) / 2;
          d = `M ${x1} ${y1} C ${x1} ${my2}, ${x2} ${my2}, ${x2} ${y2 - 4}`;
        }
      } else {
        const same = Math.abs(a.x - b.x) < 10;
        if (same) {
          const x1 = a.x + a.w / 2, y1 = a.y + a.h, x2 = b.x + b.w / 2, y2 = b.y, my2 = (y1 + y2) / 2;
          d = `M ${x1} ${y1} C ${x1} ${my2}, ${x2} ${my2}, ${x2} ${y2 - 4}`;
        } else {
          const x1 = a.x + a.w, y1 = a.y + a.h / 2, x2 = b.x, y2 = b.y + b.h / 2, mx2 = (x1 + x2) / 2;
          d = `M ${x1} ${y1} C ${mx2} ${y1}, ${mx2} ${y2}, ${x2 - 4} ${y2}`;
        }
      }
      const eg = svgEl('g', { class: `g-edge ${e.cls || ''}` });
      eg.appendChild(svgEl('path', { d, 'marker-end': 'url(#hero-arr)' }));
      svg.appendChild(eg);
    });

    // Dense Plugin Task Nodes
    graph.nodes.forEach((n, idx) => {
      const b = pos.get(n.id);
      const isSel = n.id === uiState.selectedNodeId;
      const g = svgEl('g', {
        class: `g-node is-dense${isSel ? ' is-selected' : ''}`,
        'data-node-id': n.id,
        'data-bucket': n.bucket,
        'data-accord': n.accord || null,
        transform: `translate(${b.x},${b.y})`,
      });

      if (n.shape === 'hex') {
        const c = 14;
        const pts = `${c},0 ${b.w - c},0 ${b.w},${b.h / 2} ${b.w - c},${b.h} ${c},${b.h} 0,${b.h / 2}`;
        g.appendChild(svgEl('polygon', { class: 'node-bg', points: pts }));
      } else {
        if (n.stack) {
          g.appendChild(svgEl('rect', { x: 4, y: 4, width: b.w - 8, height: b.h, rx: 7, fill: '#141821', stroke: '#2a303d', 'stroke-width': 1 }));
        }
        const clipId = `hero-clip-${uiState.heroMode}-${n.id}`;
        const cp = svgEl('clipPath', { id: clipId });
        cp.appendChild(svgEl('rect', { width: b.w, height: b.h, rx: 7 }));
        g.appendChild(cp);
        g.appendChild(svgEl('rect', { class: 'node-bg', width: b.w, height: b.h, rx: 7 }));
        g.appendChild(svgEl('rect', { x: 0, y: 0, width: 3.5, height: b.h, fill: STRIPE[n.bucket] || '#9aa0a6', 'clip-path': `url(#${clipId})` }));
      }

      const leftPad = n.shape === 'hex' ? 18 : 12;
      const gHost = svgEl('g', { transform: `translate(${leftPad},10)`, style: `color:${STRIPE[n.bucket] || '#9aa0a6'}` });
      gHost.innerHTML = glyphInner(GLYPH_FOR[n.bucket] || 'g-ok');
      g.appendChild(gHost);

      g.appendChild(svgEl('text', { class: 'node-title', x: leftPad + 18, y: 20 }, n.title));
      g.appendChild(svgEl('text', { class: 'node-sub', x: leftPad + 18, y: 38 }, n.sub));

      // Verbatim Elemental Model Badge
      const item = BY_KEY[n.model] || BY_KEY.h;
      const mp = svgEl('g', { class: 'node-model-pill' });
      const dim = populateBadgeG(mp, item, uiState.pack, 22, idx + 11);
      const badgeRight = n.shape === 'hex' ? b.w - 18 : b.w - 10;
      mp.setAttribute('transform', `translate(${badgeRight - dim.w},${n.shape === 'hex' ? 14 : 9})`);
      g.appendChild(mp);

      if (n.pips && n.pips.length) {
        const pg = svgEl('g', { transform: `translate(${badgeRight - (n.pips.length - 1) * 11 - 4},38)` });
        n.pips.forEach((v, pi) => pg.appendChild(svgEl('circle', { class: 'node-wit-pip', cx: pi * 11, cy: 0, r: 3.5, 'data-verdict': v })));
        g.appendChild(pg);
      }

      if (n.shape !== 'hex') {
        g.appendChild(svgEl('line', { class: 'node-footer-line', x1: 10, y1: 49, x2: b.w - 10, y2: 49 }));
        g.appendChild(svgEl('text', { class: 'node-footer-tok', x: 12, y: 64 }, n.tok));
        if (n.host && n.host !== 'local') {
          const hw = Math.max(44, n.host.length * 6.8 + 12);
          const hp = svgEl('g', { transform: `translate(${12 + n.tok.length * 7.2 + 8},53)` });
          hp.appendChild(svgEl('rect', { class: 'node-host-bg', width: hw, height: 15, rx: 4 }));
          hp.appendChild(svgEl('text', { class: 'node-host-text', x: 6, y: 11.2 }, n.host));
          g.appendChild(hp);
        }
        g.appendChild(svgEl('text', { class: 'node-footer-meta', x: b.w - 10, y: 64, 'text-anchor': 'end' }, n.meta));
      }

      g.addEventListener('click', (ev) => {
        uiState.selectedNodeId = n.id;
        const surf = document.getElementById('hero-graph-surface');
        if (surf && typeof surf.getBoundingClientRect === 'function' && ev && typeof ev.clientX === 'number') {
          const sr = surf.getBoundingClientRect();
          emitGridPulse(ev.clientX - sr.left, ev.clientY - sr.top);
        }
        renderHeroGraph();
      });
      svg.appendChild(g);
    });

    // Inspector Strip
    const sel = graph.nodes.find((n) => n.id === uiState.selectedNodeId) || graph.nodes[0];
    const selItem = BY_KEY[sel.model] || BY_KEY.h;
    const insp = document.getElementById('hero-dag-inspector');
    if (insp) {
      insp.style.setProperty('--stripe', STRIPE[sel.bucket] || '#4f8cff');
      const pillCls = sel.bucket === 'ok' ? 'pill-ok'
        : (sel.bucket === 'sealed' ? 'pill-sealed'
          : (sel.bucket === 'superseded' ? 'pill-superseded'
            : (sel.bucket === 'waiting_hold' ? 'pill-hold' : 'pill-info')));
      insp.innerHTML = `
        <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">
          <strong style="font-size:13.5px">${sel.title}</strong>
          <span class="pill ${pillCls}">${glyphSvg(GLYPH_FOR[sel.bucket] || 'g-ok', 12)}${sel.sub}</span>
          <span class="mono muted" style="font-size:11.5px">Model: ${selItem.name} (${selItem.symbol})</span>
        </div>
        <div style="font-size:12.5px;color:var(--ink-muted);margin-top:4px">${sel.detail}</div>
        <div class="h-metrics mono tnum" style="margin-top:5px">
          <span>paths: <strong style="color:var(--ink-fg)">${sel.paths}</strong></span>
          <span>host: <strong style="color:var(--ink-fg)">${sel.host}</strong></span>
          <span>usage: <strong style="color:var(--ink-fg)">${sel.tok}</strong></span>
        </div>
      `;
    }

    document.querySelectorAll('[data-hero-mode]').forEach((b) => b.classList.toggle('active', b.dataset.heroMode === uiState.heroMode));
    const btnTD = document.getElementById('btn-orient-td');
    const btnLR = document.getElementById('btn-orient-lr');
    if (btnTD && btnLR) {
      btnTD.classList.toggle('active', isTD);
      btnTD.setAttribute('aria-pressed', String(isTD));
      btnLR.classList.toggle('active', !isTD);
      btnLR.setAttribute('aria-pressed', String(!isTD));
    }
  }

  // =========================================================================
  // 7. SECTION 02: HYBRID WORKSPACE ENGINE (with v1.2.3 OverlayFS CoW)
  // =========================================================================
  function renderNc3() {
    const stage = document.getElementById('nc3-stage');
    const ctrls = document.getElementById('nc3-controls');
    if (!stage || !ctrls) return;
    document.getElementById('nc3-mode-shared')?.classList.toggle('active', uiState.nc3Mode === 'shared');
    document.getElementById('nc3-mode-wt')?.classList.toggle('active-err', uiState.nc3Mode === 'wt');
    ctrls.classList.toggle('hidden', uiState.nc3Mode === 'wt');

    if (uiState.nc3Mode === 'wt') {
      stage.innerHTML = `
        <div class="surface col-7 stack-sm mono" style="font-size:12px">
          <div style="color:var(--err-fg);font-weight:600">${glyphSvg('g-err', 12)} BLANKET WORKTREE-PER-AGENT (12 FULL CLONES BY DEFAULT)</div>
          <div class="grid-2" style="gap:10px">
            <div class="stripe-card stripe-err">../wt-agent-1/ <span class="muted">· 1.8 GB cold build cache</span></div>
            <div class="stripe-card stripe-err">../wt-agent-2/ <span class="muted">· blind to types changed in wt-1</span></div>
            <div class="stripe-card stripe-err">../wt-agent-3/ <span class="muted">· duplicate go test thrashes CPU</span></div>
            <div class="stripe-card stripe-err">../wt-swarm-B/ <span class="muted">· zero awareness of Swarm A edits</span></div>
          </div>
        </div>
        <div class="surface col-5 stack-sm" style="font-size:13px">
          <div class="mono" style="color:var(--err-fg);font-weight:600;font-size:12px">WHY BLANKET WORKTREES DON'T SCALE</div>
          <ul style="margin:0;padding-left:18px;color:var(--ink-muted);display:flex;flex-direction:column;gap:7px">
            <li>Every agent rebuilds cold Go / Rust / TS caches from scratch.</li>
            <li>Workers can’t see sibling interface changes until a serial merge wall.</li>
            <li>Use worktrees or CoW overlays surgically when files collide — not blindly for every agent.</li>
          </ul>
        </div>
      `;
      return;
    }

    const rowsByStep = {
      1: [
        { path: 'internal/auth/**', owner: 'Swarm A · @coder-1 (workspace: "inherit")', badge: 'WRITE LEASE', glyph: 'g-running', stripe: 'stripe-active', pill: 'pill-info' },
        { path: 'internal/store/**', owner: 'Swarm A · @coder-2 (enforced local task lease)', badge: 'WRITE LEASE', glyph: 'g-running', stripe: 'stripe-active', pill: 'pill-info' },
        { path: 'cmd/server/**', owner: 'Swarm B · @api-1 (Peer Workspace Bus)', badge: 'SIBLING SWARM', glyph: 'g-ok', stripe: 'stripe-ok', pill: 'pill-ok' },
        { path: 'web/components/**', owner: 'Solo Chat · you (soft claim)', badge: 'SOLO SESSION', glyph: 'g-lock', stripe: 'stripe-sealed', pill: 'pill-sealed' },
      ],
      2: [
        { path: 'internal/auth/**', owner: 'Swarm A · @coder-1 reported → @integ-1 UNLOCKED', badge: 'READ DOWNGRADE', glyph: 'g-superseded', stripe: 'stripe-sup', pill: 'pill-superseded' },
        { path: 'internal/store/**', owner: 'Swarm A · @coder-2 still editing', badge: 'WRITE LEASE', glyph: 'g-running', stripe: 'stripe-active', pill: 'pill-info' },
        { path: 'cmd/server/**', owner: 'Swarm B · @api-1 reads fresh auth types live', badge: 'LIVE VISIBILITY', glyph: 'g-ok', stripe: 'stripe-ok', pill: 'pill-ok' },
        { path: 'web/components/**', owner: 'Solo Chat · PostToolUse keeps paths disjoint', badge: 'ZERO CONFLICTS', glyph: 'g-ok', stripe: 'stripe-ok', pill: 'pill-ok' },
      ],
      3: [
        { path: 'go test -race ./... (6 concurrent callers)', owner: 'Swarm A + Swarm B + @ver-claude + @ver-google + Solo', badge: '1 COALESCED BUILD', glyph: 'g-ok', stripe: 'stripe-ok', pill: 'pill-ok' },
        { path: 'CPU Semaphore · GOMAXPROCS=4 -p 2', owner: 'Host BuildBroker prevents laptop thermal meltdown', badge: 'GOCACHE SHARED', glyph: 'g-running', stripe: 'stripe-active', pill: 'pill-info' },
        { path: 'tree_sha256: 9a4e…c102 (LRU + SQLite WAL)', owner: 'Read-only witnesses verify receipt in 1.2ms', badge: 'ED25519 RECEIPT', glyph: 'g-ok', stripe: 'stripe-warn', pill: 'pill-warn' },
        { path: 'Fail-Closed Command Guard', owner: 'Rejects -exec/-toolexec, path traversal & unsafe env', badge: 'FAIL-CLOSED', glyph: 'g-lock', stripe: 'stripe-sealed', pill: 'pill-sealed' },
      ],
      4: [
        { path: 'internal/codec/frame.go (COLLISION DETECTED)', owner: 'Swarm A + Tournament Child B both need same file', badge: 'FALLBACK TRIGGERED', glyph: 'g-warn', stripe: 'stripe-warn', pill: 'pill-warn' },
        { path: 'workspace: "worktree" · scoped_paths: ["internal/codec/**"]', owner: 'include_dirty_paths snapshots ONLY matching dirty files', badge: 'SURGICAL WORKTREE', glyph: 'g-lock', stripe: 'stripe-sealed', pill: 'pill-sealed' },
        { path: 'Remote Linux fuse-overlayfs CoW (v1.2.3)', owner: 'Zero-copy instant isolated upperdir for remote mesh workers', badge: 'OVERLAYFS COW', glyph: 'g-running', stripe: 'stripe-active', pill: 'pill-info' },
        { path: 'merge_child(allow_disjoint_dirty=true)', owner: 'Lands winner cleanly; ErrUnmergedChanges blocks accidental kill', badge: 'SAFE LANDING', glyph: 'g-ok', stripe: 'stripe-ok', pill: 'pill-ok' },
      ],
    };

    const notesByStep = {
      1: '90% of swarm work touches disjoint files. Nectere keeps Swarm A, Swarm B, and your solo Antigravity chat in ONE working tree with enforced local Nexum task leases — zero duplicate build caches, instant visibility.',
      2: 'downgrade_to_read_on_report immediately drops @coder-1’s write lock to read-only on report, waking queued integrators while witnesses review. Zero branch merges needed.',
      3: 'Phase 0B BuildBroker (nex_verify_run) is callable by BOTH workers and read-only verifiers: identical builds single-flight coalesce into 1 run and return an Ed25519-signed ExecutionReceipt.',
      4: 'When two agents genuinely must edit the exact same file (or race competing implementations), Nectere spawns a surgical scoped worktree locally — or an instant zero-copy fuse-overlayfs CoW workspace on remote Linux (v1.2.3) — and lands winners cleanly via merge_child.',
    };

    const rightTitle = uiState.nc3Step === 4 ? 'SURGICAL WORKTREE + OVERLAYFS COW'
      : (uiState.nc3Step === 3 ? 'PHASE 0B SINGLE-FLIGHT BUILD BROKER' : 'SHARED TREE + PEER WORKSPACE BUS');
    stage.innerHTML = `
      <div class="surface col-7 stack-sm">
        <div class="surface-head" style="margin-bottom:0">
          <span class="muted">${uiState.nc3Step === 4 ? 'HYBRID · MAIN TREE + SCOPED WORKTREE / OVERLAYFS' : 'ONE WORKING TREE · /repos/app (0 extra worktrees)'}</span>
          <span style="color:var(--ok-fg);font-weight:600">${uiState.nc3Step === 4 ? 'SCOPED ISOLATION' : 'WARM CACHE'}</span>
        </div>
        ${rowsByStep[uiState.nc3Step].map((r) => `
          <div class="stripe-card ${r.stripe} row-between mono" style="font-size:12px">
            <div>
              <div style="color:var(--ink-fg);font-weight:600">${r.path}</div>
              <div class="muted" style="margin-top:2px">${r.owner}</div>
            </div>
            <span class="pill ${r.pill}">${glyphSvg(r.glyph, 12)}${r.badge}</span>
          </div>
        `).join('')}
      </div>
      <div class="surface col-5 stack-md" style="justify-content:space-between">
        <div class="stack-sm">
          <div class="mono" style="color:var(--info-fg);font-size:12px;font-weight:600">${rightTitle}</div>
          <p style="margin:0;font-size:13.5px;color:var(--ink-secondary);line-height:1.62">${notesByStep[uiState.nc3Step]}</p>
        </div>
        <div class="tray mono muted" style="font-size:12px">
          <div style="color:var(--ink-fg);font-weight:600;margin-bottom:4px">Best of both worlds:</div>
          Shared tree by default · surgical <span style="color:var(--sealed-fg)">worktree</span> &amp; <span style="color:var(--info-fg)">fuse-overlayfs</span> CoW on collision · <span style="color:var(--ok-fg)">ErrUnmergedChanges</span> kill guard.
        </div>
      </div>
    `;

    document.querySelectorAll('[data-nc3-step]').forEach((b) => {
      b.classList.toggle('active-ok', parseInt(b.dataset.nc3Step, 10) === uiState.nc3Step);
    });
  }

  // =========================================================================
  // 8. SECTION 03: MODE A MESH-FIRST ROUTING & SCOREHOST
  // =========================================================================
  function renderNc4() {
    const isDormant = !uiState.nc4Live || uiState.nc4Policy === 'local_only';
    const lbl = document.getElementById('nc4-toggle-lbl');
    if (lbl) {
      lbl.textContent = isDormant ? 'DORMANT (0 EGRESS)' : `MODE A · ${uiState.nc4Policy.toUpperCase()}`;
      lbl.style.color = isDormant ? 'var(--ink-muted)' : 'var(--ok-fg)';
    }

    // Sync topbar freshness pill live with Mesh toggle!
    const topDot = document.getElementById('top-fresh-dot');
    const topHosts = document.getElementById('top-mesh-hosts');
    if (topDot && topHosts) {
      topDot.className = isDormant ? 'status-dot warn' : 'status-dot ok';
      topHosts.textContent = isDormant ? 'local only' : '3 hosts';
    }

    const heavyTarget = isDormant ? 0 : 1;
    const hosts = [
      {
        name: 'MacBook Pro · Local (8c)',
        role: isDormant ? 'All local tasks (0 network egress)' : (uiState.nc4Policy === 'auto_resource' ? 'Coordinator + light UX / doc tasks' : (uiState.nc4Policy === 'mesh_only' ? 'Coordinator only (fail-closed remote)' : 'Coordinator + fallback only')),
        score: isDormant ? 'LOCAL' : (uiState.nc4HeavySim ? 'ScoreHost: 41' : 'ScoreHost: 68'),
        cpuIdle: uiState.nc4HeavySim && heavyTarget === 0 ? '12% idle (HOT)' : (isDormant ? '58% idle' : '89% idle · cool'),
        mem: '25 GiB avail',
        ping: '0ms local',
        sync: 'fp: e60a5c23 · GoCache warm',
        activeTask: uiState.nc4HeavySim && heavyTarget === 0 ? '⚡ go test -race ./... (throttling laptop)' : (isDormant ? '6 / 8 slots local' : '2 / 8 slots (UX + coord)'),
      },
      {
        name: 'Linux Build Box · 64c',
        role: 'Heavy Compute: Race Tests, Fuzz, Benchmarks',
        score: isDormant ? 'OFFLINE' : 'ScoreHost: 97 ★',
        cpuIdle: isDormant ? 'dormant' : (uiState.nc4HeavySim && heavyTarget === 1 ? '74% idle · running race' : '95% idle'),
        mem: '96 GiB avail',
        ping: isDormant ? 'dormant' : '11ms E2EE',
        sync: isDormant ? 'sandbox: {}' : 'fuse-overlayfs CoW · warm',
        activeTask: isDormant ? 'offline (opt-in)' : (uiState.nc4HeavySim && heavyTarget === 1 ? '⚡ AUTO-ROUTED: heavy_compute race test ✓' : '14 / 64 slots · ready'),
      },
      {
        name: 'Remote Cloudtop · GPU (16c)',
        role: 'Verifier Farm + Parallel Integration Pool',
        score: isDormant ? 'OFFLINE' : 'ScoreHost: 84',
        cpuIdle: isDormant ? 'dormant' : '88% idle',
        mem: '48 GiB avail',
        ping: isDormant ? 'dormant' : '19ms E2EE',
        sync: isDormant ? 'sandbox: {}' : 'OpWorkspaceLeaseDelta ✓',
        activeTask: isDormant ? 'offline (opt-in)' : (uiState.nc4Policy === 'prefer_mesh' || uiState.nc4Policy === 'mesh_only' ? '8 / 16 slots · witnesses + integ' : '4 / 16 slots · standby'),
      },
    ];

    const rack = document.getElementById('nc4-rack');
    if (rack) {
      rack.innerHTML = hosts.map((h, i) => {
        const lit = i === 0 || !isDormant;
        const isWinner = !isDormant && uiState.nc4HeavySim && i === heavyTarget;
        const stripeCls = isWinner ? 'stripe-ok' : (lit ? (i === 0 ? 'stripe-active' : 'stripe-ok') : '');
        return `
          <div class="stripe-card ${stripeCls} stack-sm" style="background:var(--surface-card);padding:14px 14px 14px 17px;opacity:${lit ? '1' : '0.58'};${isWinner ? 'border-color:var(--ok-border);box-shadow:0 0 22px rgba(34,197,94,0.18);' : ''}">
            <div class="space-between mono" style="font-size:12px">
              <span style="display:inline-flex;align-items:center;gap:7px;font-weight:600;color:var(--ink-fg)">
                <span class="status-dot ${lit ? 'ok' : ''}"></span>${h.name}
              </span>
              <span class="pill ${lit ? 'pill-ok' : ''}">${h.score}</span>
            </div>
            <div style="font-size:12.5px;color:var(--ink-muted)">${h.role}</div>
            <div class="h-metrics mono tnum">
              <span>${h.cpuIdle}</span>
              <span>${h.mem}</span>
              <span>${h.ping}</span>
            </div>
            <div class="tray space-between mono" style="padding:7px 9px;font-size:11.5px">
              <span style="color:${isWinner ? 'var(--ok-fg)' : 'var(--ink-fg)'};font-weight:${isWinner ? '600' : '400'}">${h.activeTask}</span>
              <span style="color:${lit ? 'var(--info-fg)' : 'var(--ink-muted)'}">${h.sync}</span>
            </div>
          </div>
        `;
      }).join('');
    }

    const bar = document.getElementById('nc4-bar');
    if (bar) {
      bar.innerHTML = isDormant
        ? `<span class="muted">${glyphSvg('g-pending', 12)} Default sidecar ships with sandbox: {} and zero outbound network egress. Flip toggle or pick auto_resource to preview Mode A ScoreHost routing.</span>
           <span class="pill pill-info">100% Opt-In</span>`
        : `<span style="color:var(--ok-fg)">${glyphSvg('g-ok', 12)} MODE A (${uiState.nc4Policy}) · 30-worker cross-node stress verified · 16 OS telemetry signals · fuse-overlayfs CoW</span>
           <span class="pill pill-sealed">${glyphSvg('g-lock', 12)} ActionCard (&lt;3.5 KB Ed25519): Approve Prod Cut</span>`;
    }

    document.querySelectorAll('[data-nc4-policy]').forEach((b) => b.classList.toggle('active', b.dataset.nc4Policy === uiState.nc4Policy));
    const heavyBtn = document.getElementById('nc4-heavy-btn');
    if (heavyBtn) {
      heavyBtn.classList.toggle('active-ok', uiState.nc4HeavySim);
      heavyBtn.textContent = uiState.nc4HeavySim ? '✓ Heavy Race Test Offloaded (Reset)' : '⚡ Simulate heavy_compute Race Test';
    }
  }

  // =========================================================================
  // 9. SECTION 04: TWO-PLANE CONVERGENCE COCKPIT (with Live Elemental Badges)
  // =========================================================================
  const nc1Scenarios = {
    clean: {
      btnCls: 'active-ok',
      status: 'SETTLED <5ms',
      pillCls: 'pill-ok',
      glyph: 'g-ok',
      disc: [
        { model: 'h', who: '@coder-1', stripe: 'stripe-active', text: '[#task:auth] Patched token refresh race; unit tests green via nex_verify_run.' },
        { model: '3p', who: '@ver-claude', stripe: 'stripe-ok', text: 'Verified edge cases + Ed25519 ExecutionReceipt — clean.' },
        { model: 'flash-next', who: '@ver-google', stripe: 'stripe-ok', text: 'Verified diff & race test output — approved.' },
      ],
      comm: [
        { stripe: 'stripe-ok', glyph: 'g-ok', text: 'WorkReport sha256:9f4c…e81 · Gen 1' },
        { stripe: 'stripe-ok', glyph: 'g-ok', text: '2/2 Cross-Family Witnesses APPROVED (Opus 5.5 + Flash Next)' },
        { stripe: 'stripe-ok', glyph: 'g-ok', text: 'auto_settle → TaskAccepted · downstream unblocked' },
      ],
    },
    dissent: {
      btnCls: 'active-err',
      status: 'BLOCK_FAST → GEN 2',
      pillCls: 'pill-err',
      glyph: 'g-err',
      disc: [
        { model: 'h', who: '@coder-2', stripe: 'stripe-active', text: '[#task:cache] Submitted LRU eviction rewrite.' },
        { model: '3p', who: '@ver-claude', stripe: 'stripe-err', text: 'BLOCKING: mutex released before pointer swap on line 84.' },
        { model: 'ne', who: '@coordinator', stripe: 'stripe-warn', text: 'Cancelled idle sibling witness; injected calibration into Gen 2.' },
      ],
      comm: [
        { stripe: 'stripe-err', glyph: 'g-err', text: 'block_fast tripped on 1st dissent — zero wasted 2nd review tokens' },
        { stripe: 'stripe-active', glyph: 'g-running', text: 'Auto-rework Gen 2 dispatched with exact line-84 fix brief' },
        { stripe: 'stripe-ok', glyph: 'g-ok', text: 'Gen-2 approved by both families → settled cleanly' },
      ],
    },
    spec: {
      btnCls: 'active',
      status: 'SPEC RENEGOTIATED',
      pillCls: 'pill-info',
      glyph: 'g-superseded',
      disc: [
        { model: 'ti', who: '@coder-3', stripe: 'stripe-warn', text: '[#hazards] Acceptance criteria contradict live API schema.' },
        { model: 'ne', who: '@coordinator', stripe: 'stripe-sealed', text: 'Updated PlanRevision #2 via nex_task_mutate with corrected contract.' },
      ],
      comm: [
        { stripe: 'stripe-active', glyph: 'g-warn', text: 'outcome: specification_defect_reported (no blind retry loop)' },
        { stripe: 'stripe-sup', glyph: 'g-superseded', text: 'Prior task marked superseded; replacement task leased cleanly' },
      ],
    },
  };

  function renderNc1() {
    const s = nc1Scenarios[uiState.nc1Scenario] || nc1Scenarios.clean;
    const discEl = document.getElementById('nc1-discussion');
    if (discEl) {
      discEl.innerHTML = '';
      s.disc.forEach((entry, idx) => {
        const card = document.createElement('div');
        card.className = `stripe-card ${entry.stripe} plane-entry`;
        const bSlot = document.createElement('div');
        bSlot.className = 'plane-badge-slot';
        bSlot.appendChild(createHtmlBadge(entry.model, uiState.pack, 24, idx + 31));
        const body = document.createElement('div');
        body.className = 'plane-body mono';
        body.innerHTML = `<strong style="color:var(--info-fg)">${entry.who}</strong> <span style="color:var(--ink-secondary)">${entry.text}</span>`;
        card.appendChild(bSlot);
        card.appendChild(body);
        discEl.appendChild(card);
      });
    }
    const commEl = document.getElementById('nc1-commitment');
    if (commEl) {
      commEl.innerHTML = s.comm.map((c) => `
        <div class="stripe-card ${c.stripe}" style="display:flex;align-items:center;gap:8px">
          ${glyphSvg(c.glyph, 13)}
          <span>${c.text}</span>
        </div>
      `).join('');
    }
    const st = document.getElementById('nc1-status');
    if (st) {
      st.className = `pill ${s.pillCls}`;
      st.innerHTML = `${glyphSvg(s.glyph, 12)}${s.status}`;
    }
    document.querySelectorAll('[data-nc1]').forEach((b) => {
      b.classList.remove('active', 'active-ok', 'active-err');
      if (b.dataset.nc1 === uiState.nc1Scenario) b.classList.add(s.btnCls);
    });
  }

  // =========================================================================
  // 10. SECTION 05: ANTIGRAVITY DROP-IN BAY (Verbatim Badges, Glyphs & Cards)
  // =========================================================================
  const TRAY_ELEMENTS = ['h', 'ne', 'kr', 'ti', 'flash-next', '3p'];

  function renderNc5Badges() {
    const el = document.getElementById('nc5-badges');
    if (!el) return;
    el.innerHTML = '';
    const packNames = { elements: 'Elements (SVG)', physics: 'Elemental (3D Gyro)', text: 'Text' };
    const lbl = document.getElementById('nc5-pack-label');
    if (lbl) lbl.textContent = packNames[uiState.pack] || 'Elements';

    TRAY_ELEMENTS.forEach((key, idx) => {
      const item = BY_KEY[key];
      const tile = document.createElement('div');
      tile.className = 'badge-tile';
      tile.setAttribute('data-model-tone', item.tone);
      tile.appendChild(createHtmlBadge(key, uiState.pack, 30, idx + 51));
      const meta = document.createElement('div');
      meta.className = 'badge-tile-meta';
      meta.innerHTML = `<div class="badge-tile-name">${item.name}</div><div class="badge-tile-sub">${item.role}</div>`;
      tile.appendChild(meta);
      el.appendChild(tile);
    });
  }

  function renderNc5Glyphs() {
    const el = document.getElementById('nc5-glyph-strip');
    if (!el) return;
    const items = [
      ['g-running', 'pill-info', 'Running'],
      ['g-ok', 'pill-ok', 'Accepted'],
      ['g-waiting', 'pill-info', 'In review'],
      ['g-hold', 'pill-hold', 'On hold'],
      ['g-lock', 'pill-sealed', 'Sealed Accord'],
      ['g-warn', 'pill-warn', 'Blocked'],
      ['g-err', 'pill-err', 'Dissent'],
      ['g-superseded', 'pill-superseded', 'Superseded'],
      ['g-skipped', 'pill-ghost', 'Bypassed'],
      ['g-cancelled', 'pill-ghost', 'Cancelled'],
      ['g-cluster', 'pill-info', 'Sub-swarm'],
    ];
    el.innerHTML = items.map(([id, cls, lbl]) => `<span class="pill ${cls}">${glyphSvg(id, 12)}${lbl}</span>`).join('');
  }

  const nc5Cards = {
    swarm: `
      <div class="nc-card">
        <div class="nc-header">
          <div class="space-between">
            <span style="display:inline-flex;align-items:center;gap:7px;font-weight:650;font-size:13px">
              <span class="status-dot ok"></span>ui://nectere/swarm-card.html
            </span>
            <span class="pill pill-ok">${glyphSvg('g-ok', 12)}3/3 SETTLED · v1.2.3</span>
          </div>
          <div class="h-metrics mono tnum">
            <span>Graph TD</span><span>DAG Surgery live</span><span>BuildBroker</span><span>cross_family</span>
          </div>
        </div>
        <div class="nc-body">
          <div class="grid-3" style="gap:8px">
            <div class="stripe-card stripe-ok mono" style="font-size:12px">api_routes ✓</div>
            <div class="stripe-card stripe-ok mono" style="font-size:12px">nex_verify_run ✓</div>
            <div class="stripe-card stripe-active mono" style="font-size:12px">integ_e2e ●</div>
          </div>
        </div>
      </div>`,
    mesh: `
      <div class="nc-card">
        <div class="nc-header">
          <div class="space-between">
            <span style="display:inline-flex;align-items:center;gap:7px;font-weight:650;font-size:13px">
              <span class="status-dot ok"></span>ui://nectere/mesh-card.html
            </span>
            <span class="pill pill-info">MODE A · 3 HOSTS · E2EE</span>
          </div>
          <div class="h-metrics mono tnum">
            <span>Comlink v3</span><span>ScoreHost 16 metrics</span><span>fuse-overlayfs CoW</span>
          </div>
        </div>
        <div class="nc-body">
          <div class="stripe-card stripe-ok mono" style="font-size:12px">
            MacBook (coord) ⇄ Linux-64c (Score 97 · race tests) ⇄ Cloudtop-16c (verifiers)
          </div>
        </div>
      </div>`,
    proof: `
      <div class="nc-card">
        <div class="nc-header">
          <div class="space-between">
            <span style="display:inline-flex;align-items:center;gap:7px;font-weight:650;font-size:13px">
              <img src="./logo-accord-hex.svg" width="18" height="18" alt="" aria-hidden="true" style="border-radius:4px" />
              ui://nectere/proof-card.html
            </span>
            <span class="pill pill-sealed">${glyphSvg('g-lock', 12)}OFFLINE VERIFIED</span>
          </div>
          <div class="h-metrics mono tnum">
            <span>Nexum v3.1.0</span><span>ProofCache 64 MiB LRU</span><span>0 private keys</span>
          </div>
        </div>
        <div class="nc-body">
          <div class="stripe-card stripe-sealed mono" style="font-size:12px">
            dag-ctl swarm verify --recursive swm-20261212 → PASS (3072-bit Paillier + Ed25519)
          </div>
        </div>
      </div>`,
  };

  function renderNc5Card() {
    const el = document.getElementById('nc5-card-preview');
    if (el) el.innerHTML = nc5Cards[uiState.nc5Card] || nc5Cards.swarm;
    document.querySelectorAll('[data-nc5-card]').forEach((b) => b.classList.toggle('active', b.dataset.nc5Card === uiState.nc5Card));
  }

  // =========================================================================
  // 11. APPEARANCE CONTROLS (Pack, Plasma Grid, Brightness, Progress)
  // =========================================================================
  function setPack(pack) {
    uiState.pack = (pack === 'elements' || pack === 'physics' || pack === 'text') ? pack : 'elements';
    document.querySelectorAll('[data-pack]').forEach((b) => {
      const on = b.dataset.pack === uiState.pack;
      b.classList.toggle('active', on);
      b.setAttribute('aria-pressed', String(on));
    });
    const labels = { elements: 'Elements', physics: 'Elemental (3D Gyro)', text: 'Text' };
    const pill = document.getElementById('hero-pack-pill');
    if (pill) pill.textContent = `Pack: ${labels[uiState.pack]}`;
    renderHeroGraph();
    renderNc1();
    renderNc5Badges();
  }

  function applyBrightness(pct) {
    uiState.brightness = Math.max(20, Math.min(200, Number(pct) || 100));
    const b = uiState.brightness / 100;
    const badgeBright = b <= 1 ? (0.45 + 0.55 * b) : (1 + (b - 1) * 0.48);
    const badgeSat = b <= 1 ? (0.25 + 0.75 * b) : (1 + (b - 1) * 0.65);
    const hi = Math.max(0, b - 1);
    const rootStyle = document.documentElement?.style;
    if (rootStyle && typeof rootStyle.setProperty === 'function') {
      rootStyle.setProperty('--plasma-brightness', b.toFixed(3));
      rootStyle.setProperty('--plasma-badge-bright', badgeBright.toFixed(3));
      rootStyle.setProperty('--plasma-badge-sat', badgeSat.toFixed(3));
      rootStyle.setProperty('--plasma-glow-blur', hi > 0.01 ? `${(hi * 7.5).toFixed(2)}px` : '0px');
      rootStyle.setProperty('--plasma-glow-mix', hi > 0.01 ? `${Math.round(hi * 58)}%` : '0%');
    }
    const slider = document.getElementById('brightness-slider');
    const resetBtn = document.getElementById('brightness-reset');
    if (slider) slider.value = String(uiState.brightness);
    if (resetBtn) resetBtn.textContent = `${uiState.brightness}%`;
    redrawAllGyros();
  }

  function applyBg(bgId) {
    uiState.bg = BG_SPECTRUM[bgId] ? bgId : 'krypton';
    const spec = BG_SPECTRUM[uiState.bg];
    const rootStyle = document.documentElement?.style;
    if (rootStyle && typeof rootStyle.setProperty === 'function') {
      rootStyle.setProperty('--plasma-slider-hue', spec.hue);
    }
    const surf = document.getElementById('hero-graph-surface');
    if (surf) surf.setAttribute('data-living-grid', uiState.bg);
    if (gridCanvas) gridCanvas.style.display = uiState.bg === 'off' ? 'none' : 'block';
    document.querySelectorAll('[data-bg]').forEach((b) => b.classList.toggle('active', b.dataset.bg === uiState.bg));
    const pill = document.getElementById('hero-bg-pill');
    if (pill) pill.textContent = `Grid: ${uiState.bg[0].toUpperCase() + uiState.bg.slice(1)}`;
  }

  // Event bindings
  document.querySelectorAll('[data-pack]').forEach((b) => b.addEventListener('click', () => setPack(b.dataset.pack)));
  document.querySelectorAll('[data-bg]').forEach((b) => b.addEventListener('click', () => applyBg(b.dataset.bg)));
  document.getElementById('brightness-slider')?.addEventListener('input', (e) => applyBrightness(e.target.value));
  document.getElementById('brightness-reset')?.addEventListener('click', () => applyBrightness(100));
  document.querySelectorAll('[data-prog]').forEach((b) => b.addEventListener('click', () => {
    uiState.prog = b.dataset.prog;
    document.querySelectorAll('[data-prog]').forEach((x) => x.classList.toggle('active', x.dataset.prog === uiState.prog));
    renderHeroProgressBar();
  }));

  document.querySelectorAll('[data-hero-mode]').forEach((b) => b.addEventListener('click', () => {
    uiState.heroMode = b.dataset.heroMode;
    uiState.selectedNodeId = null;
    renderHeroProgressBar();
    renderHeroGraph();
  }));
  document.getElementById('btn-orient-td')?.addEventListener('click', () => { uiState.heroOrient = 'TD'; renderHeroGraph(); });
  document.getElementById('btn-orient-lr')?.addEventListener('click', () => { uiState.heroOrient = 'LR'; renderHeroGraph(); });

  document.getElementById('nc3-mode-shared')?.addEventListener('click', () => { uiState.nc3Mode = 'shared'; renderNc3(); });
  document.getElementById('nc3-mode-wt')?.addEventListener('click', () => { uiState.nc3Mode = 'wt'; renderNc3(); });
  document.querySelectorAll('[data-nc3-step]').forEach((b) => b.addEventListener('click', () => {
    uiState.nc3Step = parseInt(b.dataset.nc3Step, 10);
    renderNc3();
  }));

  document.getElementById('nc4-toggle')?.addEventListener('click', () => {
    uiState.nc4Live = !uiState.nc4Live;
    if (uiState.nc4Live && uiState.nc4Policy === 'local_only') uiState.nc4Policy = 'auto_resource';
    renderNc4();
  });
  document.querySelectorAll('[data-nc4-policy]').forEach((b) => b.addEventListener('click', () => {
    uiState.nc4Policy = b.dataset.nc4Policy;
    uiState.nc4Live = uiState.nc4Policy !== 'local_only';
    renderNc4();
  }));
  document.getElementById('nc4-heavy-btn')?.addEventListener('click', () => {
    uiState.nc4HeavySim = !uiState.nc4HeavySim;
    renderNc4();
  });

  document.querySelectorAll('[data-nc1]').forEach((b) => b.addEventListener('click', () => {
    uiState.nc1Scenario = b.dataset.nc1;
    renderNc1();
  }));

  document.querySelectorAll('[data-nc5-card]').forEach((b) => b.addEventListener('click', () => {
    uiState.nc5Card = b.dataset.nc5Card;
    renderNc5Card();
  }));

  const copyBtn = document.getElementById('copy-install-btn');
  const copyStatus = document.getElementById('copy-install-status');
  copyBtn?.addEventListener('click', async () => {
    const cmd = document.getElementById('install-cmd')?.textContent || '';
    try {
      await navigator.clipboard.writeText(cmd);
      copyBtn.textContent = 'Copied ✓';
      if (copyStatus) copyStatus.textContent = 'Command copied — extract into ~/.gemini/config/plugins, enable Nectere, and type /nectere.';
      setTimeout(() => { copyBtn.textContent = 'Copy'; }, 1800);
    } catch {
      if (copyStatus) copyStatus.textContent = 'Clipboard blocked — select and copy the tar command above.';
    }
  });

  // Topbar section subtab highlight on click + scroll spy
  const navLinks = [...document.querySelectorAll('[data-nav-sec]')];
  navLinks.forEach((lnk) => lnk.addEventListener('click', () => {
    navLinks.forEach((a) => a.classList.toggle('active', a === lnk));
  }));
  if (typeof window.IntersectionObserver === 'function' && navLinks.length) {
    const io = new window.IntersectionObserver((entries) => {
      for (const e of entries) {
        if (e.isIntersecting) {
          navLinks.forEach((a) => a.classList.toggle('active', a.dataset.navSec === e.target.id));
        }
      }
    }, { rootMargin: '-25% 0px -60% 0px' });
    ['graphs', 'workspace', 'mesh', 'coordination', 'install'].forEach((id) => {
      const sec = document.getElementById(id);
      if (sec) io.observe(sec);
    });
  }

  // Boot everything cleanly
  initLivingGrid();
  applyBrightness(100);
  applyBg('krypton');
  renderHeroProgressBar();
  renderHeroGraph();
  renderNc3();
  renderNc4();
  renderNc1();
  renderNc5Badges();
  renderNc5Glyphs();
  renderNc5Card();
})();
