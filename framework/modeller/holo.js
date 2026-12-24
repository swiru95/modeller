/* Holographic architecture map: a small 3D projection on a 2D canvas, no dependencies.
   holoMap(rootElement, data, host) - data comes from report.py. Text from the architecture is only drawn on the
   canvas or set as textContent.
   host (optional, the VS Code extension): { fill, saved, key, hideDetach, save(positions|null), select(id), detach(),
     answer(key, value, note, also), waiting(key, note), notApplicable(key, reason), resolve(id, note), dismiss(threatId),
     session, keep(session) }
   Risk is drawn twice: solid and filled marks for what the known facts prove ("sure"), dashed and hollow marks for what
   the missing ones still allow ("risk"). */
function holoMap(root, data, host) {
  "use strict";
  host = host || {};
  root.innerHTML = `<canvas tabindex="0" aria-label="3D map of the architecture. Use [ and ] to move between objects, Enter for details. The same content is in the Components view."></canvas>
<div class="bar">
<select data-mode aria-label="Colour by"><option value="risk">Colour: risk</option><option value="data">Colour: data class</option><option value="unknowns">Colour: missing facts</option><option value="plain">Colour: plain</option></select>
<select data-path aria-label="Attack path"><option value="">Attack path: none</option></select>
<input data-find type="search" placeholder="Find…" aria-label="Find an object">
${host.answer ? '<button data-act="interview" class="primary">Interview</button>' : ""}
<button data-act="layers" aria-pressed="false">Layers</button><button data-act="top">Top</button><button data-act="view">3D</button>
<button data-act="pan" aria-pressed="false" title="Drag empty space to pan instead of rotate">Pan</button>
<button data-act="in" aria-label="Zoom in">+</button><button data-act="out" aria-label="Zoom out">−</button>
<button data-act="undo" title="Undo the last move (Cmd/Ctrl+Z)">Undo</button><button data-act="reset">Reset</button>
${host.detach ? '<button data-act="detach" title="Open the map in its own window" aria-label="Open in new window">⧉</button>' : '<button data-act="export">Export layout</button><button data-act="full">Full screen</button>'}
<button data-act="help" aria-label="Legend and controls" aria-expanded="false">?</button>
</div>
<div class="holo-legend" hidden></div>
<div class="holo-toast" role="status" hidden></div>
<div class="holo-panel" hidden></div>`;
  const canvas = root.querySelector("canvas"), ctx = canvas.getContext("2d"), panel = root.querySelector(".holo-panel");
  const toast = root.querySelector(".holo-toast"), legend = root.querySelector(".holo-legend");
  const still = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  const PAD = data.pad, HEAD = data.head, NW = data.node[0], ND = data.node[1];
  const ORDER = ["Info", "Low", "Medium", "High", "Critical"];
  const RISK = { Critical: "#ff5257", High: "#f18a59", Medium: "#fbb315", Low: "#4fd1c5", Info: "#8fb3cc" };
  const MARK = { Critical: "◆", High: "▲", Medium: "■", Low: "●", Info: "○" };
  const HOLLOW = { Critical: "◇", High: "△", Medium: "□", Low: "○", Info: "◌" };
  const verdict = o => !o.risk ? "" : o.sure === o.risk ? `${MARK[o.risk]} ${o.risk}`
    : o.sure ? `${MARK[o.sure]} ${o.sure}, could be ${o.risk}` : `${HOLLOW[o.risk]} could be ${o.risk}`;
  const higher = list => list.filter(Boolean).sort((a, b) => ORDER.indexOf(b) - ORDER.indexOf(a))[0];
  const DATA = { public: "#3b7fe0", internal: "#4f9dff", confidential: "#8cc4ff", regulated: "#e3f1ff", unknown: "#b09cff" };
  const CYAN = "#6fd8ff", INK = "#e6f7ff", DIM = "#7fa8c4";
  const LAYERS = { data_store: [0, "DATA"], integration: [130, "MESSAGING"], compute: [260, "COMPUTE"],
    network: [390, "NETWORK AND EDGE"], security_service: [520, "SECURITY"], identity: [520, "SECURITY"],
    actor: [650, "ACTORS"], external_system: [650, "ACTORS"], process: [650, "ACTORS"] };

  const nodes = new Map(), zoneById = new Map(), collapsed = new Set(), flashes = new Map();
  let zones = [];
  const store = "holo:" + data.id;
  const stored = () => {
    if (host.save) return host.saved || {};
    try { return JSON.parse(localStorage.getItem(store) || "{}"); } catch (e) { return {}; }   // private window
  };
  const persist = positions => {
    if (host.save) return host.save(positions);
    try { positions ? localStorage.setItem(store, JSON.stringify(positions)) : localStorage.removeItem(store); } catch (e) { /* ignore */ }
  };

  const cam = { yaw: -0.12, pitch: 0.92, dist: 1400, x: 0, z: 0, panX: 0, panY: 0 };
  let W = 0, H = 0, F = 900, t = 0, mode = "risk", layered = false, selected = null, path = null, drag = null;
  let find = "", panMode = false, keyed = -1, tween = null, interview = null, editing = null, undo = [], source = host.key;
  const drafts = new Map();   // notes typed but not yet saved survive a reload
  let sent = null;            // the answer on its way: its draft goes only when the new results arrive
  const setDetached = flag => { const button = root.querySelector("[data-act=detach]"); if (button) button.hidden = !!flag; };
  setDetached(host.hideDetach);

  /* ---------- projection ---------- */
  function project(x, y, z) {
    const dx = x - cam.x, dz = z - cam.z, c = Math.cos(cam.yaw), s = Math.sin(cam.yaw);
    const x1 = c * dx - s * dz, z1 = s * dx + c * dz, cp = Math.cos(cam.pitch), sp = Math.sin(cam.pitch);
    const depth = Math.max(cam.dist + z1 * cp - y * sp, 60);
    return { x: W / 2 + cam.panX + F * x1 / depth, y: H / 2 + cam.panY - F * (y * cp + z1 * sp) / depth, d: depth, k: F / depth };
  }
  function unproject(sx, sy, y) {          // screen point -> ground position at height y
    const u = (sx - W / 2 - cam.panX) / F, v = -(sy - H / 2 - cam.panY) / F;
    const cp = Math.cos(cam.pitch), sp = Math.sin(cam.pitch), c = Math.cos(cam.yaw), s = Math.sin(cam.yaw);
    const z1 = (y * cp - v * (cam.dist - y * sp)) / (v * cp - sp), x1 = u * (cam.dist + z1 * cp - y * sp);
    return [cam.x + c * x1 + s * z1, cam.z - s * x1 + c * z1];
  }

  /* ---------- structure ---------- */
  const zoneY = z => z.depth * 18;
  const chain = id => { const out = []; for (let z = id; z && zoneById.has(z); z = zoneById.get(z).parent) out.push(z); return out; };
  const foldedIn = zoneId => [...chain(zoneId)].reverse().find(z => collapsed.has(z));   // the outermost collapsed zone
  const members = id => [...nodes.values()].filter(n => chain(n.zone).includes(id));
  const targetY = n => layered ? (LAYERS[n.cls] || LAYERS.compute)[0] + 30 : (n.zone ? zoneY(zoneById.get(n.zone)) : 0) + 40;
  const itemOf = id => nodes.get(id) || zoneById.get(id);

  // what is actually drawn: objects, plus one tile per collapsed zone
  let tiles = new Map();
  const shown = id => { const n = nodes.get(id); if (!n) return null; const f = !layered && foldedIn(n.zone); return f ? tiles.get(f) : n; };

  function measureZones() {
    tiles = new Map();
    for (const zone of [...zones].sort((a, b) => b.depth - a.depth)) {
      const outer = foldedIn(zone.id);
      zone.hidden = outer && outer !== zone.id;
      if (collapsed.has(zone.id) && !zone.hidden) {
        const inside = members(zone.id);
        const x = inside.reduce((a, n) => a + n.x, 0) / (inside.length || 1), z = inside.reduce((a, n) => a + n.z, 0) / (inside.length || 1);
        tiles.set(zone.id, { id: zone.id, name: `${zone.name} (${inside.length})`, cls: "zone", zone: zone.parent, x, z, y: zoneY(zone) + 40,
          risk: higher(inside.map(n => n.risk).concat(zone.risk)), sure: higher(inside.map(n => n.sure).concat(zone.sure)),
          data: null, unknown: inside.reduce((a, n) => a + n.unknown, 0), facts: [1], home: [x, z], tile: true });
        zone.rect = [x - NW / 2 - PAD, z - ND / 2 - PAD - HEAD, x + NW / 2 + PAD, z + ND / 2 + PAD];
        continue;
      }
      const boxes = [...nodes.values()].filter(n => n.zone === zone.id).map(n => [n.x - NW / 2, n.z - ND / 2, n.x + NW / 2, n.z + ND / 2])
        .concat(zones.filter(z => z.parent === zone.id && z.rect).map(z => z.rect));
      zone.rect = boxes.length ? [Math.min(...boxes.map(b => b[0])) - PAD, Math.min(...boxes.map(b => b[1])) - PAD - HEAD,
        Math.max(...boxes.map(b => b[2])) + PAD, Math.max(...boxes.map(b => b[3])) + PAD] : null;
    }
  }

  const layerRect = () => {
    const xs = [...nodes.values()].map(n => n.x), zs = [...nodes.values()].map(n => n.z);
    return [Math.min(...xs) - 240, Math.min(...zs) - 60, Math.max(...xs) + 90, Math.max(...zs) + 60];
  };

  function fit() {
    measureZones();
    const pts = [], corner = [[0, 1], [2, 1], [0, 3], [2, 3]];
    if (layered) for (const n of nodes.values()) for (const [x, q] of corner) pts.push([layerRect()[x], targetY(n) - 30, layerRect()[q]]);
    else for (const z of zones) if (z.rect && !z.hidden) for (const [x, q] of corner) pts.push([z.rect[x], zoneY(z), z.rect[q]]);
    for (const n of nodes.values()) pts.push([n.x, targetY(n) + 60, n.z]);
    if (!pts.length) return;
    const xs = pts.map(p => p[0]), zs = pts.map(p => p[2]);
    tween = null;
    cam.x = (Math.min(...xs) + Math.max(...xs)) / 2; cam.z = (Math.min(...zs) + Math.max(...zs)) / 2;
    cam.panX = cam.panY = 0; cam.dist = 1500;
    const room = panel.hidden ? 0 : panel.offsetWidth + 16;
    for (let i = 0; i < 6; i++) {
      const s = pts.map(p => project(...p)), sx = s.map(p => p.x), sy = s.map(p => p.y);
      const w = Math.max(...sx) - Math.min(...sx), h = Math.max(...sy) - Math.min(...sy);
      cam.panX += (W - room) / 2 - (Math.max(...sx) + Math.min(...sx)) / 2;
      cam.panY += H / 2 + 24 - (Math.max(...sy) + Math.min(...sy)) / 2;
      cam.dist *= Math.max(w / ((W - room) * 0.92), h / (H * 0.8));
    }
  }

  function fly(to) {
    if (still) { Object.assign(cam, to); return; }
    tween = { from: { ...cam }, to, start: performance.now() };
  }
  function centre(id) {
    const n = shown(id) || zoneById.get(id);
    if (!n) return;
    const at = n.rect ? [(n.rect[0] + n.rect[2]) / 2, (n.rect[1] + n.rect[3]) / 2] : [n.x, n.z];
    const room = panel.hidden ? 0 : panel.offsetWidth + 16;
    fly({ x: at[0], z: at[1], panX: -room / 2, panY: 0, dist: Math.min(cam.dist, 1300) });
  }
  function zoom(f, sx, sy) {
    const before = sx === undefined ? null : unproject(sx, sy, 40);
    tween = null;
    cam.dist = Math.min(9000, Math.max(250, cam.dist * f));
    if (before) { const after = unproject(sx, sy, 40); cam.x += before[0] - after[0]; cam.z += before[1] - after[1]; }
  }

  /* ---------- drawing ---------- */
  const glow = n => (drag && drag.moved ? 0 : n);
  function line(points, color, width, blur, dash, alpha) {
    ctx.save();
    ctx.globalAlpha = alpha == null ? 1 : alpha;
    ctx.strokeStyle = color; ctx.lineWidth = width; ctx.shadowColor = color; ctx.shadowBlur = glow(blur || 0);
    if (dash) ctx.setLineDash(dash);
    ctx.beginPath();
    points.forEach((p, i) => i ? ctx.lineTo(p.x, p.y) : ctx.moveTo(p.x, p.y));
    ctx.stroke(); ctx.restore();
  }
  function fill(points, color, alpha) {
    ctx.save(); ctx.globalAlpha = alpha; ctx.fillStyle = color; ctx.beginPath();
    points.forEach((p, i) => i ? ctx.lineTo(p.x, p.y) : ctx.moveTo(p.x, p.y));
    ctx.closePath(); ctx.fill(); ctx.restore();
  }
  const font = (size, weight) => `${weight || 500} ${size}px system-ui, -apple-system, sans-serif`;
  let taken = [];                                                // label rectangles already used this frame
  function free(x, y, w, h) {
    if (taken.some(r => x < r[0] + r[2] && x + w > r[0] && y < r[1] + r[3] && y + h > r[1])) return false;
    taken.push([x, y, w, h]);
    return true;
  }
  function text(str, x, y, color, size, align, weight, pill) {
    ctx.save(); ctx.font = font(size, weight);
    ctx.textAlign = align || "center"; ctx.fillStyle = color;
    if (pill) {
      const w = ctx.measureText(str).width + 10, left = align === "left" ? x - 5 : x - w / 2;
      ctx.save(); ctx.fillStyle = "#020812d0"; ctx.fillRect(left, y - size, w, size + 5); ctx.restore();
    } else { ctx.shadowColor = "#000a14"; ctx.shadowBlur = 6; ctx.fillText(str, x, y); }
    ctx.fillText(str, x, y); ctx.restore();
  }
  const width = (str, size, weight) => { ctx.font = font(size, weight); return ctx.measureText(str).width; };

  function grid() {
    const sky = ctx.createRadialGradient(W / 2, H * 0.42, 40, W / 2, H * 0.55, Math.max(W, H) * 0.75);
    sky.addColorStop(0, "#0c2742"); sky.addColorStop(1, "#02060d");
    ctx.fillStyle = sky; ctx.fillRect(0, 0, W, H);
    const step = 80, span = 1600, cx = Math.round(cam.x / step) * step, cz = Math.round(cam.z / step) * step;
    for (let o = -span; o <= span; o += step) {
      const alpha = 0.34 * Math.pow(1 - Math.abs(o) / (span + step), 1.6), major = (o / step) % 4 === 0;
      for (const along of [0, 1]) {
        const pts = [];
        for (let a = -span; a <= span; a += 200) pts.push(along ? project(cx + o, -14, cz + a) : project(cx + a, -14, cz + o));
        line(pts, "#7fd4ff", major ? 1.3 : 0.7, major ? 6 : 0, null, major ? alpha * 1.5 : alpha);
      }
    }
  }

  const corners = (r, y) => [project(r[0], y, r[1]), project(r[2], y, r[1]), project(r[2], y, r[3]), project(r[0], y, r[3])];

  function drawZones() {
    for (const z of zones) z.hit = null;
    if (layered) return drawLayers();
    for (const z of [...zones].sort((a, b) => a.depth - b.depth)) {
      if (!z.rect || z.hidden) continue;
      const y = zoneY(z), c = corners(z.rect, y), risky = mode === "risk" && !!z.risk, on = selected === z.id;
      const color = risky ? RISK[z.sure || z.risk] : CYAN, dash = risky && !z.sure ? [7, 5] : null;
      fill(c, "#2ba7e8", collapsed.has(z.id) ? 0.14 : 0.055);
      line([...c, c[0]], on ? INK : CYAN, on ? 2 : 1, 8, z.type === "internet" ? [8, 6] : null, on ? 0.95 : 0.55);
      const [x0, z0, x1, z1] = z.rect, k = 22;
      for (const [x, q, sx, sz] of [[x0, z0, 1, 1], [x1, z0, -1, 1], [x1, z1, -1, -1], [x0, z1, 1, -1]]) {
        line([project(x + sx * k, y, q), project(x, y, q), project(x, y, q + sz * k)], color, 2.2, dash ? 4 : 10, dash);
        line([project(x, y, q), project(x, y - 12, q)], CYAN, 1, 0, null, 0.35);
      }
      const at = project(x0 + 14, y, z0 + 16), size = Math.max(9, Math.min(14, 13 * at.k));
      const label = `${collapsed.has(z.id) ? "▸ " : ""}${z.name.toUpperCase()}${risky && at.k > 0.45 ? `  · settings ${verdict(z)}` : ""}`;
      const w = width(label, size, 700);
      free(at.x - 4, at.y - size - 2, w + 8, size + 6);
      text(label, at.x, at.y, risky ? color : "#a9e4ff", size, "left", 700);
      z.hit = [at.x - 4, at.y - 14, w + 8, 20];
    }
  }

  function drawLayers() {
    const r = layerRect();
    const seen = new Map([...nodes.values()].map(n => [(LAYERS[n.cls] || LAYERS.compute)[0], (LAYERS[n.cls] || LAYERS.compute)[1]]));
    for (const [y, name] of [...seen].sort((a, b) => a[0] - b[0])) {
      const c = corners(r, y);
      fill(c, "#2ba7e8", 0.035); line([...c, c[0]], CYAN, 1, 6, null, 0.3);
      const at = project(r[0] + 16, y, r[1] + 20);
      text(name, at.x, at.y, "#a9e4ff", 11.5, "left", 700);
    }
  }

  function nodeColor(n) {
    if (mode === "risk") return n.risk ? RISK[n.sure || n.risk] : CYAN;
    if (mode === "data") return n.data ? DATA[n.data] : "#4a6b85";
    if (mode === "unknowns") return n.unknown ? "#b09cff" : n.facts.length ? "#4fd1c5" : "#4a6b85";
    return CYAN;
  }

  function shape(cls) {
    const ring = (r, y, n, turn) => Array.from({ length: n }, (_, i) => {
      const a = (turn || 0) + i * 2 * Math.PI / n; return [r * Math.cos(a), y, r * Math.sin(a)];
    });
    const prism = (r, lo, hi, n, turn) => {
      const a = ring(r, lo, n, turn), b = ring(r, hi, n, turn);
      return [b, a, ...a.map((p, i) => [p, a[(i + 1) % n], b[(i + 1) % n], b[i]])];
    };
    const spin = (r, y, apex) => { const base = ring(r, y, 4); return base.map((p, i) => [p, base[(i + 1) % 4], [0, apex, 0]]); };
    if (cls === "compute") return prism(24, -17, 17, 4, Math.PI / 4);
    if (cls === "data_store") return [...prism(22, -20, -5, 16), ...prism(22, -1, 20, 16).slice(0, 2), ring(22, 8, 16)];
    if (cls === "integration") return [-14, -1, 12].flatMap(y => prism(25, y, y + 6, 4, Math.PI / 4).slice(0, 2).concat([ring(25, y, 4, Math.PI / 4)]));
    if (cls === "network") return prism(25, -7, 7, 6);
    if (cls === "security_service" || cls === "identity") return [...spin(22, 0, 26), ...spin(22, 0, -26)];
    if (cls === "actor" || cls === "external_system") return [...spin(18, -20, 4), ...spin(9, 16, 27), ...spin(9, 16, 6)];
    if (cls === "zone") return [...prism(34, -14, 14, 4, Math.PI / 4), ...prism(22, -22, 22, 4, Math.PI / 4)];
    return prism(20, -16, 16, 8);
  }
  const SHAPES = new Map();

  function drawNode(n, faded) {
    const color = nodeColor(n), base = layered ? (LAYERS[n.cls] || LAYERS.compute)[0] : (n.zone ? zoneY(zoneById.get(n.zone)) : 0);
    const hot = selected === n.id, turn = still ? 0.5 : t * 0.25 + n.home[0] * 0.01;
    const c = Math.cos(turn), s = Math.sin(turn);
    const at = ([x, y, z]) => project(n.x + 1.3 * (c * x - s * z), n.y + 1.3 * y, n.z + 1.3 * (s * x + c * z));
    const circle = r => Array.from({ length: 33 }, (_, i) => {
      const a = i * Math.PI / 16 - (still ? 0 : t * 0.5); return project(n.x + r * Math.cos(a), base + 1, n.z + r * Math.sin(a));
    });
    const proven = mode === "risk" && !!n.sure, possible = mode === "risk" && !!n.risk && !n.sure;
    const pulse = proven && !still && ORDER.indexOf(n.sure) > 2 ? 0.5 + 0.5 * Math.sin(t * 2.4) : 0;
    ctx.save(); ctx.globalAlpha = faded ? 0.22 : 1;
    line(circle(34), color, proven ? 2 : 1.2, 8 + 10 * pulse, proven ? null : [5, 5], faded ? 0.2 : possible ? 0.65 : 0.85);
    if (proven && n.risk !== n.sure) line(circle(40), RISK[n.risk], 1.4, 0, [4, 6], faded ? 0.2 : 0.9);
    if (hot) line(circle(44), INK, 1.6, 14);
    if (keyed >= 0 && order()[keyed] === n.id) line(circle(52), "#ffffff", 2.4, 0, [3, 3]);
    const flash = flashes.get(n.id);
    if (flash) { const age = (performance.now() - flash) / 2500; if (age > 1) flashes.delete(n.id); else line(circle(36 + age * 60), INK, 3 * (1 - age), 16); }
    fill(circle(34), color, faded ? 0.03 : 0.09);
    line([project(n.x, base, n.z), project(n.x, n.y - 20, n.z)], color, 2, 10, null, faded ? 0.15 : 0.6);
    if (!SHAPES.has(n.cls)) SHAPES.set(n.cls, shape(n.cls));
    const faces = SHAPES.get(n.cls).map(face => face.map(at));
    ctx.globalCompositeOperation = "lighter";
    for (const f of faces) fill(f, color, faded ? 0.015 : hot ? 0.13 : possible ? 0.025 : proven ? 0.11 : 0.07);
    ctx.strokeStyle = color; ctx.lineWidth = hot ? 2 : proven ? 1.7 : 1.2; ctx.shadowColor = color;
    ctx.shadowBlur = glow(hot ? 18 : possible ? 3 : 10);
    if (possible) ctx.setLineDash([4, 3]);
    ctx.beginPath();
    for (const f of faces) { f.forEach((p, i) => i ? ctx.lineTo(p.x, p.y) : ctx.moveTo(p.x, p.y)); ctx.closePath(); }
    ctx.stroke(); ctx.restore();
    n.screen = project(n.x, n.y, n.z);
  }

  function drawLabel(n, faded) {
    if (faded) return;
    const top = project(n.x, n.y + 44, n.z), size = Math.max(11.5, Math.min(16, 14 * top.k)), far = top.k < 0.45;
    let tag = "";
    if (mode === "risk") tag = verdict(n);
    if (mode === "data" && n.data) tag = `data: ${n.data}`;
    if (mode === "unknowns" && n.facts.length) tag = n.unknown ? `? ${n.unknown} unknown` : "✓ all known";
    if (far && selected !== n.id) tag = mode !== "risk" || !n.risk ? "" : n.sure ? `${MARK[n.sure]} ${n.sure}` : HOLLOW[n.risk];
    const w = Math.max(width(n.name, size, 650), tag ? width(tag, size - 1.5) : 0) + 10, h = tag ? 2 * size + 4 : size + 4;
    for (const lift of [0, h, 2 * h]) {                           // move up until the label has room
      if (!free(top.x - w / 2, top.y - h - lift, w, h)) continue;
      if (lift) line([{ x: top.x, y: top.y - lift }, { x: top.x, y: top.y }], nodeColor(n), 0.8, 0, [2, 3]);
      text(n.name, top.x, top.y - lift - (tag ? size + 2 : 0), INK, size, "center", 650);
      if (tag) text(tag, top.x, top.y - lift, nodeColor(n), size - 1.5, "center", 600, true);
      return;
    }
  }

  function drawEdges(labels) {
    const onPath = new Set();
    if (path) path.nodes.slice(1).forEach((b, i) => onPath.add(path.nodes[i] + "~" + b));
    const drawn = new Set();
    for (const e of data.edges) {
      const a = shown(e.from), b = shown(e.to);
      if (!a || !b || a === b) continue;
      const hit = onPath.has(e.from + "~" + e.to) || onPath.has(e.to + "~" + e.from) || (path && e.via && e.via.some(k => onPath.has(k)));
      const key = a.id + ">" + b.id;
      if ((a.tile || b.tile) && drawn.has(key) && !hit) continue;
      drawn.add(key);
      const risky = mode === "risk" && !!e.risk && !e.telemetry && !hit;
      const color = hit ? RISK[path.sure || path.rating] : e.telemetry ? DIM : risky ? RISK[e.sure || e.risk] : CYAN;
      const lift = 34 + Math.hypot(a.x - b.x, a.z - b.z) * 0.12;
      const q = [(a.x + b.x) / 2, Math.max(a.y, b.y) + lift, (a.z + b.z) / 2];
      const curve = u => {
        const v = 1 - u;
        return project(v * v * a.x + 2 * v * u * q[0] + u * u * b.x, v * v * a.y + 2 * v * u * q[1] + u * u * b.y,
          v * v * a.z + 2 * v * u * q[2] + u * u * b.z);
      };
      const pts = Array.from({ length: 25 }, (_, i) => curve(0.08 + 0.84 * i / 24));
      const alpha = path && !hit ? 0.14 : e.telemetry ? 0.55 : 0.85;
      const unproven = hit ? !path.sure : risky && !e.sure;
      line(pts, color, hit || (risky && e.sure) ? 3 : 1.6, hit && !unproven ? 16 : 8, e.telemetry ? [2, 6] : unproven ? [12, 8] : null, alpha);
      if (risky && e.sure && e.risk !== e.sure) line(pts, RISK[e.risk], 1.2, 0, [4, 10], alpha);
      const tip = pts[24], back = pts[21], ang = Math.atan2(tip.y - back.y, tip.x - back.x);
      fill([tip, { x: tip.x - 11 * Math.cos(ang - 0.42), y: tip.y - 11 * Math.sin(ang - 0.42) },
        { x: tip.x - 11 * Math.cos(ang + 0.42), y: tip.y - 11 * Math.sin(ang + 0.42) }], color, alpha);
      if (!still && !(path && !hit) && !(drag && drag.moved)) {
        const ways = e.dir === "both" ? [1, -1] : e.dir === "target_to_source" ? [-1] : [1];
        for (const way of ways) for (let k = 0; k < 3; k++) {
          let u = (t * (hit ? 0.6 : 0.28) + k / 3) % 1; if (way < 0) u = 1 - u;
          const p = curve(0.08 + 0.84 * u);
          ctx.save(); ctx.fillStyle = way > 0 ? "#e9fbff" : "#8fffd9"; ctx.shadowColor = color; ctx.shadowBlur = 12;
          ctx.beginPath(); ctx.arc(p.x, p.y, Math.max(1.4, 2.4 * p.k), 0, 7); ctx.fill(); ctx.restore();
        }
      }
      if (e.label && !e.telemetry && !(path && !hit)) { const m = curve(0.5); if (m.k > 0.45) labels.push([e.label, m.x, m.y - 6]); }
    }
  }

  const matches = n => !find || n.name.toLowerCase().includes(find);
  function visible() { return [...[...nodes.values()].filter(n => layered || !foldedIn(n.zone)), ...(layered ? [] : tiles.values())]; }
  function faded(n) {
    if (!matches(n)) return true;
    return !!path && !n.tile && !path.nodes.includes(n.id) && !(path.via || []).includes(n.id);
  }
  const order = () => [...nodes.values()].sort((a, b) => a.home[0] - b.home[0] || a.home[1] - b.home[1]).map(n => n.id);

  let last = performance.now();
  function frame(now) {
    requestAnimationFrame(frame);
    if (document.hidden) return;
    // half rate while nothing is being moved; with reduced motion nothing animates, so hardly at all
    if (!drag && !tween && now - last < (still && !flashes.size ? 160 : 31)) return;
    const dt = Math.min((now - last) / 1000, 0.05); last = now; t += dt;
    if (tween) {
      const u = Math.min(1, (performance.now() - tween.start) / 500), e = 1 - Math.pow(1 - u, 3);
      for (const k of Object.keys(tween.to)) cam[k] = tween.from[k] + (tween.to[k] - tween.from[k]) * e;
      if (u === 1) tween = null;
    }
    for (const n of nodes.values()) n.y += (targetY(n) - n.y) * (still ? 1 : Math.min(1, dt * 7));
    measureZones();
    ctx.setTransform(devicePixelRatio, 0, 0, devicePixelRatio, 0, 0);
    taken = [];
    const labels = [];
    grid(); drawZones(); drawEdges(labels);
    const all = visible();
    for (const n of all) n.depthNow = project(n.x, n.y, n.z).d;
    for (const n of [...all].sort((a, b) => b.depthNow - a.depthNow)) drawNode(n, faded(n));
    const priority = n => (selected === n.id ? 100 : 0) + (path && path.nodes.includes(n.id) ? 50 : 0)
      + 6 * (ORDER.indexOf(n.sure) + 1) + ORDER.indexOf(n.risk || "Info");
    for (const n of [...all].sort((a, b) => priority(b) - priority(a))) drawLabel(n, faded(n));
    for (const [label, x, y] of labels) if (free(x - width(label, 10.5) / 2, y - 11, width(label, 10.5), 14)) text(label, x, y, "#bfe9ff", 10.5);
  }

  /* ---------- panel ---------- */
  const el = (parent, tag, str, cls) => { const e = document.createElement(tag); if (str !== undefined) e.textContent = str; if (cls) e.className = cls; parent.append(e); return e; };
  const closeButton = () => {
    const b = el(panel, "button", "×", "close"), asking = interview && !interview.paused;
    b.setAttribute("aria-label", asking ? "Pause the interview" : "Close");
    b.onclick = () => { if (asking) pause(); show(null); };
  };
  // an answer is on its way: no second click until the new results arrive, or nothing comes back
  const saving = (box, key) => {
    if (interview && !interview.paused) interview.refocus = true;
    sent = key;
    const controls = [...box.querySelectorAll("button, input, textarea")];
    controls.forEach(c => { c.disabled = true; });
    const state = el(box, "p", "Saving…", "muted");
    state.setAttribute("role", "status");
    setTimeout(() => {          // the editor gives a command a minute; a failure is normally reported sooner
      if (!box.isConnected) return;
      controls.forEach(c => { c.disabled = false; });
      state.textContent = "No answer from the save. Check the review before trying again.";
    }, 65000);
  };
  const questionFor = key => data.questions.find(q => q.key === key);

  function editor(parent, key, then) {
    const choice = data.editable[key], q = questionFor(key), box = el(parent, "div", undefined, "editor");
    const keep = field => { field.value = drafts.get(key) || ""; field.oninput = () => drafts.set(key, field.value); field.dataset.key = `note:${key}`; };
    if (q && q.type === "design") {
      const answer = el(box, "textarea"); answer.rows = 3; answer.placeholder = "What did you find, or decide?"; answer.setAttribute("aria-label", "Answer"); keep(answer);
      el(el(box, "div", undefined, "chips"), "button", "Record answer", "primary").onclick = () => {
        if (!answer.value.trim()) return answer.focus();
        remember(key); saving(box, key); host.resolve(key, answer.value.trim()); if (then) then();
      };
      return;
    }
    if (!choice) return;
    let note, also;
    const chips = el(box, "div", undefined, "chips");
    const picked = new Set(Array.isArray(choice.value) ? choice.value : []);
    const send = value => {
      const similar = also && also.checked ? q.similar : [];
      remember(key);
      saving(box, key);
      host.answer(key, value, note.value.trim(), similar);
      if (then) then();
    };
    for (const option of choice.options) {
      const chip = el(chips, "button", option.label, "chip");
      if (option.note) chip.title = option.note === "safe" ? "Closes the threat" : "Leaves a threat open";
      const current = choice.multiple ? picked.has(option.value) : choice.value === option.value;
      chip.setAttribute("aria-pressed", current);
      chip.onclick = () => {
        if (!choice.multiple) return send(option.value);
        picked.has(option.value) ? picked.delete(option.value) : picked.add(option.value);
        chip.setAttribute("aria-pressed", picked.has(option.value));
      };
    }
    if (choice.multiple) { const save = el(chips, "button", "Save", "primary"); save.onclick = () => picked.size && send([...picked].join(",")); }
    const objective = key.startsWith("objectives.");     // a value is the only answer they take
    note = el(box, "input"); note.placeholder = "Who said so? (optional)"; note.setAttribute("aria-label", "Who said so"); keep(note);
    note.hidden = objective;
    if (q && q.similar.length) {
      const label = el(box, "label", undefined, "also");
      also = el(label, "input"); also.type = "checkbox";
      el(label, "span", ` Same answer for ${q.similar.length} similar`);
    }
    if (objective) return;
    const other = el(box, "div", undefined, "chips");
    el(other, "button", "Don't know yet", "quiet").onclick = () => { remember(key); saving(box, key); host.waiting(key, note.value.trim() || `ask the ${choice.ask}`); if (then) then(); };
    el(other, "button", "Doesn't apply…", "quiet").onclick = () => {
      if (!note.value.trim()) { note.placeholder = "Say why it doesn't apply, then press again"; note.focus(); return; }
      remember(key); saving(box, key); host.notApplicable(key, note.value.trim()); if (then) then();
    };
  }

  function show(id) {
    const item = id && itemOf(id);
    const keep = { top: panel.scrollTop, same: id === selected };
    selected = item ? id : null;
    if (interview && !interview.paused) return showInterview(keep);
    panel.replaceChildren();
    panel.hidden = !item;
    if (!item) return;
    closeButton();
    if (interview) el(panel, "button", "Resume interview", "primary").onclick = startInterview;
    el(panel, "h3", item.name);
    el(panel, "p", `${(item.cls || item.type).replace("_", " ")} · ${item.path}`, "muted");
    if (item.data) el(panel, "p", `Data class: ${item.data}`);
    const facts = (title, list) => {
      if (!list || !list.length) return;
      el(panel, "h4", title);
      for (const f of list) {
        const row = el(panel, host.answer ? "button" : "div", `${f.label}: ${f.value === "?" ? "?" : f.value}${f.inferred ? " (to confirm)" : ""}`, f.value === "?" ? "fact unknown" : "fact");
        if (!host.answer) continue;
        row.dataset.key = f.key;
        row.setAttribute("aria-expanded", editing === f.key);
        row.onclick = () => { editing = editing === f.key ? null : f.key; show(selected); };
        if (editing === f.key) editor(panel, f.key, () => { editing = null; });
      }
    };
    facts("Properties", item.facts);
    facts("Incoming connections", item.incoming);
    facts("Data it holds", item.assets);
    el(panel, "h4", `Threats (${item.threats.length})`);
    for (const th of item.threats) {
      const covered = th.status === "covered" || th.status === "verified";
      const row = el(panel, "button", `${covered ? `${MARK[th.hi]} ${th.hi} left` : verdict({ risk: th.hi, sure: th.sure })} · ${th.status} · ${th.title}`, "threat");
      row.style.borderColor = RISK[th.sure || th.hi];
      row.style.borderLeftStyle = covered || th.sure ? "solid" : "dashed";
      row.setAttribute("aria-expanded", "false");
      let more = null;
      row.onclick = () => {
        if (more) { more.remove(); more = null; return row.setAttribute("aria-expanded", "false"); }
        row.setAttribute("aria-expanded", "true");
        more = document.createElement("div"); more.className = "detail"; row.after(more);
        el(more, "div", th.why, "muted");
        el(more, "div", `${th.control}: ${th.value || "unknown"}`);
        el(more, "div", `To close it: ${th.mitigation}`);
        if (th.needs.length) el(more, "div", `Depends on: ${th.needs.join(", ")}`, "muted");
        if (host.dismiss) el(more, "button", "Dismiss…", "quiet").onclick = () => host.dismiss(th.id);
      };
    }
    panel.scrollTop = keep.same ? keep.top : 0;
  }

  /* ---------- interview: rounds of questions, with the camera on the object ----------
     Round 1 asks what decides the Criticals, round 2 the Highs, round 3 the rest. It can be paused and limited to one team. */
  const ROUNDS = { 1: "Round 1 of 3 · decides the Criticals", 2: "Round 2 of 3 · decides the Highs", 3: "Round 3 of 3 · everything else" };
  const NEXT = { 2: "what decides the Highs", 3: "everything else" };
  const plural = (n, word) => `${n} ${word}${n === 1 ? "" : "s"}`;
  const askable = round => data.questions.filter(q => !q.waiting && q.tier <= (round || interview.round)
    && (interview.team === "all" || q.ask === interview.team));
  const numbers = () => ({ ...data.counts, ...data.headline });
  const stamps = () => Object.fromEntries(Object.entries(data.editable).map(([k, c]) => [k, `${c.source}|${c.status}|${JSON.stringify(c.value)}`]));
  const answered = () => {          // however the answer was given: here, in the side bar or in the file
    const now = stamps();
    return Object.entries(data.editable).filter(([k, c]) => c.source === "user" && c.status !== "unknown" && interview.before[k] !== now[k]).length
      + Math.max(0, (data.resolved || 0) - interview.resolved);
  };
  const standing = () => `${data.headline.confirmed_critical} confirmed Critical · ${data.headline.possible_critical} possible`;
  const label = () => {
    const button = root.querySelector("[data-act=interview]");
    if (button) button.textContent = interview && interview.paused ? "Resume interview" : "Interview";
  };
  function keep() {                 // survives the reload when the map moves to another window
    label();
    if (host.keep) host.keep(interview && { ...interview, source, skipped: [...interview.skipped], refocus: false });
  }
  function remember(key) {          // so that Back can return to an answered question
    if (!interview || interview.paused) return;
    interview.history.push(key);
    interview.pinned = null;
  }
  function pause() {
    interview.paused = true;
    selected = null;
    keep();
  }
  function current() {
    const key = interview.pinned;
    if (key) {
      const open = data.questions.find(q => q.key === key), choice = data.editable[key];
      if (open) return open;
      if (choice) return { key, text: choice.question, why: choice.why, ask: choice.ask, at: null, threats: 0, similar: [], answered: true };
    }
    return askable().find(q => !interview.skipped.has(q.key));
  }
  function teamChoice() {
    const who = el(panel, "select");
    who.setAttribute("aria-label", "Whose questions");
    const teams = [...new Set(data.questions.map(q => q.ask).concat(interview.team === "all" ? [] : [interview.team]))].sort();
    who.add(new Option("Questions for every team", "all"));
    teams.forEach(x => who.add(new Option(`Only for the ${x}`, x)));
    who.value = interview.team;
    who.onchange = () => { interview.team = who.value; interview.skipped.clear(); interview.pinned = null; step(); };
  }
  function showInterview(keepScroll) {
    panel.replaceChildren();
    panel.hidden = false;
    closeButton();
    const q = interview.view === "summary" ? null : current();
    if (interview.view === "summary") showSummary();
    else if (!q) showRoundEnd();
    else showQuestion(q);
    if (keepScroll && keepScroll.same) panel.scrollTop = keepScroll.top;
    keep();
  }
  function showQuestion(q) {
    const open = askable(), skipped = open.filter(x => interview.skipped.has(x.key)).length, done = answered();
    el(panel, "p", ROUNDS[interview.round], "round");
    el(panel, "p", q.answered ? "Answered earlier · pick another value to change it"
      : `${plural(open.length - skipped, "question")} to go · ${done} answered${skipped ? ` · ${skipped} skipped` : ""}`, "muted");
    const bar = el(panel, "progress"); bar.max = done + open.length || 1; bar.value = done;
    bar.setAttribute("aria-label", "Progress through this round");
    el(panel, "p", standing(), "standing");
    el(panel, "h3", q.text);
    el(panel, "p", q.why, "muted");
    el(panel, "p", `Ask: ${q.ask}${q.threats ? ` · could be ${q.worst} · ${plural(q.threats, "threat")}` : ""}`, "muted");
    editor(panel, q.key);
    const nav = el(panel, "div", undefined, "chips");
    el(nav, "button", "← Back").onclick = () => {
      let k = interview.history.pop();
      while (k && !data.editable[k] && !data.questions.some(x => x.key === k)) k = interview.history.pop();
      if (!k) return;
      interview.skipped.delete(k);
      interview.pinned = k;
      step();
    };
    el(nav, "button", q.answered ? "Next →" : "Skip →").onclick = () => {
      if (!q.answered) { interview.skipped.add(q.key); interview.history.push(q.key); }
      interview.pinned = null;
      step();
    };
    el(nav, "button", "Finish", "quiet").onclick = () => { interview.view = "summary"; step(); };
    teamChoice();
  }
  function showRoundEnd() {
    const skipped = askable().filter(q => interview.skipped.has(q.key)).length;
    const next = [2, 3].find(r => r > interview.round && askable(r).some(q => q.tier === r));
    const waiting = data.questions.filter(q => q.waiting).length;
    const settled = interview.round === 1 && !data.headline.possible_critical;
    el(panel, "p", ROUNDS[interview.round], "round");
    el(panel, "h3", skipped ? `${plural(skipped, "question")} skipped` : settled ? "The Criticals are settled" : "Nothing more to ask in this round");
    el(panel, "p", standing(), "standing");
    if (interview.round === 1 && data.headline.possible_critical)
      el(panel, "p", `${data.headline.possible_critical} could still be Critical: their facts are skipped, waiting for somebody or for another team.`, "muted");
    if (waiting) el(panel, "p", `${plural(waiting, "question")} waiting for an answer from somebody.`, "muted");
    const nav = el(panel, "div", undefined, "chips");
    if (skipped) el(nav, "button", `Go through the ${skipped} skipped`).onclick = () => { interview.skipped.clear(); step(); };
    if (next) {
      const count = askable(next).filter(q => q.tier === next).length;
      el(nav, "button", `Continue: ${NEXT[next]} (${count})`, "primary").onclick = () => { interview.round = next; interview.skipped.clear(); step(); };
    }
    el(nav, "button", "Finish", next ? "quiet" : "primary").onclick = () => { interview.view = "summary"; step(); };
    teamChoice();
  }
  function showSummary() {
    const before = interview.start, now = numbers();
    el(panel, "h3", "What this interview changed");
    el(panel, "p", `${plural(answered(), "question")} answered since it started`);
    const table = el(panel, "table");
    for (const [key, name] of [["confirmed_critical", "Confirmed Critical"], ["possible_critical", "Possible Critical"],
      ["open", "Open threats"], ["conditional", "Waiting on facts"], ["assumed", "Assumed from the drawing"], ["mitigated", "Covered by a control"]]) {
      const row = el(table, "tr");
      el(row, "th", name); el(row, "td", before[key] === now[key] ? `${now[key]}` : `${before[key]} → ${now[key]}`);
    }
    const open = data.questions.filter(q => !q.waiting).length, waiting = data.questions.length - open;
    el(panel, "p", `${plural(open, "question")} still open${waiting ? `, ${waiting} waiting for an answer` : ""}.`, "muted");
    const nav = el(panel, "div", undefined, "chips");
    el(nav, "button", "Keep answering").onclick = () => { interview.view = ""; step(); };
    el(nav, "button", "Close", "primary").onclick = () => { interview = null; keep(); show(null); };
  }
  function step() {
    const q = interview.view === "summary" ? null : current();
    selected = q && q.at ? q.at : null;
    showInterview();
    if (selected) centre(selected);
    else fit();               // a question about the whole system: show all of it
  }
  function startInterview() {
    if (!host.answer) return;
    collapsed.clear(); editing = null;
    if (!interview) {
      interview = { round: 1, team: "all", skipped: new Set(), history: [], pinned: null, view: "",
        paused: false, start: numbers(), before: stamps(), resolved: data.resolved || 0 };
      interview.round = [1, 2, 3].find(r => askable(r).length) || 1;
    }
    interview.paused = false;
    step();
  }

  function choose(id) {
    if (interview && !interview.paused) {
      if (!id) return;              // a stray click on empty space changes nothing
      pause();                      // looking at an object puts the interview aside, it does not end it
    }
    editing = null;
    show(id);
    if (host.select && id) host.select(id);
    const n = id && shown(id);
    if (n && n.screen && n.screen.x > W - panel.offsetWidth - 60) fly({ panX: cam.panX - (n.screen.x - (W - panel.offsetWidth - 120)) });
  }

  /* ---------- input ---------- */
  const where = ev => { const r = canvas.getBoundingClientRect(); return [ev.clientX - r.left, ev.clientY - r.top]; };
  const nodeAt = (x, y) => visible().filter(n => n.screen && Math.hypot(n.screen.x - x, n.screen.y - y) < Math.max(18, 30 * n.screen.k))
    .sort((a, b) => a.screen.d - b.screen.d)[0];
  const zoneAt = (x, y) => zones.find(z => z.hit && x >= z.hit[0] && x <= z.hit[0] + z.hit[2] && y >= z.hit[1] && y <= z.hit[1] + z.hit[3]);
  const tilt = v => Math.min(1.54, Math.max(0.2, v));

  canvas.addEventListener("contextmenu", ev => ev.preventDefault());
  canvas.addEventListener("pointerdown", ev => {
    canvas.focus(); canvas.setPointerCapture(ev.pointerId);
    tween = null; keyed = -1;
    const [x, y] = where(ev), plain = ev.button === 0 && !ev.shiftKey;
    const n = plain && nodeAt(x, y), z = plain && !n && zoneAt(x, y);
    const moving = n ? (n.tile ? members(n.id) : [n]) : z ? members(z.id) : [];
    const height = n ? n.y : z ? zoneY(z) : 0;
    const pan = !plain || (panMode ? !ev.altKey : ev.altKey);
    drag = { kind: moving.length ? "move" : pan ? "pan" : "orbit", target: (n || z || {}).id, moving, height,
      start: [x, y], last: [x, y], from: unproject(x, y, height), origin: moving.map(m => [m.x, m.z]), moved: false };
  });
  canvas.addEventListener("pointermove", ev => {
    const [x, y] = where(ev);
    if (!drag) { canvas.style.cursor = nodeAt(x, y) || zoneAt(x, y) ? "move" : panMode ? "all-scroll" : "grab"; return; }
    const dx = x - drag.last[0], dy = y - drag.last[1];
    drag.last = [x, y];
    if (Math.hypot(x - drag.start[0], y - drag.start[1]) > 3) drag.moved = true;
    if (!drag.moved) return;
    if (drag.kind === "orbit") { cam.yaw += dx * 0.006; cam.pitch = tilt(cam.pitch + dy * 0.005); }
    else if (drag.kind === "pan") { cam.panX += dx; cam.panY += dy; }
    else {
      const to = unproject(x, y, drag.height);
      drag.moving.forEach((m, i) => { m.x = drag.origin[i][0] + to[0] - drag.from[0]; m.z = drag.origin[i][1] + to[1] - drag.from[1]; });
    }
  });
  canvas.addEventListener("pointerup", () => {
    if (drag && !drag.moved) choose(drag.target && !tiles.has(drag.target) ? drag.target : drag.target || null);
    if (drag && drag.moved && drag.kind === "move") { undo.push(drag.moving.map((m, i) => [m.id, ...drag.origin[i]])); save(); }
    drag = null;
  });
  canvas.addEventListener("dblclick", ev => {
    const [x, y] = where(ev), n = nodeAt(x, y), z = zoneAt(x, y);
    const fold = n && n.tile ? n.id : z && !n ? z.id : null;
    if (fold) { collapsed.has(fold) ? collapsed.delete(fold) : collapsed.add(fold); show(null); }
    else if (n) centre(n.id);
  });
  canvas.addEventListener("wheel", ev => {           // only zoom once the map is in use, so the report still scrolls
    if (!host.fill && document.activeElement !== canvas && !ev.ctrlKey && !ev.metaKey) return;
    ev.preventDefault(); zoom(Math.exp(ev.deltaY * (ev.ctrlKey ? 0.01 : 0.0012)), ...where(ev));
  }, { passive: false });
  root.addEventListener("keydown", ev => {
    if (ev.key === "Escape") {
      if (interview && !interview.paused) pause();
      editing = null; legend.hidden = true; keyed = -1; show(null); canvas.focus();
      return;
    }
    if (ev.target !== canvas) return;
    const move = { ArrowLeft: [-0.08, 0], ArrowRight: [0.08, 0], ArrowUp: [0, 0.06], ArrowDown: [0, -0.06] }[ev.key];
    if (move) { ev.preventDefault(); cam.yaw += move[0]; cam.pitch = tilt(cam.pitch + move[1]); }
    if (ev.key === "[" || ev.key === "]") { const ids = order(); keyed = (keyed + (ev.key === "]" ? 1 : ids.length - 1) + ids.length) % ids.length; centre(ids[keyed]); }
    if (ev.key === "Enter" && keyed >= 0) { choose(order()[keyed]); const first = panel.querySelector("button:not(.close)"); if (first) first.focus(); }
    if (ev.key === "+" || ev.key === "=") zoom(0.85);
    if (ev.key === "-") zoom(1.18);
    if ((ev.metaKey || ev.ctrlKey) && ev.key === "z") { ev.preventDefault(); revert(); }
  });

  const positions = () => Object.fromEntries([...nodes.values()].map(n => [n.id, [Math.round(n.x), Math.round(n.z)]]));
  const save = () => persist(positions());
  function revert() {
    const step = undo.pop();
    if (!step) return;
    for (const [id, x, z] of step) if (nodes.has(id)) [nodes.get(id).x, nodes.get(id).z] = [x, z];
    save();
  }
  function resize() {
    W = root.clientWidth;
    H = host.fill ? window.innerHeight : document.fullscreenElement === root ? window.innerHeight - 52
      : Math.max(520, Math.round(Math.min(window.innerHeight * 0.78, W * 0.62)));
    F = Math.max(W, H) * 0.9;
    canvas.width = W * devicePixelRatio; canvas.height = H * devicePixelRatio; canvas.style.height = H + "px";
    fit();
  }

  [["Shapes", "cube: compute · cylinder: data · plates: queue · hexagon: network · diamond: security · figure: person"],
    ["Lines", "request: a line · logs: dotted · moving dots: which way data travels"],
    ["Proven", "solid, ◆ Critical ▲ High ■ Medium ● Low: the known facts show it"],
    ["Possible", "dashed, ◇ △ □ ○ and \"could be\": missing facts still allow it. Answering confirms or clears it"],
    ["Mouse", "drag an object or zone title to move · drag space to rotate · shift- or alt-drag to pan · scroll to zoom · double-click a zone title to fold it, an object to centre it"],
    ["Keyboard", "[ and ] pick an object · Enter details · arrows rotate · + − zoom · Cmd/Ctrl+Z undo · Esc close"]]
    .forEach(([k, v]) => { const row = el(legend, "p"); el(row, "b", k + ": "); el(row, "span", v); });

  const act = {
    interview: startInterview,
    in: () => zoom(0.85), out: () => zoom(1.18),
    view: () => { cam.yaw = -0.12; cam.pitch = 0.92; fit(); },
    top: () => { cam.yaw = 0; cam.pitch = 1.54; fit(); },
    layers: btn => { layered = !layered; btn.setAttribute("aria-pressed", layered); cam.pitch = layered ? 0.42 : 0.92; fit(); },
    pan: btn => { panMode = !panMode; btn.setAttribute("aria-pressed", panMode); },
    undo: revert,
    reset: btn => {   // a second click confirms: a webview has no confirm dialog
      if (btn.dataset.armed) { delete btn.dataset.armed; btn.textContent = "Reset"; undo.push([...nodes.values()].map(n => [n.id, n.x, n.z]));
        for (const n of nodes.values()) [n.x, n.z] = n.home; collapsed.clear(); persist(null); fit(); return; }
      btn.dataset.armed = "1"; btn.textContent = "Click again to reset";
      setTimeout(() => { delete btn.dataset.armed; btn.textContent = "Reset"; }, 3000);
    },
    help: btn => { legend.hidden = !legend.hidden; btn.setAttribute("aria-expanded", !legend.hidden); },
    detach: () => host.detach(),
    export: () => {
      const blob = new Blob([JSON.stringify({ review: data.id, positions: positions() }, null, 2)], { type: "application/json" });
      const a = document.createElement("a"); a.href = URL.createObjectURL(blob); a.download = `${data.id}.layout.json`; a.click(); URL.revokeObjectURL(a.href);
    },
    full: () => document.fullscreenElement ? document.exitFullscreen() : root.requestFullscreen(),
  };
  root.querySelectorAll("[data-act]").forEach(btn => btn.addEventListener("click", () => act[btn.dataset.act](btn)));
  root.querySelector("[data-mode]").addEventListener("change", ev => { mode = ev.target.value; });
  const search = root.querySelector("[data-find]");
  search.addEventListener("input", () => { find = search.value.trim().toLowerCase(); });
  search.addEventListener("keydown", ev => {
    if (ev.key !== "Enter" || !find) return;
    const hit = [...nodes.values()].find(matches);
    if (hit) { for (const z of chain(hit.zone)) collapsed.delete(z); choose(hit.id); centre(hit.id); }
  });
  const select = root.querySelector("[data-path]");
  const pathKey = p => p.nodes.join("~");
  function showPath(key) {
    const i = data.paths.findIndex(p => pathKey(p) === key);
    select.value = i < 0 ? "" : String(i);
    path = i < 0 ? null : data.paths[i];
    if (path) collapsed.clear();
  }
  select.addEventListener("change", () => { path = select.value === "" ? null : data.paths[+select.value]; if (path) collapsed.clear(); });

  /* ---------- data ---------- */
  function load(next, positions) {
    const before = new Map(nodes), old = before.size ? data : null;
    const verdicts = d => new Map([...d.nodes, ...d.zones].flatMap(o => o.threats.map(x => [x.id, `${x.status} ${x.lo} ${x.hi}`])));
    data = next;
    nodes.clear(); zoneById.clear();
    for (const n of data.nodes) {
      const was = before.get(n.id), at = was ? [was.x, was.z] : positions[n.id] || [n.x, n.z];
      nodes.set(n.id, { ...n, home: [n.x, n.z], x: at[0], z: at[1], y: was ? was.y : 0, screen: was && was.screen });
      if (was && (was.risk !== n.risk || was.sure !== n.sure || was.unknown !== n.unknown)) flashes.set(n.id, performance.now());
    }
    zones = data.zones.map(z => ({ ...z, rect: null }));
    zones.forEach(z => zoneById.set(z.id, z));
    for (const n of nodes.values()) if (!before.has(n.id)) n.y = targetY(n);
    const chosen = path && pathKey(path);
    select.length = 1;
    data.paths.forEach((p, i) => select.add(new Option(`${verdict({ risk: p.rating, sure: p.sure })}: ${p.names.join(" → ")}`, i)));
    showPath(chosen);
    if (old && sent) { drafts.delete(sent); sent = null; }
    if (old) {
      const was = verdicts(old), now = verdicts(data);
      announce({ ...old.counts, ...old.headline }, numbers(), [...new Set([...was.keys(), ...now.keys()])].filter(id => was.get(id) !== now.get(id)).length);
    }
    const focused = panel.contains(document.activeElement) && document.activeElement.dataset.key;
    if (interview && !interview.paused) step(); else show(selected);
    if (focused) { const again = [...panel.querySelectorAll("[data-key]")].find(e => e.dataset.key === focused); if (again) again.focus(); }
    if (interview && interview.refocus) {       // answered from the keyboard: stay on the choices of the next one
      interview.refocus = false;
      const first = panel.querySelector(".editor button, .editor textarea") || panel.querySelector("button:not(.close)");
      if (first) first.focus({ preventScroll: true });
    }
  }

  let quiet;
  function announce(a, b, moved) {
    const changes = [["confirmed_critical", "confirmed Critical"], ["possible_critical", "possible Critical"],
      ["open", "open"], ["conditional", "conditional"], ["assumed", "assumed"], ["mitigated", "covered"]]
      .filter(([k]) => a[k] !== b[k]).map(([k, label]) => `${label} ${a[k]} → ${b[k]}`);
    if (moved) changes.unshift(`${plural(moved, "threat")} changed`);
    toast.textContent = changes.length ? `Saved: ${changes.join(" · ")}` : "Saved. No threat changed.";
    toast.hidden = false;
    clearTimeout(quiet);
    quiet = setTimeout(() => { toast.hidden = true; }, 6000);
  }

  window.addEventListener("resize", resize);
  document.addEventListener("fullscreenchange", resize);
  load(data, stored());
  resize();
  const was = host.answer && host.session;
  if (was && was.source === source && was.before && was.start && Array.isArray(was.skipped) && Array.isArray(was.history)
    && [1, 2, 3].includes(was.round)) {
    interview = { ...was, skipped: new Set(was.skipped) };
    if (interview.paused) label(); else step();
  }
  requestAnimationFrame(frame);
  return {  // for the editor that hosts this map, and for tests
    update: (next, saved, key) => {
      if (key !== source) {   // another review: nothing of the old one may carry over
        source = key; nodes.clear(); collapsed.clear(); flashes.clear(); drafts.clear();
        undo = []; path = null; interview = null; editing = null; selected = null; select.length = 1; panel.hidden = true;
        keep();
        load(next, saved || {});
        return resize();
      }
      load(next, {}); measureZones();
    },
    setDetached,
    failed: () => {             // the save was refused: unlock, keep what was typed
      sent = null;
      if (interview) interview.refocus = false;
      if (interview && !interview.paused) showInterview(); else show(selected);
      toast.textContent = "Not saved. VS Code shows why.";
      toast.hidden = false;
      clearTimeout(quiet);
      quiet = setTimeout(() => { toast.hidden = true; }, 6000);
    },
    focus: id => { if (!itemOf(id)) return; const n = nodes.get(id); if (n) for (const z of chain(n.zone)) collapsed.delete(z); if (interview) pause(); editing = null; show(id); centre(id); },
    showPath,
    startInterview,
    screenOf: id => { const n = shown(id); return n && n.screen; },
    titleOf: id => { const z = zoneById.get(id); return z && z.hit && [z.hit[0] + z.hit[2] / 2, z.hit[1] + z.hit[3] / 2]; },
    positions,
    selected: () => selected,
    state: () => ({ interview: interview && !interview.paused ? (current() || {}).key : null,
      round: interview && interview.round, paused: !!(interview && interview.paused), collapsed: [...collapsed] }),
  };
}
