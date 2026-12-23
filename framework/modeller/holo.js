/* Holographic architecture map: a small 3D projection on a 2D canvas, no dependencies.
   holoMap(rootElement, data, host) - data comes from report.py; all text is drawn or set as textContent.
   host (optional, used by the VS Code extension): { fill, saved, save(positions|null), select(id), edit(key), detach() } */
function holoMap(root, data, host) {
  "use strict";
  host = host || {};
  root.innerHTML = `<canvas tabindex="0" aria-label="3D map of the architecture. The same content is in the component list."></canvas>
<div class="bar">
<select data-mode aria-label="Colour by"><option value="risk">Colour: risk</option><option value="data">Colour: data class</option><option value="unknowns">Colour: missing facts</option><option value="plain">Colour: plain hologram</option></select>
<select data-path aria-label="Attack path"><option value="">Attack path: none</option></select>
<button data-act="layers" aria-pressed="false">Layers</button><button data-act="top">Top view</button><button data-act="view">3D view</button>
<button data-act="in" aria-label="Zoom in">+</button><button data-act="out" aria-label="Zoom out">−</button>
<button data-act="reset">Reset layout</button>${host.detach ? '<button data-act="detach">Open in new window</button>' : '<button data-act="export">Export layout</button><button data-act="full">Full screen</button>'}
</div>
<div class="holo-panel" hidden></div>
<div class="hint">Drag an object or a zone title to move it · drag space to rotate · shift-drag to pan · ${host.fill ? "scroll to zoom" : "click the map, then scroll to zoom"} · click an object${host.edit ? ", then a property to change it" : " for details"} · solid line: request, dashed: logs, moving dots: data direction</div>`;
  const canvas = root.querySelector("canvas"), ctx = canvas.getContext("2d"), panel = root.querySelector(".holo-panel");
  const still = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  const PAD = data.pad, HEAD = data.head, NW = data.node[0], ND = data.node[1];
  const RISK = { Critical: "#ff5257", High: "#f18a59", Medium: "#fbb315", Low: "#2fd65a", Info: "#6fd8ff" };
  const MARK = { Critical: "◆", High: "▲", Medium: "■", Low: "●", Info: "○" };
  const DATA = { public: "#3b7fe0", internal: "#4f9dff", confidential: "#8cc4ff", regulated: "#e3f1ff", unknown: "#b09cff" };
  const CYAN = "#6fd8ff", INK = "#e6f7ff", DIM = "#7fa8c4";
  const LAYERS = { data_store: [0, "DATA"], integration: [130, "MESSAGING"], compute: [260, "COMPUTE"],
    network: [390, "NETWORK AND EDGE"], security_service: [520, "SECURITY"], identity: [520, "SECURITY"],
    actor: [650, "ACTORS"], external_system: [650, "ACTORS"], process: [650, "ACTORS"] };

  const nodes = new Map(), zoneById = new Map();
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

  /* ---------- layout ---------- */
  function measureZones() {
    const deepest = [...zones].sort((a, b) => b.depth - a.depth);
    for (const zone of deepest) {
      const boxes = [...nodes.values()].filter(n => n.zone === zone.id)
        .map(n => [n.x - NW / 2, n.z - ND / 2, n.x + NW / 2, n.z + ND / 2])
        .concat(zones.filter(z => z.parent === zone.id && z.rect).map(z => z.rect));
      zone.rect = boxes.length ? [Math.min(...boxes.map(b => b[0])) - PAD, Math.min(...boxes.map(b => b[1])) - PAD - HEAD,
        Math.max(...boxes.map(b => b[2])) + PAD, Math.max(...boxes.map(b => b[3])) + PAD] : null;
    }
  }
  const zoneY = z => z.depth * 18;
  const itemOf = id => nodes.get(id) || zoneById.get(id);
  const targetY = n => layered ? (LAYERS[n.cls] || LAYERS.compute)[0] + 30 : (n.zone ? zoneY(zoneById.get(n.zone)) : 0) + 40;
  const members = id => [...nodes.values()].filter(n => {
    for (let z = n.zone; z; z = zoneById.get(z).parent) if (z === id) return true;
    return false;
  });

  function fit() {
    measureZones();
    const pts = [];
    const corner = [[0, 1], [2, 1], [0, 3], [2, 3]];
    if (layered) for (const n of nodes.values()) for (const [x, q] of corner) pts.push([layerRect()[x], targetY(n) - 30, layerRect()[q]]);
    else for (const z of zones) if (z.rect) for (const [x, q] of corner) pts.push([z.rect[x], zoneY(z), z.rect[q]]);
    for (const n of nodes.values()) pts.push([n.x, targetY(n) + 60, n.z]);
    if (!pts.length) return;
    const xs = pts.map(p => p[0]), zs = pts.map(p => p[2]);
    cam.x = (Math.min(...xs) + Math.max(...xs)) / 2; cam.z = (Math.min(...zs) + Math.max(...zs)) / 2;
    cam.panX = cam.panY = 0; cam.dist = 1500;
    for (let i = 0; i < 6; i++) {
      const s = pts.map(p => project(...p)), sx = s.map(p => p.x), sy = s.map(p => p.y);
      const w = Math.max(...sx) - Math.min(...sx), h = Math.max(...sy) - Math.min(...sy);
      cam.panX += W / 2 - (Math.max(...sx) + Math.min(...sx)) / 2;
      cam.panY += H / 2 + 14 - (Math.max(...sy) + Math.min(...sy)) / 2;
      cam.dist *= Math.max(w / (W * 0.92), h / (H * 0.84));
    }
  }

  /* ---------- drawing ---------- */
  function line(points, color, width, glow, dash, alpha) {
    ctx.save();
    ctx.globalAlpha = alpha == null ? 1 : alpha;
    ctx.strokeStyle = color; ctx.lineWidth = width; ctx.shadowColor = color; ctx.shadowBlur = glow || 0;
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
  function text(str, x, y, color, size, align, weight) {
    ctx.save(); ctx.font = `${weight || 500} ${size}px system-ui, -apple-system, sans-serif`;
    ctx.textAlign = align || "center"; ctx.fillStyle = color;
    ctx.shadowColor = "#000a14"; ctx.shadowBlur = 6;
    ctx.fillText(str, x, y); ctx.fillText(str, x, y); ctx.restore();
  }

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
    if (layered) return drawLayers();
    for (const z of [...zones].sort((a, b) => a.depth - b.depth)) {
      if (!z.rect) continue;
      const y = zoneY(z), c = corners(z.rect, y), color = z.risk && mode === "risk" ? RISK[z.risk] : CYAN;
      fill(c, "#2ba7e8", 0.055);
      line([...c, c[0]], selected === z.id ? INK : CYAN, selected === z.id ? 2 : 1, 8, z.type === "internet" ? [8, 6] : null, selected === z.id ? 0.95 : 0.55);
      const [x0, z0, x1, z1] = z.rect, k = 22;
      for (const [x, q, sx, sz] of [[x0, z0, 1, 1], [x1, z0, -1, 1], [x1, z1, -1, -1], [x0, z1, 1, -1]]) {
        line([project(x + sx * k, y, q), project(x, y, q), project(x, y, q + sz * k)], color, 2.2, 10);
        line([project(x, y, q), project(x, y - 12, q)], CYAN, 1, 0, null, 0.35);
      }
      const at = project(x0 + 14, y, z0 + 16);
      const label = `${z.name.toUpperCase()}${z.risk ? "  · settings " + MARK[z.risk] + " " + z.risk : ""}`;
      text(label, at.x, at.y, z.risk && mode === "risk" ? RISK[z.risk] : "#a9e4ff", Math.max(9, 13 * at.k), "left", 700);
      ctx.font = `700 ${Math.max(9, 13 * at.k)}px system-ui, sans-serif`;
      z.hit = [at.x - 4, at.y - 14, ctx.measureText(label).width + 8, 20];
    }
  }

  const layerRect = () => {
    const xs = [...nodes.values()].map(n => n.x), zs = [...nodes.values()].map(n => n.z);
    return [Math.min(...xs) - 240, Math.min(...zs) - 60, Math.max(...xs) + 90, Math.max(...zs) + 60];
  };
  function drawLayers() {
    const r = layerRect();
    const seen = new Map([...nodes.values()].map(n => [(LAYERS[n.cls] || LAYERS.compute)[0], (LAYERS[n.cls] || LAYERS.compute)[1]]));
    zones.forEach(z => z.hit = null);
    for (const [y, name] of [...seen].sort((a, b) => a[0] - b[0])) {
      const c = corners(r, y);
      fill(c, "#2ba7e8", 0.035); line([...c, c[0]], CYAN, 1, 6, null, 0.3);
      const at = project(r[0] + 16, y, r[1] + 20);
      text(name, at.x, at.y, "#a9e4ff", 11.5, "left", 700);
    }
  }

  function nodeColor(n) {
    if (mode === "risk") return n.risk ? RISK[n.risk] : CYAN;
    if (mode === "data") return n.data ? DATA[n.data] : "#4a6b85";
    if (mode === "unknowns") return n.unknown ? "#b09cff" : n.facts.length ? "#2fd65a" : "#4a6b85";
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
    return prism(20, -16, 16, 8);
  }
  const SHAPES = new Map();

  function drawNode(n, faded) {
    const color = nodeColor(n), base = layered ? (LAYERS[n.cls] || LAYERS.compute)[0] : (n.zone ? zoneY(zoneById.get(n.zone)) : 0);
    const hot = selected === n.id, turn = still ? 0.5 : t * 0.25 + n.home[0] * 0.01;
    const c = Math.cos(turn), s = Math.sin(turn);
    const at = ([x, y, z]) => project(n.x + 1.3 * (c * x - s * z), n.y + 1.3 * y, n.z + 1.3 * (s * x + c * z));
    ctx.save(); ctx.globalAlpha = faded ? 0.22 : 1;
    const circle = r => Array.from({ length: 33 }, (_, i) => {
      const a = i * Math.PI / 16 - (still ? 0 : t * 0.5); return project(n.x + r * Math.cos(a), base + 1, n.z + r * Math.sin(a));
    });
    line(circle(34), color, 1.2, 8, [5, 5], faded ? 0.2 : 0.8);
    if (hot) line(circle(44), INK, 1.6, 14);
    fill(circle(34), color, faded ? 0.03 : 0.09);
    line([project(n.x, base, n.z), project(n.x, n.y - 20, n.z)], color, 2, 10, null, faded ? 0.15 : 0.6);
    if (!SHAPES.has(n.cls)) SHAPES.set(n.cls, shape(n.cls));
    const faces = SHAPES.get(n.cls).map(face => face.map(at));
    ctx.globalCompositeOperation = "lighter";
    for (const f of faces) fill(f, color, faded ? 0.015 : hot ? 0.13 : 0.07);
    ctx.strokeStyle = color; ctx.lineWidth = hot ? 2 : 1.3; ctx.shadowColor = color; ctx.shadowBlur = hot ? 18 : 10;
    ctx.beginPath();
    for (const f of faces) { f.forEach((p, i) => i ? ctx.lineTo(p.x, p.y) : ctx.moveTo(p.x, p.y)); ctx.closePath(); }
    ctx.stroke(); ctx.restore();
    const top = project(n.x, n.y + 44, n.z), size = Math.max(11.5, Math.min(16, 14 * top.k));
    n.screen = project(n.x, n.y, n.z);
    if (faded) return;
    let tag = "";
    if (mode === "risk" && n.risk) tag = `${MARK[n.risk]} ${n.confirmed ? "" : "up to "}${n.risk}`;
    if (mode === "data" && n.data) tag = `data: ${n.data}`;
    if (mode === "unknowns" && n.facts.length) tag = n.unknown ? `? ${n.unknown} unknown` : "✓ all known";
    text(n.name, top.x, top.y - (tag ? size + 2 : 0), INK, size, "center", 650);
    if (tag) text(tag, top.x, top.y, color, size - 1.5);
  }

  function drawEdges() {
    const onPath = new Set();
    if (path) path.nodes.slice(1).forEach((b, i) => onPath.add(path.nodes[i] + "~" + b));
    for (const e of data.edges) {
      const a = nodes.get(e.from), b = nodes.get(e.to);
      if (!a || !b) continue;
      const hit = onPath.has(e.from + "~" + e.to) || onPath.has(e.to + "~" + e.from) || (path && e.via && e.via.some(k => onPath.has(k)));
      const color = hit ? RISK.Critical : e.telemetry ? DIM : mode === "risk" && e.risk ? RISK[e.risk] : CYAN;
      const lift = 34 + Math.hypot(a.x - b.x, a.z - b.z) * 0.12;
      const q = [(a.x + b.x) / 2, Math.max(a.y, b.y) + lift, (a.z + b.z) / 2];
      const curve = u => {
        const v = 1 - u;
        return project(v * v * a.x + 2 * v * u * q[0] + u * u * b.x, v * v * a.y + 2 * v * u * q[1] + u * u * b.y,
          v * v * a.z + 2 * v * u * q[2] + u * u * b.z);
      };
      const pts = Array.from({ length: 29 }, (_, i) => curve(0.08 + 0.84 * i / 28));
      const alpha = path && !hit ? 0.14 : e.telemetry ? 0.55 : 0.85;
      line(pts, color, hit ? 2.8 : 1.6, hit ? 16 : 8, e.telemetry ? [4, 6] : null, alpha);
      const tip = pts[28], back = pts[25], ang = Math.atan2(tip.y - back.y, tip.x - back.x);
      fill([tip, { x: tip.x - 11 * Math.cos(ang - 0.42), y: tip.y - 11 * Math.sin(ang - 0.42) },
        { x: tip.x - 11 * Math.cos(ang + 0.42), y: tip.y - 11 * Math.sin(ang + 0.42) }], color, alpha);
      if (!still && !(path && !hit)) {
        const ways = e.dir === "both" ? [1, -1] : e.dir === "target_to_source" ? [-1] : [1];
        for (const way of ways) for (let k = 0; k < 3; k++) {
          let u = (t * (hit ? 0.6 : 0.28) + k / 3) % 1; if (way < 0) u = 1 - u;
          const p = curve(0.08 + 0.84 * u);
          ctx.save(); ctx.fillStyle = way > 0 ? "#e9fbff" : "#8fffd9"; ctx.shadowColor = color; ctx.shadowBlur = 12;
          ctx.beginPath(); ctx.arc(p.x, p.y, Math.max(1.4, 2.4 * p.k), 0, 7); ctx.fill(); ctx.restore();
        }
      }
      if (e.label && !e.telemetry && !(path && !hit)) { const m = curve(0.5); text(e.label, m.x, m.y - 6, "#bfe9ff", 10.5); }
    }
  }

  let last = performance.now();
  function frame(now) {
    const dt = Math.min((now - last) / 1000, 0.05); last = now; t += dt;
    for (const n of nodes.values()) n.y += (targetY(n) - n.y) * (still ? 1 : Math.min(1, dt * 7));
    measureZones();
    ctx.setTransform(devicePixelRatio, 0, 0, devicePixelRatio, 0, 0);
    grid(); drawZones(); drawEdges();
    const order = [...nodes.values()].sort((a, b) => project(b.x, b.y, b.z).d - project(a.x, a.y, a.z).d);
    for (const n of order) drawNode(n, path && !path.nodes.includes(n.id) && !(path.via || []).includes(n.id));
    requestAnimationFrame(frame);
  }

  /* ---------- side panel ---------- */
  function show(id) {
    const item = id && itemOf(id);
    if (id !== selected) panel.scrollTop = 0;
    selected = item ? id : null;
    panel.replaceChildren();
    panel.hidden = !item;
    if (!item) return;
    const add = (tag, str, cls) => { const el = document.createElement(tag); el.textContent = str; if (cls) el.className = cls; panel.append(el); return el; };
    add("button", "×", "close").onclick = () => show(null);
    add("h3", item.name);
    add("p", `${(item.cls || item.type).replace("_", " ")} · ${item.path}`, "muted");
    const facts = (title, list) => {
      if (!list || !list.length) return;
      add("h4", title);
      for (const f of list) {
        const el = add(host.edit ? "button" : "div", `${f.label}: ${f.value}${f.inferred ? " (inferred)" : ""}`, f.value === "?" ? "fact unknown" : "fact");
        if (host.edit) el.onclick = () => host.edit(f.key);
      }
    };
    facts("Properties", item.facts);
    facts("Incoming connections", item.incoming);
    facts("Data it holds", item.assets);
    add("h4", `Threats (${item.threats.length})`);
    for (const th of item.threats) {
      const el = add("div", `${MARK[th.hi]} ${th.lo === th.hi ? th.hi : th.lo + " to " + th.hi} · ${th.status} · ${th.title}`, "threat");
      el.style.borderColor = RISK[th.hi];
    }
  }
  function choose(id) {
    show(id);
    if (host.select && id) host.select(id);
  }

  /* ---------- input ---------- */
  const where = ev => { const r = canvas.getBoundingClientRect(); return [ev.clientX - r.left, ev.clientY - r.top]; };
  const nodeAt = (x, y) => [...nodes.values()].filter(n => n.screen && Math.hypot(n.screen.x - x, n.screen.y - y) < Math.max(18, 30 * n.screen.k))
    .sort((a, b) => a.screen.d - b.screen.d)[0];
  const zoneAt = (x, y) => zones.find(z => z.hit && x >= z.hit[0] && x <= z.hit[0] + z.hit[2] && y >= z.hit[1] && y <= z.hit[1] + z.hit[3]);

  canvas.addEventListener("contextmenu", ev => ev.preventDefault());
  canvas.addEventListener("pointerdown", ev => {
    canvas.focus(); canvas.setPointerCapture(ev.pointerId);
    const [x, y] = where(ev), n = ev.button === 0 && !ev.shiftKey && nodeAt(x, y), z = ev.button === 0 && !ev.shiftKey && !n && zoneAt(x, y);
    const moving = n ? [n] : z ? members(z.id) : [];
    const height = n ? n.y : z ? zoneY(z) : 0;
    drag = { kind: moving.length ? "move" : (ev.button !== 0 || ev.shiftKey) ? "pan" : "orbit", target: (n || z || {}).id, moving, height,
      start: [x, y], last: [x, y], from: unproject(x, y, height), origin: moving.map(m => [m.x, m.z]), moved: false };
  });
  canvas.addEventListener("pointermove", ev => {
    const [x, y] = where(ev);
    if (!drag) { canvas.style.cursor = nodeAt(x, y) || zoneAt(x, y) ? "move" : "grab"; return; }
    const dx = x - drag.last[0], dy = y - drag.last[1];
    drag.last = [x, y];
    if (Math.hypot(x - drag.start[0], y - drag.start[1]) > 3) drag.moved = true;
    if (!drag.moved) return;
    if (drag.kind === "orbit") { cam.yaw += dx * 0.006; cam.pitch = Math.min(1.54, Math.max(0.2, cam.pitch + dy * 0.005)); }
    else if (drag.kind === "pan") { cam.panX += dx; cam.panY += dy; }
    else {
      const to = unproject(x, y, drag.height);
      drag.moving.forEach((m, i) => { m.x = drag.origin[i][0] + to[0] - drag.from[0]; m.z = drag.origin[i][1] + to[1] - drag.from[1]; });
    }
  });
  canvas.addEventListener("pointerup", () => {
    if (drag && !drag.moved) choose(drag.target || null);
    if (drag && drag.moved && drag.kind === "move") save();
    drag = null;
  });
  canvas.addEventListener("wheel", ev => {           // only zoom once the map is in use, so the page still scrolls
    if (!host.fill && document.activeElement !== canvas && !ev.ctrlKey && !ev.metaKey) return;
    ev.preventDefault(); zoom(Math.exp(ev.deltaY * (ev.ctrlKey ? 0.01 : 0.0012)));
  }, { passive: false });
  canvas.addEventListener("keydown", ev => {
    const move = { ArrowLeft: [-0.08, 0], ArrowRight: [0.08, 0], ArrowUp: [0, 0.06], ArrowDown: [0, -0.06] }[ev.key];
    if (move) { ev.preventDefault(); cam.yaw += move[0]; cam.pitch = Math.min(1.54, Math.max(0.2, cam.pitch + move[1])); }
    if (ev.key === "Escape") show(null);
  });

  const zoom = f => { cam.dist = Math.min(8000, Math.max(250, cam.dist * f)); };
  const positions = () => Object.fromEntries([...nodes.values()].map(n => [n.id, [Math.round(n.x), Math.round(n.z)]]));
  const save = () => persist(positions());
  function resize() {
    W = root.clientWidth;
    H = host.fill ? window.innerHeight : document.fullscreenElement === root ? window.innerHeight - 52
      : Math.max(520, Math.round(Math.min(window.innerHeight * 0.78, W * 0.62)));
    F = Math.max(W, H) * 0.9;
    canvas.width = W * devicePixelRatio; canvas.height = H * devicePixelRatio; canvas.style.height = H + "px";
    fit();
  }

  const act = {
    in: () => zoom(0.85), out: () => zoom(1.18),
    view: () => { cam.yaw = -0.12; cam.pitch = 0.92; fit(); },
    top: () => { cam.yaw = 0; cam.pitch = 1.54; fit(); },
    layers: btn => { layered = !layered; btn.setAttribute("aria-pressed", layered); cam.pitch = layered ? 0.42 : 0.92; fit(); },
    reset: () => { for (const n of nodes.values()) [n.x, n.z] = n.home; persist(null); fit(); },
    detach: () => host.detach(),
    export: () => {
      const blob = new Blob([JSON.stringify({ review: data.id, positions: positions() }, null, 2)], { type: "application/json" });
      const a = document.createElement("a"); a.href = URL.createObjectURL(blob); a.download = `${data.id}.layout.json`; a.click(); URL.revokeObjectURL(a.href);
    },
    full: () => document.fullscreenElement ? document.exitFullscreen() : root.requestFullscreen(),
  };
  root.querySelectorAll("[data-act]").forEach(btn => btn.addEventListener("click", () => act[btn.dataset.act](btn)));
  root.querySelector("[data-mode]").addEventListener("change", ev => { mode = ev.target.value; });
  const select = root.querySelector("[data-path]");
  const pathKey = p => p.nodes.join("~");
  function showPath(key) {
    const i = data.paths.findIndex(p => pathKey(p) === key);
    select.value = i < 0 ? "" : String(i);
    path = i < 0 ? null : data.paths[i];
  }
  select.addEventListener("change", () => { path = select.value === "" ? null : data.paths[+select.value]; });

  /* ---------- data ---------- */
  function load(next, keep) {
    const before = new Map(nodes);
    data = next;
    nodes.clear(); zoneById.clear();
    for (const n of data.nodes) {
      const old = before.get(n.id), at = old ? [old.x, old.z] : keep[n.id] || [n.x, n.z];
      nodes.set(n.id, { ...n, home: [n.x, n.z], x: at[0], z: at[1], y: old ? old.y : 0, screen: old && old.screen });
    }
    zones = data.zones.map(z => ({ ...z, rect: null }));
    zones.forEach(z => zoneById.set(z.id, z));
    for (const n of nodes.values()) if (!before.has(n.id)) n.y = targetY(n);
    const chosen = path && pathKey(path);
    select.length = 1;
    data.paths.forEach((p, i) => select.add(new Option(`${p.rating}: ${p.names.join(" → ")}`, i)));
    showPath(chosen);
    show(selected);
  }

  window.addEventListener("resize", resize);
  document.addEventListener("fullscreenchange", resize);
  load(data, stored());
  resize();
  requestAnimationFrame(frame);
  return {  // for the editor that hosts this map, and for tests
    update: next => { load(next, {}); measureZones(); },
    focus: show,
    showPath,
    screenOf: id => nodes.get(id) && nodes.get(id).screen,
    titleOf: id => { const z = zoneById.get(id); return z && z.hit && [z.hit[0] + z.hit[2] / 2, z.hit[1] + z.hit[3] / 2]; },
    positions,
    selected: () => selected,
  };
}
