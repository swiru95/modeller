"""The six outputs as one self-contained HTML page."""
import html
import json
import pathlib

from .engine import BANDS, fact_of, objects, properties
from .graph import value_of
from .kb import SERVICE_DOC

PAD, HEAD, NODE = 24, 56, (140, 100)  # shared with holo.js so zones do not overlap at the start
STAGGER = 150  # alternate columns sit nearer or farther, so a long chain uses the depth of the grid


def h(value):
    return html.escape("" if value is None else str(value), quote=True)


def link(url, label):
    return f'<a href="{h(url)}" rel="noreferrer" target="_blank">{h(label)}</a>' if str(url or "").startswith("https://") else h(label)


def band(name, prefix=""):
    mark = {"Critical": "◆", "High": "▲", "Medium": "■", "Low": "●", "Info": "○"}[name]
    return f'<span class="band b-{name}">{mark} {h(prefix)}{name}</span>'


def span(t):
    lo, hi = t["range"]
    return band(hi) if lo == hi else f'{band(hi)}<div class="muted">from {lo}</div>'


def table(head, rows, cls=""):
    if not rows:
        return '<p class="muted">Nothing here yet.</p>'
    cells = "".join(f"<th>{h(x)}</th>" for x in head)
    body = "".join("<tr{}>{}</tr>".format(attrs, "".join(f"<td>{c}</td>" for c in row)) for attrs, row in rows)
    return f'<div class="scroll"><table class="{cls}"><thead><tr>{cells}</tr></thead><tbody>{body}</tbody></table></div>'


# ---------- map layout ----------
def _ranks(graph):
    """Column of each element: the longest way to it along the flows."""
    out = {}
    for f in graph.flows.values():
        out.setdefault(f["source"], []).append(f["target"])
    rank = {i: 0 for i in graph.elements}

    def walk(node, depth, seen):
        rank[node] = max(rank[node], depth)
        for nxt in out.get(node, []):
            if nxt not in seen:
                walk(nxt, depth + 1, seen | {nxt})

    targets = {f["target"] for f in graph.flows.values()}
    for element in graph.elements:
        if element not in targets and element in out:
            walk(element, 0, {element})
    for r in graph.review["relations"]:  # things drawn beside what they protect
        if r["type"] == "protected_by" and r["target"] not in targets and r["target"] not in out:
            rank[r["target"]] = rank[r["source"]]
    return rank


def layout(graph):
    """Boundaries as nested blocks, columns by flow order. Returns {element: (x, z)}."""
    rank = _ranks(graph)

    def block(zone):
        items = [block(b) for b, x in graph.boundaries.items() if x.get("parent") == zone]
        items += [{"rank": rank[i], "w": NODE[0], "d": NODE[1] + STAGGER, "at": {i: (NODE[0] / 2, NODE[1] / 2 + STAGGER * (rank[i] % 2))}}
                  for i, e in graph.elements.items() if e["boundary"] == zone]
        items = [i for i in items if i["at"]]
        columns = {}
        for item in items:
            columns.setdefault(item["rank"], []).append(item)
        pad = PAD if zone else 0
        gap = 26 if zone else 80
        depth = max((sum(i["d"] for i in c) + gap * (len(c) - 1) for c in columns.values()), default=0)
        at, x = {}, pad
        for key in sorted(columns):
            column = columns[key]
            width = max(i["w"] for i in column)
            z = pad + (HEAD if zone else 0) + (depth - sum(i["d"] for i in column) - gap * (len(column) - 1)) / 2  # zone titles are on the near side
            for item in reversed(column):  # first listed ends up farthest from the viewer
                for element, (ex, ez) in item["at"].items():
                    at[element] = (x + (width - item["w"]) / 2 + ex, z + ez)
                z += item["d"] + gap
            x += width + gap
        return {"rank": min((i["rank"] for i in items), default=0), "w": x - gap + pad if columns else 0,
                "d": depth + 2 * pad + (HEAD if zone else 0), "at": at}

    return block(None)["at"]


# ---------- data for the map ----------
def _facts(graph, cat, obj, prefix=""):
    out = []
    for name in properties(cat, obj):
        fact = fact_of(graph, obj, name)
        if (fact or {}).get("status") == "not_applicable":
            continue
        value = value_of(fact)
        out.append({"key": f"{obj['id']}.{name}", "label": prefix + name.replace("_", " "),
                    "value": "?" if value is None else ", ".join(value) if isinstance(value, list) else value,
                    "inferred": value is not None and fact.get("status") == "inferred" and not fact.get("confirmed_by_user")})
    return out


def map_data(graph, cat, result):
    at = layout(graph)
    live = [t for t in result["threats"] if t["status"] in ("open", "conditional")]
    worst = lambda ts: max((t["range"][1] for t in ts), key=BANDS.index, default=None)
    brief = lambda ts: [{"title": t["title"], "lo": t["range"][0], "hi": t["range"][1], "status": t["status"]}
                        for t in sorted(ts, key=lambda t: -BANDS.index(t["range"][1])) if t["status"] != "dismissed"]
    every = {(o["on"], o["id"]): o for o in objects(graph)}
    path = lambda boundary: " / ".join(graph.boundaries[b]["name"] for b in reversed(graph.chain(boundary)))

    def threats_of(element):
        hops = {i for i, f in graph.flows.items() if f["target"] == element}
        return [t for t in result["threats"] if t["on"] == element or t["on"] in hops
                or (t["kind"] == "call" and graph.calls[t["on"]]["target"] == element)]

    def incoming(element):
        out = []
        for call in graph.calls.values():
            if call["target"] == element:
                out += _facts(graph, cat, every["call", call["id"]], f"{graph.elements[call['origin']]['name']}: ")
        for i, f in graph.flows.items():
            if f["target"] == element and ("hop", i) in every:
                out += _facts(graph, cat, every["hop", i], f"link from {graph.elements[f['source']]['name']}: ")
        return out

    def held(element):
        out = []
        for asset in sorted(graph.assets_of(element)):
            obj = {"id": asset, "on": "asset", "kind": "data_asset", "source": graph.assets[asset]}
            out += _facts(graph, cat, obj, f"{graph.assets[asset]['name']}: ")
        return out

    nodes = []
    for i, e in graph.elements.items():
        own = threats_of(i)
        facts = _facts(graph, cat, every["element", i]) if ("element", i) in every else []
        inbound = incoming(i)
        nodes.append({
            "id": i, "name": e["name"], "cls": e["class"], "zone": e["boundary"], "x": at[i][0], "z": at[i][1],
            "data": graph.data_level(graph.assets_of(i))[0] if graph.assets_of(i) else None, "path": path(e["boundary"]),
            "facts": facts, "incoming": inbound, "assets": held(i),
            "unknown": sum(f["value"] == "?" for f in facts + inbound),
            "risk": worst([t for t in own if t in live]), "confirmed": any(t["status"] == "open" for t in own),
            "threats": brief(own)})
    zones = []
    for i, b in graph.boundaries.items():
        own = [t for t in result["threats"] if t["on"] == i]
        zones.append({"id": i, "name": b["name"], "type": b["type"], "parent": b.get("parent"),
                      "depth": len(graph.chain(i)) - 1, "path": path(i), "facts": _facts(graph, cat, every["boundary", i]),
                      "risk": worst([t for t in own if t in live]), "threats": brief(own)})
    edges = []
    for i, f in graph.flows.items():
        via = [c["id"] for c in graph.calls.values() if i in c["hops"]]
        edges.append({"id": i, "from": f["source"], "to": f["target"], "label": f.get("label", ""),
                      "dir": f.get("data_direction", "source_to_target"), "telemetry": f.get("type") == "telemetry",
                      "via": via, "risk": worst([t for t in live if t["on"] == i])})
    paths = [{"nodes": p["nodes"], "names": p["names"], "rating": p["rating"],
              "via": [v for a, b in zip(p["nodes"], p["nodes"][1:]) for k in (f"{a}~{b}", f"{b}~{a}")
                      if k in graph.calls for v in graph.calls[k]["via"]]} for p in result["attack_paths"]]
    return {"id": graph.review["review"]["id"], "pad": PAD, "head": HEAD, "node": NODE,
            "nodes": nodes, "zones": zones, "edges": edges, "paths": paths}


# ---------- sections ----------
def _components(graph, cat, kb):
    rows = []
    for obj in objects(graph):
        definitions = properties(cat, obj)
        if obj["on"] not in ("element", "boundary") or (obj["on"] == "boundary" and not definitions):
            continue
        source = obj["source"]
        chips = []
        for name in definitions:
            fact = source.get("facts", {}).get(name)
            value = value_of(fact)
            label = name.replace("_", " ")
            if value is None:
                chips.append(f'<span class="chip unknown">{h(label)}: ?</span>')
            else:
                inferred = " inferred" if fact.get("status") == "inferred" else ""
                evidence = (fact.get("evidence") or {}).get("quote") or (fact.get("evidence") or {}).get("note")
                chips.append(f'<span class="chip{inferred}" title="{h(fact["source"])}: {h(evidence)}">{h(label)}: {h(value)}{inferred}</span>')
        service = (source.get("service") or "").split(":")
        checks = []
        if service[0] == "aws":
            document = f"aws-fsbp-{SERVICE_DOC.get(service[1], service[1])}"
            checks = sorted((c for c in kb.aws.values() if c["document_id"] == document and c["severity"] in ("High", "Critical")),
                            key=lambda c: (c["severity"] != "Critical", c["ref"]))
        listed = "".join(f"<li>{link(c['url'], c['ref'])} {h(c['title'])} <span class='muted'>({c['severity']})</span></li>" for c in checks)
        vendor = f"<details><summary>{len(checks)} to verify</summary><ul>{listed}</ul></details>" if checks else '<span class="muted">-</span>'
        assets = ", ".join(graph.assets[a]["name"] for a in sorted(obj["assets"])) or "-"
        kind = obj["kind"].replace("boundary:", "zone: ").replace("_", " ")
        rows.append(("", [f"<b>{h(source['name'])}</b><div class='muted'>{h(kind)}</div>", h(assets),
                          "".join(chips) or '<span class="muted">none apply</span>', vendor]))
    return table(["Component", "Data", "Security properties", "AWS High/Critical controls"], rows)


def _questions(result):
    design = "".join(f"<li>{h(q['text'])} <span class='muted'>{h(q['why'])} Ask: {h(q['ask'])}.</span></li>"
                     for q in result["questions"] if q["type"] == "design")
    rows = []
    for n, q in enumerate((q for q in result["questions"] if q["type"] != "design"), 1):
        depends = f"{band(q['best'])} to {band(q['worst'])}<div class='muted'>{len(q['threats'])} threat{'' if len(q['threats']) == 1 else 's'}</div>" if q["threats"] else '<span class="muted">no threat</span>'
        options = ", ".join(q["values"] or [])
        rows.append(("", [str(n), f"{h(q['text'])}<div class='muted'>{h(q['why'])}</div>", depends, h(q["ask"]),
                          f"<code data-answer='{h(q['id'])}'>{h(q['id'])}</code><div class='muted'>{h(options)}</div>"]))
    return (f"<h3>About the design</h3><ul>{design or '<li>Nothing.</li>'}</ul>"
            "<h3>Missing and unconfirmed facts, most important first</h3>"
            + table(["#", "Question", "Risk depends on it", "Ask", "Answer id and values"], rows))


def _threats(result):
    rows = []
    for t in result["threats"]:
        refs = " ".join(link(r["url"], r["id"]) for r in t["refs"])
        needs = ", ".join(f"<code>{h(k)}</code>" for k in t["needs"])
        state = t["status"] + (" (inferred)" if t["inferred"] else "")
        detail = (f"<div class='muted'>{h(t['control'])}: {h(t['value'] or 'unknown')}. Rule severity {t['severity']}/4."
                  f"{' Depends on ' + needs if needs else ''}</div>")
        if t["status"] == "dismissed":
            detail += f"<div class='muted'>Dismissed: {h(t['decision']['reason'])}</div>"
        rows.append((f' data-status="{h(t["status"])}"', [span(t), h(state), f"<b>{h(t['title'])}</b>{detail}",
                                                          "".join(f'<span class="stride">{s}</span>' for s in t["stride"]), refs]))
    buttons = "".join(f'<button data-filter="{s}">{s}</button>' for s in ("all", "open", "conditional", "mitigated"))
    return f'<div class="bar">{buttons}</div>' + table(["Risk", "Status", "Threat", "STRIDE", "References"], rows, "threats")


def _paths(result):
    items = []
    for p in result["attack_paths"]:
        steps = " → ".join(f"<b>{h(n)}</b>" for n in p["names"])
        items.append(f"<li>{band(p['rating'])} {steps}<div class='muted'>Data at the end: {h(p['data'])}. "
                     f"{p['confirmed_steps']} of {len(p['steps'])} steps confirmed by known facts.</div></li>")
    return f"<ul class='paths'>{''.join(items) or '<li>No path found.</li>'}</ul>"


def _controls(graph, result):
    name = lambda i: (graph.elements.get(i) or graph.boundaries.get(i) or graph.flows.get(i) or {}).get("name") or (
        f"{graph.elements[graph.flows[i]['source']]['name']} → {graph.elements[graph.flows[i]['target']]['name']}" if i in graph.flows else i)
    rows = []
    for c in result["controls"]:
        evidence = c["evidence"] or {}
        note = "not counted until confirmed" if c["type"] == "declared" else ("inferred, please confirm" if c["inferred"] else "")
        rows.append(("", [f"<b>{h(c['control'])}</b>", h(name(c["on"])), h(c["type"]), h(c["value"]),
                          f"{h(evidence.get('quote') or evidence.get('note'))}<div class='muted'>{h(c['source'])} {h(note)}</div>",
                          str(len(c["covers"]))]))
    return table(["Control", "Where", "Type", "Value", "Evidence", "Threats covered"], rows)


def _mitigations(result):
    rows = []
    for m in result["mitigations"]:
        checks = "".join(f"<li>{link(c['url'], c['ref'] if c['ref'] and ':' not in c['ref'] else 'Kubernetes')} {h(c['title'])}"
                         f"{' <span class=muted>(' + h(c['severity']) + ')</span>' if c['severity'] else ''}</li>" for c in m["checks"])
        checks += "".join(f"<li class='muted'>{link(c['url'], c['ref'])} {h(c['title'])} (link to {h(c['via'])} from "
                          f"{h(c['provenance'])}{', AI-made, unverified' if c['provenance'].startswith('inferred') else ''})</li>" for c in m["related"])
        rows.append(("", [f"<b>{h(m['title'])}</b><div class='muted'><code>{h(m['property'])} = {h(m['set'])}</code></div>",
                          h(m["action"]), f"{band(m['before'])} → {band(m['after'])}", str(len(m["closes"])), h(m["effort"]),
                          f"<ul>{checks}</ul>" if checks else '<span class="muted">none in the knowledge base</span>']))
    return table(["Mitigation", "Action", "Risk", "Threats", "Effort", "Knowledge base"], rows)


CSS = """
:root{color-scheme:dark;--bg:#02060d;--card:#071423;--line:#153a5c;--ink:#e6f7ff;--muted:#8fb3cc;--cyan:#6fd8ff}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.5 system-ui,-apple-system,sans-serif;
background-image:linear-gradient(#6fd8ff0a 1px,transparent 1px),linear-gradient(90deg,#6fd8ff0a 1px,transparent 1px);background-size:36px 36px}
main{max-width:1400px;margin:auto;padding:20px}h1,h2{font-weight:600;letter-spacing:.04em}h2{color:var(--cyan);text-transform:uppercase;font-size:15px;
border-bottom:1px solid var(--line);padding-bottom:6px;margin-top:40px;text-shadow:0 0 12px #6fd8ff80}
a{color:var(--cyan)}.muted{color:var(--muted);font-size:12.5px}nav a{margin-right:18px;text-decoration:none}
.tiles{display:flex;flex-wrap:wrap;gap:12px;margin:14px 0}.tile{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:10px 16px;min-width:150px;box-shadow:inset 0 0 24px #1d6fa522}
.tile b{display:block;font-size:26px;font-weight:600}
.scroll{overflow-x:auto}table{border-collapse:collapse;width:100%;background:var(--card)}th,td{border:1px solid var(--line);padding:7px 10px;text-align:left;vertical-align:top}
th{color:var(--muted);font-weight:600;font-size:12px;text-transform:uppercase}td ul{margin:0;padding-left:16px}
code{font-size:12px;color:#b9e8ff;overflow-wrap:anywhere}.band{white-space:nowrap;font-weight:600}
.b-Critical{color:#ff5257}.b-High{color:#f18a59}.b-Medium{color:#fbb315}.b-Low{color:#2fd65a}.b-Info{color:var(--cyan)}
.chip{display:inline-block;border:1px solid var(--line);border-radius:10px;padding:0 8px;margin:2px;font-size:12px}.chip.unknown{border-style:dashed;border-color:#b09cff;color:#c9bbff}
.chip.inferred{border-style:dotted;border-color:#fbb315}.stride{display:inline-block;border:1px solid var(--line);border-radius:4px;padding:0 6px;margin:1px;font-weight:600}
button{background:#0a2036;color:var(--ink);border:1px solid #2a6a99;border-radius:6px;padding:5px 11px;font:inherit;cursor:pointer}
.bar{display:flex;flex-wrap:wrap;gap:8px;margin:8px 0;align-items:center}
.paths li{margin-bottom:10px}
"""


def tables(graph, cat, kb, result):
    return {"components": _components(graph, cat, kb), "questions": _questions(result), "threats": _threats(result),
            "paths": _paths(result), "controls": _controls(graph, result), "mitigations": _mitigations(result)}


def render(graph, cat, kb, result):
    review, summary = graph.review, result["summary"]
    status, facts = summary["status"], summary["facts"]
    tiles = [("Open (shown by the design)", status["open"]), ("Conditional (needs answers)", status["conditional"]),
             ("Covered by a control", status["mitigated"]), ("Facts known", f"{facts['known']} / {facts['total']}")]
    tiles = "".join(f'<div class="tile"><b>{h(v)}</b><span class="muted">{h(k)}</span></div>' for k, v in tiles)
    worst = " ".join(f"{band(b)}: {n}" for b, n in summary["worst_by_band"].items() if n)
    data = json.dumps(map_data(graph, cat, result), ensure_ascii=False).replace("<", "\\u003c")
    here = pathlib.Path(__file__).parent
    script = (here / "holo.js").read_text(encoding="utf-8")
    map_css = (here / "holo.css").read_text(encoding="utf-8")
    part = tables(graph, cat, kb, result)
    sections = [("map", "Asset map", '<div class="holo" id="holo"></div>')] + [(key, title, part[key]) for key, title in (
        ("components", "Components"), ("questions", "Questions and missing information"), ("threats", "Threats"),
        ("paths", "Attack paths"), ("controls", "Existing controls"), ("mitigations", "Proposed mitigations"))]
    nav = "".join(f'<a href="#{i}">{h(t)}</a>' for i, t, _ in sections)
    body = "".join(f'<section id="{i}"><h2>{h(t)}</h2>{content}</section>' for i, t, content in sections)
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'">
<title>{h(review['review']['name'])}</title><style>{CSS}{map_css}</style></head><body><main>
<h1>{h(review['review']['name'])}</h1>
<p>{h(review['objectives']['business_purpose'])}</p>
<div class="tiles">{tiles}</div>
<p class="muted">Worst case of the open and conditional threats: {worst}. A conditional threat shows the range its missing facts allow.</p>
<nav>{nav}</nav>
{body}
<h2>How far to trust this</h2>
<ul class="muted">
<li>The STRIDE rules, their severities, the control-to-check mapping and the risk weights are draft judgement. Nobody has reviewed or calibrated them.</li>
<li>No AI ran in this analysis. The architecture was written into review.json by hand from the diagram.</li>
<li>Privacy threats (LINDDUN) and Azure, M365 and on-premises rules are not part of this step.</li>
</ul>
</main><script>{script}
window.holo = holoMap(document.getElementById("holo"), {data});
document.querySelectorAll("[data-filter]").forEach(b => b.addEventListener("click", () =>
  document.querySelectorAll("table.threats tbody tr").forEach(r => r.hidden = b.dataset.filter !== "all" && r.dataset.status !== b.dataset.filter)));
</script></body></html>
"""
