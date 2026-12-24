"""The outputs as tables, the data for the map, and the self-contained HTML report."""
import html
import json
import pathlib

from .engine import BANDS, fact_of, key_of, objects, properties, short_label
from .graph import excluded, trusted, value_of
from .kb import SERVICE_DOC

PAD, HEAD, NODE = 24, 56, (140, 100)  # shared with holo.js so zones do not overlap at the start
STAGGER = 150  # alternate columns sit nearer or farther, so a long chain uses the depth of the grid
STATES = {"open": "open", "conditional": "conditional", "assumed": "assumed, to confirm", "reopened": "reopened",
          "planned": "planned", "accepted": "accepted", "covered": "covered", "verified": "verified", "rejected": "dismissed"}


def h(value):
    return html.escape("" if value is None else str(value), quote=True)


def link(url, label):
    return f'<a href="{h(url)}" rel="noreferrer" target="_blank">{h(label)}</a>' if str(url or "").startswith("https://") else h(label)


def band(low, high=None):
    """One way to write a risk everywhere: a band, or a range such as Low–Critical."""
    name = high or low
    mark = {"Critical": "◆", "High": "▲", "Medium": "■", "Low": "●", "Info": "○"}[name]
    text = name if low == name else f"{low}–{name}"
    return f'<span class="band b-{name}">{mark} {text}</span>'


def button(action, value, label):
    return f'<button class="act" data-{action}="{h(value)}">{h(label)}</button>'


def table(head, rows, cls=""):
    if not rows:
        return '<p class="muted">Nothing here yet.</p>'
    cells = "".join(f'<th scope="col"><button class="sort">{h(x)}</button></th>' for x in head)
    body = "".join("<tr{}>{}</tr>".format(attrs, "".join(f"<td{c[1]}>{c[0]}</td>" if isinstance(c, tuple) else f"<td>{c}</td>"
                                                         for c in row)) for attrs, row in rows)
    return f'<div class="scroll"><table class="{cls}"><thead><tr>{cells}</tr></thead><tbody>{body}</tbody></table></div>'


def ranked(name):
    return f' data-sort="{BANDS.index(name)}"'


# ---------- map layout ----------
def _ranks(graph):
    """Column of each element: the longest way to it, ignoring the edges that close a loop."""
    out = {i: [] for i in graph.elements}
    targets = set()
    for f in graph.flows.values():
        out.setdefault(f["source"], []).append(f["target"])
        targets.add(f["target"])
    order, forward, state = [], [], {}
    for start in sorted(graph.elements, key=lambda i: i in targets):  # begin where nothing points
        stack = [(start, iter(out[start]))] if start not in state else []
        state.setdefault(start, "open")
        while stack:
            node, rest = stack[-1]
            nxt = next(rest, None)
            if nxt is None:
                stack.pop()
                state[node] = "done"
                order.append(node)
            elif state.get(nxt) != "open":  # an edge back into the current walk would close a loop
                forward.append((node, nxt))
                if nxt not in state:
                    state[nxt] = "open"
                    stack.append((nxt, iter(out[nxt])))
    ahead = {}
    for a, b in forward:
        ahead.setdefault(a, []).append(b)
    rank = {i: 0 for i in graph.elements}
    for node in reversed(order):
        for nxt in ahead.get(node, []):
            rank[nxt] = max(rank[nxt], rank[node] + 1)
    for r in graph.review["relations"]:  # things drawn beside what they protect
        if r["type"] == "protected_by" and r["target"] not in targets and not out.get(r["target"]):
            rank[r["target"]] = rank[r["source"]]
    return rank


def layout(graph):
    """Boundaries as nested blocks, columns by flow order. Returns {element: (x, z)}."""
    rank = _ranks(graph)

    def block(zone):
        items = [block(b) for b, x in graph.boundaries.items() if x.get("parent") == zone]
        items += [{"rank": rank[i], "w": NODE[0], "d": NODE[1] + STAGGER,
                   "at": {i: (NODE[0] / 2, NODE[1] / 2 + STAGGER * (rank[i] % 2))}}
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
    for name in properties(cat, obj, graph):
        fact = fact_of(graph, obj, name)
        if excluded(fact):
            continue
        value = value_of(fact)
        text = "?" if value is None else short_label(cat["properties"][obj["kind"]][name], value)
        out.append({"key": key_of(obj, name), "label": prefix + name.replace("_", " "), "value": text,
                    "inferred": value is not None and not trusted(fact)})
    return out


def map_data(graph, cat, result, editable=None):
    at = layout(graph)
    live = [t for t in result["threats"] if t["status"] in ("open", "conditional", "assumed")]
    worst = lambda ts: max((t["range"][1] for t in ts), key=BANDS.index, default=None)  # what could be
    sure = lambda ts: max((t["floor"] for t in ts if t["floor"]), key=BANDS.index, default=None)  # what the facts prove
    brief = lambda ts: [{"id": t["id"], "title": t["title"], "lo": t["range"][0], "hi": t["range"][1], "sure": t["floor"],
                         "status": STATES[t["state"]], "why": t["why"], "control": t["control"],
                         "value": t["value_label"], "mitigation": t["mitigation"], "needs": t["needs"]}
                        for t in sorted(ts, key=lambda t: -BANDS.index(t["range"][1])) if t["status"] != "dismissed"]
    every = list(objects(graph))
    by = {(o["on"], o["id"]): o for o in every}
    path = lambda boundary: " / ".join(graph.boundaries[b]["name"] for b in reversed(graph.chain(boundary)))
    hops = [o for o in every if o["on"] == "hop"]

    def threats_of(element):
        ends = {o["id"] for o in hops if o["elements"][-1] == element}
        return [t for t in result["threats"] if t["on"] == element or t["on"] in ends
                or (t["kind"] == "call" and graph.calls[t["on"]]["target"] == element)]

    def incoming(element):
        out = []
        for call in graph.calls.values():
            if call["target"] == element:
                out += _facts(graph, cat, by["call", call["id"]], f"{graph.elements[call['origin']]['name']}: ")
        for o in hops:
            if o["elements"][-1] == element:
                out += _facts(graph, cat, o, f"link from {o['names']['source']}: ")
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
        facts = _facts(graph, cat, by["element", i]) if ("element", i) in by else []
        inbound = incoming(i)
        nodes.append({
            "id": i, "name": e["name"], "cls": e["class"], "zone": e["boundary"], "x": at[i][0], "z": at[i][1],
            "data": graph.data_level(graph.assets_of(i))[0] if graph.assets_of(i) else None, "path": path(e["boundary"]),
            "facts": facts, "incoming": inbound, "assets": held(i),
            "unknown": sum(f["value"] == "?" for f in facts + inbound),
            "risk": worst([t for t in own if t in live]), "sure": sure([t for t in own if t in live]),
            "threats": brief(own)})
    zones = []
    for i, b in graph.boundaries.items():
        own = [t for t in result["threats"] if t["on"] == i]
        zones.append({"id": i, "name": b["name"], "type": b["type"], "parent": b.get("parent"),
                      "depth": len(graph.chain(i)) - 1, "path": path(i), "facts": _facts(graph, cat, by["boundary", i]),
                      "risk": worst([t for t in own if t in live]), "sure": sure([t for t in own if t in live]),
                      "threats": brief(own)})
    edges = []
    for i, f in graph.flows.items():
        via = [c["id"] for c in graph.calls.values() if i in c["hops"]]
        covering = {o["id"] for o in hops if i in o["segment"]["hops"]}
        on_link = [t for t in live if t["on"] in covering]
        edges.append({"id": i, "from": f["source"], "to": f["target"], "label": f.get("label", ""),
                      "dir": f.get("data_direction", "source_to_target"), "telemetry": f.get("type") == "telemetry",
                      "via": via, "risk": worst(on_link), "sure": sure(on_link)})
    paths = []
    for p in result["attack_paths"]:
        pairs = list(zip(p["nodes"], p["nodes"][1:]))
        paths.append({"nodes": p["nodes"], "names": p["names"], "rating": p["rating"], "sure": p["sure"],
                      "via": [v for a, b in pairs for k in (f"{a}~{b}", f"{b}~{a}") if k in graph.calls
                              for v in graph.calls[k]["via"]]})
    # where to fly for each question, and what can be picked
    place = {o.get("fact_id", o["id"]): o["elements"][-1] if o["on"] in ("hop", "call") else o["id"] for o in every}
    for i in graph.elements:        # out of scope ones are asked about at times
        place.setdefault(i, i)
    for asset in graph.assets:
        place[asset] = next((i for i in graph.elements if asset in graph.assets_of(i)
                             and graph.elements[i]["class"] in ("data_store", "integration")),
                            next((i for i in graph.elements if asset in graph.assets_of(i)), None))
    listed = sorted(result["questions"], key=lambda q: (not q["id"].startswith("objectives."), q["type"] == "design"))
    questions = [{"key": q["id"], "text": q["text"], "why": q["why"], "ask": q["ask"], "at": place.get(q["object"]),
                  "type": q["type"], "similar": q["similar"], "waiting": q["waiting"], "tier": q["tier"],
                  "worst": q["worst"], "threats": len(q["threats"])} for q in listed]
    return {"id": graph.review["review"]["id"], "pad": PAD, "head": HEAD, "node": NODE,
            "nodes": nodes, "zones": zones, "edges": edges, "paths": paths, "questions": questions,
            "editable": editable or {}, "counts": result["summary"]["status"], "headline": result["summary"]["headline"],
            "resolved": len(result["resolved"])}


# ---------- sections ----------
def _components(graph, cat, kb):
    rows = []
    for obj in objects(graph):
        definitions = properties(cat, obj, graph)
        if obj["on"] not in ("element", "boundary") or (obj["on"] == "boundary" and not definitions):
            continue
        source = obj["source"]
        chips = []
        for name in definitions:
            fact = source.get("facts", {}).get(name)
            value = value_of(fact)
            label = name.replace("_", " ")
            if excluded(fact):
                chips.append(f'<span class="chip">{h(label)}: not applicable</span>')
            elif value is None:
                chips.append(f'<span class="chip unknown">{h(label)}: ?</span>')
            else:
                inferred = "" if trusted(fact) else " inferred"
                evidence = (fact.get("evidence") or {}).get("quote") or (fact.get("evidence") or {}).get("note")
                chips.append(f'<span class="chip{inferred}" title="{h(fact["source"])}: {h(evidence)}">{h(label)}: {h(short_label(definitions[name], value))}{" (to confirm)" if inferred else ""}</span>')
        service = (source.get("service") or "").split(":")
        checks = []
        if service[0] == "aws" and len(service) == 2:
            document = f"aws-fsbp-{SERVICE_DOC.get(service[1], service[1])}"
            checks = sorted((c for c in kb.aws.values() if c["document_id"] == document and c["severity"] in ("High", "Critical")),
                            key=lambda c: (c["severity"] != "Critical", c["ref"]))
        listed = "".join(f"<li>{link(c['url'], c['ref'])} {h(c['title'])} <span class='muted'>({c['severity']})</span></li>" for c in checks)
        vendor = f"<details><summary>{len(checks)} to verify</summary><ul>{listed}</ul></details>" if checks else '<span class="muted">-</span>'
        assets = ", ".join(graph.assets[a]["name"] for a in sorted(obj["assets"])) or "-"
        kind = obj["kind"].replace("boundary:", "zone: ").replace("_", " ")
        rows.append(("", [f"<b>{h(source['name'])}</b><div class='muted'>{h(kind)}</div>", h(assets),
                          "".join(chips) or '<span class="muted">none apply</span>', vendor,
                          button("show", obj["id"], "Show on map")]))
    return table(["Component", "Data", "Security properties", "AWS High/Critical controls", "Actions"], rows)


def _questions(result):
    design = "".join(f"<li>{h(q['text'])} <span class='muted'>{h(q['why'])} Ask: {h(q['ask'])}.</span> "
                     f"{button('resolve', q['id'], 'Resolve')}</li>" for q in result["questions"] if q["type"] == "design")
    done = "".join(f"<li>{h(q['text'])}<div class='muted'>Resolved: {h(q['note'])} {button('reopen', q['id'], 'Reopen')}</div></li>"
                   for q in result["resolved"])
    rows = []
    for n, q in enumerate((q for q in result["questions"] if q["type"] != "design"), 1):
        depends = (f"{band(q['best'], q['worst'])}<div class='muted'>{len(q['threats'])} threat{'' if len(q['threats']) == 1 else 's'}</div>"
                   if q["threats"] else '<span class="muted">no threat</span>')
        if q["tier"] < 3:
            depends += f"<div class='muted'>decides a possible {'Critical' if q['tier'] == 1 else 'High'}</div>"
        waiting = f"<div class='chip unknown'>waiting: {h(q['waiting'])}</div>" if q["waiting"] else ""
        rows.append((f' data-ask="{h(q["ask"])}"', [(str(n), f' data-sort="{n}"'), f"{h(q['text'])}<div class='muted'>{h(q['why'])}</div>{waiting}",
                          (depends, f' data-sort="{(3 - q["tier"]) * 10 ** 8 + q["priority"]}"'), h(q["ask"]),
                          f"{button('answer', q['id'], 'Answer')}<div class='muted'><code>{h(q['id'])}</code></div>"]))
    resolved = f"<h3>Resolved</h3><ul>{done}</ul>" if done else ""
    asked = sorted({q["ask"] for q in result["questions"] if q["type"] != "design"})
    teams = "".join(f'<button data-team="{h(x)}" aria-pressed="{str(x == "all").lower()}">{h(x)}</button>' for x in ["all", *asked])
    return (f"<h3>About the design</h3><ul>{design or '<li>Nothing open.</li>'}</ul>{resolved}"
            "<h3>Missing and unconfirmed facts, most important first</h3>"
            + f'<div class="bar">{teams}</div>'
            + table(["#", "Question", "Risk depends on it", "Ask", "Answer"], rows, "questions"))


def _actions(t):
    """What can be done with a threat in the state it is in."""
    out = [button("show", t["on"], "Show on map")]
    state = t["state"]
    if state == "rejected":
        return out[0] + button("restore", t["id"], "Restore")
    if t["status"] != "mitigated":
        out += [button("accept", t["id"], "Accept risk"), button("plan", t["id"], "Plan mitigation")]
    if t["status"] != "mitigated" and t.get("decision", {}).get("decision") == "mitigate":
        out.append(button("done", t["id"], "Report done"))
    if t["status"] == "mitigated" and state != "verified":
        out.append(button("verify", t["id"], "Verify"))
    if t.get("decision") or state == "verified":
        out.append(button("restore", t["id"], "Undo decision"))
    return "".join(out + [button("dismiss", t["id"], "Dismiss")])


def _threats(result):
    held = {p["id"]: p for p in result["process"]["proposals"]}
    rows = []
    for t in result["threats"]:
        refs = " ".join(link(r["url"], r["id"]) for r in t["refs"])
        needs = ", ".join(f"<code>{h(k)}</code>" for k in t["needs"])
        if t.get("proposed"):
            p = held[t["proposed"]]
            who = p.get("model") or p.get("author")
            origin = f"Proposed by {h(who)}, {h(p['state'])} by {h(p.get('by'))}. {h(t['detail'])} "
            basis = f"{origin}Control: {h(t['control'])}."
        else:
            basis = f"{h(t['control'])}: {h(t['value_label'] or 'unknown')}."
        detail = (f"<div class='muted'>{basis} Severity {t['severity']} of 4; {h(t['why'])}."
                  f"{' Depends on ' + needs if needs else ''}</div>")
        if t["state"] == "rejected":
            detail += f"<div class='muted'>Dismissed: {h(t['decision']['reason'])}</div>"
        detail += "".join(f"<div class='muted'>Suggested: {h(x['title'])}. {h(x.get('detail'))} "
                          f"<span class='chip unknown'>from {h(x.get('model'))}</span></div>" for x in t["suggestions"])
        note = f"<div class='muted'>{h(t['state_note'])}</div>" if t["state_note"] else ""
        over = t["state"] == "rejected"
        confirmed = (band(t["floor"]), ranked(t["floor"])) if t["floor"] else ('<span class="muted">-</span>', ' data-sort="-1"')
        could = (('<span class="muted">-</span>', ' data-sort="-1"') if over
                 else (band(t["range"][1]), ranked(t["range"][1])))
        rows.append((f' data-status="{h(t["state"])}"', [
            confirmed, could, h(STATES[t["state"]]) + note, f"<b>{h(t['title'])}</b>{detail}",
            "".join(f'<span class="stride">{s}</span>' for s in t["stride"]), refs, _actions(t)]))
    used = {t["state"] for t in result["threats"]}
    buttons = "".join(f'<button data-filter="{s}" aria-pressed="{str(s == "all").lower()}">{h("all" if s == "all" else STATES[s])}</button>'
                      for s in ("all", *STATES) if s == "all" or s in used)
    return f'<div class="bar">{buttons}</div>' + table(["Confirmed", "Could be", "Status", "Threat", "STRIDE", "References", "Actions"],
                                                      rows, "threats")


def _paths(result):
    items = []
    for p in result["attack_paths"]:
        could = "<span class=muted>could be</span> "
        steps = "".join(f"<li>{h(p['names'][i])} → {h(p['names'][i + 1])}: {h(s['how'])} "
                        f"{('' if s['confirmed'] else could) + band(s['band']) if s['band'] else '<span class=muted>(no weakness needed)</span>'}</li>"
                        for i, s in enumerate(p["steps"]))
        names = " → ".join(f"<b>{h(n)}</b>" for n in p["names"])
        rating = band(p["rating"]) if p["sure"] == p["rating"] else (
            (f"{band(p['sure'])} " if p["sure"] else "") + could + band(p["rating"]))
        items.append(f"<li>{rating} {names}<div class='muted'>Data at the end: {h(p['data'])}. "
                     f"{p['confirmed_steps']} of {p['exploit_steps']} weaknesses confirmed by known facts.</div><ol>{steps}</ol></li>")
    return f"<ul class='paths'>{''.join(items) or '<li>No path found.</li>'}</ul>"


def _controls(result):
    name = lambda i: result["names"].get(i, i)
    notes = {"assumed": "not counted until confirmed", "declared": "not counted until confirmed"}
    rows = []
    for c in result["controls"]:
        evidence = c["evidence"] or {}
        rows.append(("", [f"<b>{h(c['control'])}</b>", h(name(c["on"])), h("primary" if c["type"] == "mitigated" else c["type"]), h(c["value"]),
                          f"{h(evidence.get('quote') or evidence.get('note'))}<div class='muted'>{h(c['source'])} {h(notes.get(c['type']))}</div>",
                          str(len(c["covers"]))]))
    return table(["Control", "Where", "Type", "Value", "Evidence", "Threats covered"], rows)


def _mitigations(result):
    rows = []
    for m in result["mitigations"]:
        checks = "".join(f"<li>{link(c['url'], c['ref'] if c['ref'] and ':' not in c['ref'] else 'Kubernetes')} {h(c['title'])}"
                         f"{' <span class=muted>(' + h(c['severity']) + ')</span>' if c['severity'] else ''}</li>" for c in m["checks"])
        checks += "".join(f"<li class='muted'>{link(c['url'], c['ref'])} {h(c['title'])} "
                          f"<span class='chip unknown' title='{h(c['provenance'])}, link to {h(c['via'])}'>AI-suggested, unverified</span></li>"
                          for c in m["related"])
        steps = "".join(f"<li>{h(step)}</li>" for step in m["steps"])
        steps += "".join(f"<li class='muted'>Suggested: {h(x['title'])}. {h(x.get('detail'))} "
                         f"<span class='chip unknown'>from {h(x.get('model'))}</span></li>" for x in m["suggestions"])
        decided = "".join(f"<div class='muted'>{h(line)}</div>" for line in m["decided"])
        rows.append(("", [f"<b>{h(m['control'])}</b><ul>{steps}</ul>", h(m["action"]) + decided,
                          (f"{band(m['before'])} → {band(m['after'])}", ranked(m["before"])), str(len(m["closes"])), h(m["effort"]),
                          f"<ul>{checks}</ul>" if checks else '<span class="muted">none in the knowledge base</span>']))
    return table(["Mitigation", "Action", "Risk", "Threats", "Effort", "Knowledge base"], rows)


def _scope(graph, result):
    o = graph.objectives
    facts = [("Business purpose", o.get("business_purpose")), ("Criticality", o.get("criticality") or "not stated"),
             ("Shared by several tenants", "yes" if o.get("multi_tenant") else "no" if "multi_tenant" in o else "not stated"),
             ("Threat actors", ", ".join(o.get("threat_actors", [])) or "not stated (external attacker assumed)"),
             ("Processes", ", ".join(o.get("processes", [])) or "not stated"),
             ("Compliance", ", ".join(o.get("compliance", [])) or "not stated")]
    keys = {"Criticality": "criticality", "Threat actors": "threat_actors", "Shared by several tenants": "multi_tenant"}
    listed = "".join(f"<li><b>{h(k)}:</b> {h(v)} {button('answer', 'objectives.' + keys[k], 'Change') if k in keys else ''}</li>"
                     for k, v in facts)
    rows = [("", [f"<b>{h(n['name'])}</b>", h(n["why"])]) for n in result["not_assessed"]]
    return f"<h3>Objectives</h3><ul>{listed}</ul><h3>Not assessed</h3>" + table(["Where", "Why"], rows)


def _process(result):
    process = result["process"]
    gates = []
    for g in process["gates"]:
        state = {"signed": f"signed by {g['by']} on {g['at']}", "lapsed": f"lapsed: {g['why']}", "open": "not signed"}[g["state"]]
        blockers = "".join(f"<li>{h(b)}</li>" for b in g["blockers"][:6])
        more = f"<li>and {len(g['blockers']) - 6} more</li>" if len(g["blockers"]) > 6 else ""
        action = "" if g["blockers"] or g["state"] == "signed" else button("sign", str(g["gate"]), "Sign")
        gates.append(("", [(str(g["gate"]), f' data-sort="{g["gate"]}"'), f"<b>{h(g['title'])}</b><div class='muted'>{h(g['who'])}</div>",
                           h(state), f"<ul>{blockers}{more}</ul>" if blockers else '<span class="muted">nothing</span>', action]))
    name = lambda i: f"<code>{h(i)}</code>"

    def criterion(c):
        more = f" and {len(c['detail']) - 6} more" if len(c["detail"]) > 6 else ""
        left = "" if c["met"] else f"<div class='muted'>{', '.join(name(x) for x in c['detail'][:6])}{more}</div>"
        return f"<li>{'✔' if c['met'] else '✘'} {h(c['text'])}{left}</li>"

    criteria = "".join(criterion(c) for c in process["criteria"])
    changes = process["changes"]
    moved = "".join(f"<li>{h(kind)}: {', '.join(name(i) for i in ids)}</li>" for kind, ids in (changes or {}).items() if ids)
    since = ('<p class="muted">Gate 4 has never been signed.</p>' if changes is None
             else f"<ul>{moved or '<li>No change.</li>'}</ul>")
    titles = {t["id"]: t["title"] for t in result["threats"]}
    rows = []
    for p in process["proposals"]:
        about = p.get("threat") or p.get("target")
        actions = ""
        if p["state"] == "proposed":
            actions = button("keep", p["id"], "Keep") + button("reject", p["id"], "Reject")
            if p["kind"] == "threat":
                actions += button("confirm", p["id"], "Confirm it is there")
        verdict = f"<div class='muted'>{h(p.get('by'))}: {h(p.get('reason'))}</div>" if p.get("by") else ""
        rows.append((f' data-state="{h(p["state"])}"', [
            h(p["id"]), h(p["kind"]), h(p["state"]) + verdict,
            f"<b>{h(p['title'])}</b><div class='muted'>{h(p.get('detail'))}</div>"
            + (f"<div class='muted'>Why: {h(p['rationale'])}</div>" if p.get("rationale") else ""),
            h(titles.get(about) or result["names"].get(about) or about), h(p.get("model") or p.get("author")), actions]))
    kept = "".join(f"<li>{h(model)}: {n['kept']} of {n['proposed']} kept, {n['rejected']} rejected</li>"
                   for model, n in process["models"].items())
    log = "".join(f"<li>{h(c['at'])} {h(c['trigger'])}: {h(c['reason'])} <span class='muted'>({h(c['by'])})</span></li>"
                  for c in process["log"])
    return ("<h3>Sign-offs</h3>" + table(["Gate", "What is signed", "State", "Still in the way", "Action"], gates)
            + f"<h3>Good enough when</h3><ul>{criteria}</ul><h3>Since gate 4</h3>{since}"
            + "<h3>Proposals</h3>" + table(["Id", "Kind", "State", "Proposal", "About", "From", "Decide"], rows)
            + (f"<h3>Kept by model</h3><ul>{kept}</ul>" if kept else "")
            + (f"<h3>What changed</h3><ul>{log}</ul>" if log else ""))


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
.b-Critical{color:#ff5257}.b-High{color:#f18a59}.b-Medium{color:#fbb315}.b-Low{color:#4fd1c5}.b-Info{color:#8fb3cc}
.chip{display:inline-block;border:1px solid var(--line);border-radius:10px;padding:0 8px;margin:2px;font-size:12px}.chip.unknown{border-style:dashed;border-color:#b09cff;color:#c9bbff}
.chip.inferred{border-style:dotted;border-color:#fbb315}.stride{display:inline-block;border:1px solid var(--line);border-radius:4px;padding:0 6px;margin:1px;font-weight:600}
button{background:#0a2036;color:var(--ink);border:1px solid #2a6a99;border-radius:6px;padding:5px 11px;font:inherit;cursor:pointer}
button[aria-pressed=true]{background:#1c5c8c}th button.sort{background:none;border:0;color:inherit;font:inherit;text-transform:inherit;padding:0}
button.act{display:none}
.bar{display:flex;flex-wrap:wrap;gap:8px;margin:8px 0;align-items:center}.paths li{margin-bottom:6px}
"""

TABLE_SCRIPT = """
document.querySelectorAll("[data-filter]").forEach(b => b.addEventListener("click", () => {
  document.querySelectorAll("[data-filter]").forEach(x => x.setAttribute("aria-pressed", x === b));
  document.querySelectorAll("table.threats tbody tr").forEach(r => r.hidden = b.dataset.filter !== "all" && r.dataset.status !== b.dataset.filter);
}));
document.querySelectorAll("[data-team]").forEach(b => b.addEventListener("click", () => {
  document.querySelectorAll("[data-team]").forEach(x => x.setAttribute("aria-pressed", x === b));
  document.querySelectorAll("table.questions tbody tr").forEach(r => r.hidden = b.dataset.team !== "all" && r.dataset.ask !== b.dataset.team);
}));
document.querySelectorAll("button.sort").forEach(b => b.addEventListener("click", () => {
  const th = b.closest("th"), body = th.closest("table").tBodies[0], at = th.cellIndex;
  const up = th.getAttribute("aria-sort") !== "ascending";
  th.parentElement.querySelectorAll("th").forEach(x => x.removeAttribute("aria-sort"));
  th.setAttribute("aria-sort", up ? "ascending" : "descending");
  const key = r => r.cells[at].dataset.sort ?? r.cells[at].textContent.trim();
  [...body.rows].sort((x, y) => (up ? 1 : -1) * key(x).localeCompare(key(y), undefined, { numeric: true })).forEach(r => body.append(r));
}));
"""


def tables(graph, cat, kb, result):
    return {"components": _components(graph, cat, kb), "questions": _questions(result), "threats": _threats(result),
            "paths": _paths(result), "controls": _controls(result), "mitigations": _mitigations(result),
            "scope": _scope(graph, result), "process": _process(result)}


def render(graph, cat, kb, result):
    review, summary = graph.review, result["summary"]
    status, facts = summary["status"], summary["facts"]
    top = summary["headline"]
    tiles = [("Confirmed Critical", top["confirmed_critical"]), ("Possible Critical", top["possible_critical"]),
             ("Answers that settle them", top["settle"]),
             ("Open (shown by the facts)", status["open"]), ("Conditional (needs answers)", status["conditional"]),
             ("Assumed (confirm the drawing)", status["assumed"]), ("Covered by a control", status["mitigated"]),
             ("Facts known", f"{facts['known']} / {facts['total']}"),
             ("Exit criteria met", f"{sum(c['met'] for c in result['process']['criteria'])} / {len(result['process']['criteria'])}")]
    tiles = "".join(f'<div class="tile"><b>{h(v)}</b><span class="muted">{h(k)}</span></div>' for k, v in tiles)
    worst = " ".join(f"{band(b)}: {n}" for b, n in summary["worst_by_band"].items() if n)
    data = json.dumps(map_data(graph, cat, result), ensure_ascii=False).replace("<", "\\u003c")
    here = pathlib.Path(__file__).parent
    script = (here / "holo.js").read_text(encoding="utf-8")
    map_css = (here / "holo.css").read_text(encoding="utf-8")
    part = tables(graph, cat, kb, result)
    sections = [("map", "Asset map", '<div class="holo" id="holo"></div>')] + [(key, title, part[key]) for key, title in (
        ("process", "Process and sign-off"), ("components", "Components"), ("questions", "Questions and missing information"), ("threats", "Threats"),
        ("paths", "Attack paths"), ("controls", "Existing controls"), ("mitigations", "Proposed mitigations"),
        ("scope", "Objectives and limits of the analysis"))]
    used_ai = any(p["source"] == "ai" for p in result["process"]["proposals"]) or any(
        c.get("reason", "").startswith("accepted a draft") for c in result["process"]["log"])
    ai_note = ("A model proposed some of this. A person kept or rejected each proposal, and none of it confirms a risk by itself."
               if used_ai else "No AI ran in this analysis. The architecture comes from review.json.")
    nav = "".join(f'<a href="#{i}">{h(t)}</a>' for i, t, _ in sections)
    body = "".join(f'<section id="{i}"><h2>{h(t)}</h2>{content}</section>' for i, t, content in sections)
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'">
<title>{h(review['review']['name'])}</title><style>{CSS}{map_css}</style></head><body><main>
<h1>{h(review['review']['name'])}</h1>
<p>{h(review['objectives']['business_purpose'])}</p>
<div class="tiles">{tiles}</div>
<p class="muted">Worst case of the threats still live: {worst}. Confirmed means the known facts prove it; "could be" is what
the missing facts still allow.</p>
<nav>{nav}</nav>
{body}
<h2>How far to trust this</h2>
<ul class="muted">
<li>The STRIDE rules, their severities, the control mapping and the risk weights are draft judgement. Nobody has calibrated them.</li>
<li>{ai_note}</li>
<li>Privacy threats (LINDDUN) and vendor controls outside AWS and Kubernetes are not covered.</li>
</ul>
</main><script>{script}
window.holo = holoMap(document.getElementById("holo"), {data});
{TABLE_SCRIPT}
</script></body></html>
"""
