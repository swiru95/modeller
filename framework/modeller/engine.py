"""STRIDE rules applied to the graph, the follow-up questions, and the risk of each threat."""
from itertools import product

from .graph import LEVELS, STRENGTH, value_of
from .kb import risk

BANDS = risk.BANDS


def objects(graph):
    """Everything that can carry properties, with what the rules need to know about it."""
    for i, e in graph.elements.items():
        if e.get("in_scope", True) is False:
            continue
        types = set(e.get("component_types", []))
        authn, authn_keys = graph.authn(i)
        yield {"id": i, "on": "element", "kind": e["class"], "class": e["class"], "types": types, "source": e,
               "exposure": graph.exposure(i), "receives_data": graph.receives_data(i), "assets": graph.assets_of(i),
               "authn": authn, "authn_keys": authn_keys, "elements": [i], "names": {"name": e["name"]},
               "via": sorted({v for c in graph.calls.values() if c["target"] == i or i in c["via"] for v in c["via"]} | {i}),
               "services": [e.get("service")], "k8s": "container_platform" in types}
    for i, b in graph.boundaries.items():
        members = graph.members(i)
        yield {"id": i, "on": "boundary", "kind": f"boundary:{b['type']}", "type": b["type"], "source": b,
               "exposure": "internal", "assets": set().union(*[graph.assets_of(m) for m in members]),
               "authn": "single", "authn_keys": [], "elements": members, "names": {"name": b["name"]},
               "services": [b.get("service")], "k8s": b["type"] in ("cluster", "namespace")}
    for i, f in graph.flows.items():
        if f.get("type", "request") != "request":
            continue
        ends = [graph.elements[f["source"]], graph.elements[f["target"]]]
        yield {"id": i, "on": "hop", "kind": "flow", "source": f, "exposure": graph.zone(f["source"]),
               "assets": set(f.get("data", [])), "authn": "single", "authn_keys": [],
               "elements": [f["source"], f["target"]], "names": {"source": ends[0]["name"], "target": ends[1]["name"]},
               "services": [ends[1].get("service"), ends[0].get("service")], "k8s": False}
    for i, c in graph.calls.items():
        origin, target = graph.elements[c["origin"]], graph.elements[c["target"]]
        authn, authn_keys = "unknown", [f"{i}.authentication"]
        known = value_of(graph.call_fact(i, "authentication"))
        if known is not None:
            authn, authn_keys = STRENGTH[known], []
        external = graph.external(c["origin"])
        yield {"id": i, "on": "call", "kind": "call", "origin": "external" if external else "internal", "source": c,
               "exposure": graph.zone(c["origin"]), "assets": graph.assets_of(c["target"]) | c["data"],
               "authn": authn, "authn_keys": authn_keys, "elements": [c["origin"], *c["via"], c["target"]],
               "names": {"origin": origin["name"], "target": target["name"]}, "via": c["via"],
               "services": [target.get("service")], "k8s": False}


def properties(cat, obj):
    """The property definitions that apply to this object."""
    out = {}
    for name, definition in cat["properties"].get(obj["kind"], {}).items():
        when = definition.get("when", {})
        if "component_types" in when and not obj.get("types", set()) & set(when["component_types"]):
            continue
        if when.get("receives_data") and not obj.get("receives_data"):
            continue
        if when.get("exposed") and obj["exposure"] == "internal":
            continue
        out[name] = definition
    return out


def fact_of(graph, obj, name):
    if obj["on"] == "call":
        return graph.call_fact(obj["id"], name)
    return obj["source"].get("facts", {}).get(name)


def _matches(rule, obj):
    if obj["on"] != rule["on"]:
        return False
    where = rule.get("where", {})
    if "class" in where and obj["class"] not in where["class"]:
        return False
    if "type" in where and obj["type"] not in where["type"]:
        return False
    if "origin" in where and obj["origin"] != where["origin"]:
        return False
    if "component_types" in where and not obj["types"] & set(where["component_types"]):
        return False
    if where.get("exposed") and obj["exposure"] == "internal":
        return False
    return not where.get("receives_data") or obj["receives_data"]


def _score(rule, value, factors):
    f = dict(factors)
    if rule["property"] == "authentication" and value is not None:
        f["authn"] = STRENGTH[value]
    if value not in rule["ok"]:
        f.update(rule.get("context_by_value", {}).get(value, {}))
    result = risk.score(rule["severity"], {k: {"value": v, "source": "derived", "evidence": "graph"} for k, v in f.items()})
    if value in rule["ok"]:  # framework rule, not part of risk.py: a control in place caps the risk at Low
        score = min(result["score"], 2)
        result = {**result, "score": score, "band": "Low" if score else "Info", "rules": []}
    return result


def _band(result):
    return BANDS.index(result["band"])


def _weight(bands):
    """How much a fact matters: a swing that reaches Critical counts for more than the same swing lower down."""
    return 2 ** max(bands) - 2 ** min(bands)


def assess(rule, value, base, variables, allowed, prop_key):
    """Score one threat: the headline (worst case for what is unknown), the range, and what each fact changes."""
    values = [value] if value is not None else allowed
    worst = max(values, key=lambda v: (_band(_score(rule, v, base)), _score(rule, v, base)["score"]))
    head = _score(rule, worst, base)
    names = list(variables)
    bands = [_band(_score(rule, v, {**base, **dict(zip(names, combo))}))
             for v in values for combo in product(*[variables[n][1] for n in names])]
    spread = {}
    if value is None:
        seen = [_band(_score(rule, v, base)) for v in allowed]
        spread[prop_key] = _weight(seen)
    for factor, (keys, options) in variables.items():
        seen = [_band(_score(rule, worst, {**base, factor: o})) for o in options]
        for key in keys:
            spread[key] = max(spread.get(key, 0), _weight(seen))
    return worst, head, (BANDS[min(bands)], BANDS[max(bands)]), spread


def _compensation(rule, obj, graph, cat, by_id):
    """(state for the score, controls found, unknown fact keys)."""
    found, unknown, states = [], [], []
    for item in rule.get("compensating", []):
        for element in obj.get("via", []):
            other = by_id.get(element)
            if not other or item["property"] not in properties(cat, other):
                continue
            fact = fact_of(graph, other, item["property"])
            value = value_of(fact)
            if value is None:
                unknown.append(f"{element}.{item['property']}")
                states.append("unknown")
            elif value in item["ok"]:
                found.append({"label": item["label"], "on": element, "property": item["property"], "value": value,
                              "strength": item["strength"], "fact": fact})
                states.append(item["strength"])
    for state in ("effective", "partial", "unknown"):
        if state in states:
            return state, found, unknown
    return "none", found, unknown


def threats(graph, cat, kb):
    every = list(objects(graph))
    by_id = {o["id"]: o for o in every if o["on"] == "element"}
    decisions = {d["threat"]: d for d in graph.review.get("decisions", [])}
    out = []
    for rule in cat["rules"]:
        for obj in every:
            if not _matches(rule, obj) or rule["property"] not in properties(cat, obj):
                continue
            prop = rule["property"]
            fact = fact_of(graph, obj, prop)
            if (fact or {}).get("status") == "not_applicable":
                continue
            value = value_of(fact)
            allowed = cat["properties"][obj["kind"]][prop]["values"]
            level, unclassified, floor = graph.data_level(obj["assets"])
            state, compensating, comp_keys = _compensation(rule, obj, graph, cat, by_id)
            fixed = rule.get("context", {})
            if not rule.get("data_sensitive", True):  # availability and logging gaps: impact is the rule's severity
                level = "unknown"
                unclassified = []
            base = {"exposure": obj["exposure"], "authn": obj["authn"], "data": level, "privilege": "unknown",
                    "blast_radius": "unknown", "compensating": state, **fixed}
            variables = {}
            if level == "unknown" and unclassified:
                variables["data"] = ([f"{a}.classification" for a in unclassified], LEVELS[floor:])
            if base["authn"] == "unknown" and "authn" not in fixed and prop != "authentication":
                variables["authn"] = (obj["authn_keys"], ["none", "single", "strong"])
            if state == "unknown" and any(c["strength"] == "effective" for c in rule.get("compensating", [])):
                variables["compensating"] = (comp_keys, ["none", "effective"])
            prop_key = f"{obj['id']}.{prop}"
            worst, head, band_range, spread = assess(rule, value, base, variables, allowed, prop_key)
            status = "mitigated" if value in rule["ok"] else "conditional" if value is None else "open"
            inferred = (fact or {}).get("status") == "inferred" and not fact.get("confirmed_by_user")
            if inferred and value is not None:
                seen = [_band(_score(rule, v, base)) for v in allowed]
                spread[prop_key] = _weight(seen)
            identifier = f"{rule['id']}:{obj['id']}"
            decision = decisions.get(identifier)
            if decision and decision["decision"] == "dismissed":
                status = "dismissed"
            checks = []
            for key in [*obj["services"], "kubernetes" if obj["k8s"] else None]:
                for ref in rule.get("checks", {}).get(key, []):
                    record = kb.check(key, ref)
                    if record and record not in checks:
                        checks.append(record)
            threat = {
                "id": identifier, "rule": rule["id"], "stride": list(rule["stride"]),
                "title": rule["title"].format(**obj["names"]), "on": obj["id"], "kind": obj["on"],
                "elements": obj["elements"], "status": status, "property": prop, "value": value,
                "fact": fact, "inferred": inferred, "severity": rule["severity"], "band": head["band"],
                "score": head["score"], "range": band_range, "rules_fired": head["rules"], "spread": spread,
                "needs": sorted(k for k in spread if k != prop_key or value is None),
                "control": rule["control"], "compensating": compensating,
                "mitigation": rule["mitigation"].format(**obj["names"]), "recommend": rule["recommend"],
                "effort": rule["effort"],
                "after": _score(rule, rule["recommend"], base)["band"],
                "refs": [kb.threats[r] for r in rule["refs"] if r in kb.threats],
                "checks": checks,
                "related": kb.related(rule["refs"], obj["services"][0], {c["ref"] for c in checks}),
            }
            if decision:
                threat["decision"] = decision
            out.append(threat)
    out.sort(key=lambda t: (t["status"] in ("mitigated", "dismissed"), -BANDS.index(t["range"][1]),
                            t["status"] != "open", -t["score"], t["id"]))
    return out


def _question(key, kind, obj, prop, text, why, ask, values=None):
    return {"id": key, "type": kind, "object": obj, "property": prop, "text": text, "why": why, "ask": ask,
            "values": values, "priority": 0, "threats": [], "best": None, "worst": None}


def _design_questions(graph):
    """Gaps in the drawing itself; answering them means changing the graph."""
    out = []

    def add(key, text, why, ask):
        out.append(_question(f"design:{key}", "design", None, None, text, why, ask))

    elements = graph.elements.values()
    types = lambda e: set(e.get("component_types", []))
    workloads = [e for e in elements if e["class"] == "compute"]
    people = [e["name"] for e in elements if e["class"] == "actor"]
    if people and not any("identity" in types(e) for e in elements):
        add("identity-provider", f"No identity provider is shown. How are these users authenticated: {', '.join(people)}?",
            "Spoofing and authorisation threats depend on it.", "development team")
    if workloads and not any("secrets_keys" in types(e) for e in elements):
        add("secrets-store", "No secrets store is shown. Where do workloads keep database passwords and keys?",
            "Stolen credentials bypass the network design.", "platform team")
    if not any(r["type"] == "manages" for r in graph.review["relations"]):
        add("admin-path", "No administrator access is shown. Who administers this, from where, and with what authentication?",
            "Management paths are often the easiest way in.", "platform team")
    with_identity = {r["source"] for r in graph.review["relations"] if r["type"] == "authenticates_as"}
    anonymous = [e["name"] for e in workloads if e["id"] not in with_identity]
    if anonymous:
        add("workload-identity", f"No workload identity is shown for {', '.join(anonymous)}. Which identity does each one use?",
            "It decides what an attacker gets after compromising a workload.", "platform team")
    for c in graph.calls.values():
        target = graph.elements[c["target"]]
        if target["class"] == "integration" and c["to_target"] and c["to_origin"]:
            worker = graph.elements[c["origin"]]["name"]
            callers = [graph.elements[o["origin"]]["name"] for o in graph.calls.values()
                       if o["target"] == c["origin"] and not graph.external(o["origin"])]
            also = f" {', '.join(callers)} also calls {worker} directly." if callers else ""
            add(f"queue:{c['id']}", f"{worker} both sends to and reads from {target['name']}.{also} "
                "Which workload produces messages and which consumes them?",
                "The producer and consumer set the trust direction and the permissions needed.", "development team")
    for i, e in graph.elements.items():
        if e["class"] in ("data_store", "integration") and not graph.assets_of(i):
            add(f"data:{i}", f"What data does {e['name']} hold?", "Impact cannot be judged without it.", "business owner")
    for f in graph.flows.values():
        if f.get("assumption"):
            add(f"assumption:{f['id']}", f"Please confirm: {f['assumption']}",
                "The threats were worked out on this assumption.", "development team")
    for i, e in graph.elements.items():
        if value_of(e.get("facts", {}).get("public_access")) == "no" and graph.exposure(i) != "internal":
            add(f"conflict:{i}", f"{e['name']} is declared not public, but a flow reaches it from outside. Which is right?",
                "The declared setting and the drawing disagree.", "platform team")
    return out


def questions(graph, cat, found):
    out = {}
    targets = [(o, properties(cat, o)) for o in objects(graph)]
    targets += [({"id": a["id"], "on": "asset", "kind": "data_asset", "source": a, "names": {"name": a["name"]}},
                 cat["properties"]["data_asset"]) for a in graph.assets.values()]
    for obj, definitions in targets:
        for name, d in definitions.items():
            fact = fact_of(graph, obj, name)
            if (fact or {}).get("status") == "not_applicable":
                continue
            key = f"{obj['id']}.{name}"
            text = d["question"].format(**obj["names"])
            if value_of(fact) is None:
                out[key] = _question(key, "missing", obj["id"], name, text, d["why"].format(**obj["names"]), d["ask"], d["values"])
            elif fact.get("status") == "inferred" and not fact.get("confirmed_by_user"):
                out[key] = _question(key, "confirm", obj["id"], name,
                                     f"{text} I assumed \"{fact['value']}\" from the document.",
                                     d["why"].format(**obj["names"]), d["ask"], d["values"])
    for t in found:
        if t["status"] == "dismissed":
            continue
        for key, spread in t["spread"].items():
            q = out.get(key)
            if not q:
                continue
            q["priority"] += spread
            q["threats"].append(t["id"])
            if q["worst"] is None or BANDS.index(t["range"][1]) > BANDS.index(q["worst"]):
                q["worst"] = t["range"][1]
            if q["best"] is None or BANDS.index(t["range"][0]) < BANDS.index(q["best"]):
                q["best"] = t["range"][0]
    ranked = sorted(out.values(), key=lambda q: (-q["priority"], -BANDS.index(q["worst"] or "Info"), -len(q["threats"]), q["id"]))
    return _design_questions(graph) + ranked
