"""STRIDE rules applied to the graph, the follow-up questions, and the risk of each threat."""
from itertools import product

from .graph import LEVELS, NEEDS, STRENGTH, behind, excluded, trusted, value_of
from .kb import risk

BANDS = risk.BANDS
# likelihood left when a control is in place and confirmed (framework rules, not part of risk.py)
CLOSED, WEAKER = 0.5, 1
EXPOSURE_WORDS = {"internet": "reachable from the internet", "partner": "reachable indirectly or by a partner",
                  "internal": "needs access inside", "isolated": "isolated"}


def short_label(definition, value):
    """The words for a value, without the explanation: 'Shared secret' rather than shared_secret."""
    if value is None:
        return None
    if isinstance(value, list):
        return ", ".join(short_label(definition, v) for v in value)
    return definition.get("labels", {}).get(value, value).split(":")[0].split(" (")[0]


def band_of(total):
    """The same cut-offs as risk.py."""
    return BANDS[4 if total >= 10 else 3 if total >= 6 else 2 if total >= 3 else 1 if total >= 1 else 0]


def objects(graph):
    """Everything that can carry properties, with what the rules need to know about it."""
    multi_tenant = bool(graph.objectives.get("multi_tenant"))
    exposure = {i: graph.exposure(i) for i in graph.elements}
    widest = lambda ids: max((exposure[i] for i in ids), key=["internal", "partner", "internet"].index, default="internal")

    def vias(element):
        calls = [c for c in graph.calls.values() if c["target"] == element or element in c["via"]]
        return sorted({element} | {v for c in calls for v in c["via"]})

    for i, e in graph.elements.items():
        if e.get("in_scope", True) is False:
            continue
        types = graph.types(i)
        authn, authn_keys = graph.authn(i)
        yield {"id": i, "on": "element", "kind": e["class"], "class": e["class"], "types": types, "source": e,
               "exposure": exposure[i], "receives_data": graph.receives_data(i), "consumes": graph.consumes(i),
               "human": e["class"] == "actor", "multi_tenant": multi_tenant, "assets": graph.assets_of(i),
               "authn": authn, "authn_keys": authn_keys, "elements": [i], "names": {"name": e["name"]},
               "via": vias(i), "services": [e.get("service")], "k8s": "container_platform" in types}
    for i, b in graph.boundaries.items():
        members = graph.members(i)
        yield {"id": i, "on": "boundary", "kind": f"boundary:{b['type']}", "type": b["type"], "source": b,
               "exposure": widest(members), "has": {graph.elements[m]["class"] for m in members},
               "assets": set().union(*[graph.assets_of(m) for m in members]), "authn": "single", "authn_keys": [],
               "elements": members, "names": {"name": b["name"]}, "via": [], "services": [b.get("service")],
               "k8s": b["type"] in ("cluster", "namespace")}
    for s in graph.segments():
        source, target = graph.elements[s["source"]], graph.elements[s["target"]]
        yield {"id": s["id"], "fact_id": s["fact_id"], "on": "hop", "kind": "flow", "segment": s,
               "exposure": graph.zone(s["source"]), "assets": s["data"], "authn": "single", "authn_keys": [],
               "elements": [s["source"], *s["via"], s["target"]], "via": s["via"],
               "names": {"source": source["name"], "target": target["name"]},
               "services": [target.get("service"), source.get("service")], "k8s": False}
    for i, c in graph.calls.items():
        origin, target = graph.elements[c["origin"]], graph.elements[c["target"]]
        auth = graph.call_fact(i, "authentication")
        known = value_of(auth)
        if known != "none" and not trusted(auth):
            known = None
        external = graph.external(c["origin"])
        yield {"id": i, "on": "call", "kind": "call", "origin": "external" if external else "internal",
               "source": c, "exposure": graph.zone(c["origin"]) if external else behind(exposure[c["origin"]]),
               "assets": graph.assets_of(c["target"]) | c["data"],
               "authn": "unknown" if known is None else STRENGTH[known],
               "authn_keys": [f"{i}.authentication"] if known is None else [],
               "elements": [c["origin"], *c["via"], c["target"]], "via": c["via"],
               "names": {"origin": graph.caller_name(c["origin"]), "target": target["name"]},
               "services": [target.get("service")], "k8s": False}


def fact_of(graph, obj, name):
    if obj["on"] == "call":
        return graph.call_fact(obj["id"], name)
    if obj["on"] == "hop":
        return graph.segment_fact(obj["segment"], name)
    return obj["source"].get("facts", {}).get(name)


def key_of(obj, name):
    """The answer id of a property: connections answer on their first hop."""
    return f"{obj.get('fact_id', obj['id'])}.{name}"


def properties(cat, obj, graph):
    """The property definitions that apply to this object."""
    out = {}
    for name, definition in cat["properties"].get(obj["kind"], {}).items():
        when = definition.get("when", {})
        if "component_types" in when and not obj.get("types", set()) & set(when["component_types"]):
            continue
        if any(when.get(flag) and not obj.get(flag) for flag in ("receives_data", "consumes", "human", "multi_tenant")):
            continue
        if when.get("exposed") and obj["exposure"] == "internal":
            continue
        if "has_members" in when and not obj.get("has", set()) & set(when["has_members"]):
            continue
        if "fact_in" in when:
            other, values = when["fact_in"]
            if value_of(fact_of(graph, obj, other)) not in values:
                continue
        out[name] = definition
    return out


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
    return all(obj.get(flag) for flag in ("receives_data", "consumes") if where.get(flag))


def _score(rule, value, factors, business_critical):
    """risk.py, plus: a confirmed control lowers likelihood, a partial one lowers it a step."""
    f = dict(factors)
    if rule["property"] == "authentication" and value is not None:
        f["authn"] = STRENGTH[value]
    if rule.get("caller") == "authenticated" and f["authn"] == "strong":
        f["authn"] = "single"  # who abuses permissions is already signed in, however strongly
    closed = value in rule["ok"]
    if not closed:
        f.update(rule.get("context_by_value", {}).get(value, {}))
    base = risk.score(rule["severity"], {k: {"value": v, "source": "derived", "evidence": "graph"} for k, v in f.items()})
    likelihood, impact = base["likelihood"], base["impact"]
    if business_critical:
        impact = min(4, impact + 1)
    if f["compensating"] == "partial" and not closed:
        likelihood = max(min(likelihood, 1), likelihood - 1)
    if closed:
        likelihood = min(likelihood, WEAKER if value in rule.get("weaker", []) else CLOSED)
    total = likelihood * impact
    band = band_of(total)
    if not closed:
        if f["compensating"] != "effective" and any(r.startswith(("R1", "R2")) for r in base["rules"]):
            band = "Critical"
        if f["exposure"] == "isolated" and BANDS.index(band) > 2:
            band = "Medium"
        if f["compensating"] == "effective" and BANDS.index(band) > 1:
            band = BANDS[BANDS.index(band) - 1]
    return {"band": band, "score": total, "likelihood": likelihood, "impact": impact, "exposure": f["exposure"],
            "rules": [] if closed else base["rules"]}


def _rank(result):
    return BANDS.index(result["band"]), result["score"]


def _weight(results):
    """How much a fact matters: a swing that reaches Critical counts for more than the same swing lower down."""
    bands = [BANDS.index(r["band"]) for r in results]
    return 2 ** max(bands) - 2 ** min(bands)


def assess(score, values, variables, base):
    """Worst case (the headline), range, the facts behind the worst case, and what each fact changes."""
    names = list(variables)
    cases = []
    for value in values:
        for combo in product(*[variables[n][1] for n in names]):
            factors = {**base, **dict(zip(names, combo))}
            cases.append((score(value, factors), value, factors))
    head, worst, factors = max(cases, key=lambda c: _rank(c[0]))
    bands = [BANDS.index(c[0]["band"]) for c in cases]
    spread = {}
    for factor, (keys, options) in variables.items():
        seen = [score(worst, {**factors, factor: o}) for o in options]
        for key in keys:
            spread[key] = max(spread.get(key, 0), _weight(seen))
    return head, worst, factors, (BANDS[min(bands)], BANDS[max(bands)]), spread


def _compensation(rule, obj, graph, cat, by_id):
    """(state for the score, controls found, unknown fact keys, the strength an answer could give)."""
    found, unknown, states, possible = [], [], [], []
    for item in rule.get("compensating", []):
        if item["on"] == "logs_to":
            for r in graph.review["relations"]:
                if r["type"] == "logs_to" and r["source"] == obj["id"]:
                    states.append(item["strength"])
                    found.append({"label": item["label"], "on": r["source"], "property": "design",
                                  "value": graph.elements[r["target"]]["name"], "strength": item["strength"], "fact": None})
            continue
        holders = {"self": [obj["id"]], "target": [obj["elements"][-1]], "via": obj.get("via", [])}[item["on"]]
        for element in holders:
            other = by_id.get(element)
            if not other:
                continue
            if "component_type" in item:  # the element being there is the control
                if item["component_type"] in other["types"]:
                    states.append(item["strength"])
                    found.append({"label": item["label"], "on": element, "property": "design",
                                  "value": other["source"]["name"], "strength": item["strength"], "fact": None})
                continue
            if item["property"] not in properties(cat, other, graph):
                continue
            fact = fact_of(graph, other, item["property"])
            if value_of(fact) is None or not trusted(fact):
                unknown.append(f"{element}.{item['property']}")
                possible.append(item["strength"])
            elif value_of(fact) in item["ok"]:
                states.append(item["strength"])
                found.append({"label": item["label"], "on": element, "property": item["property"],
                              "value": value_of(fact), "strength": item["strength"], "fact": fact})
    for state in ("effective", "partial"):
        if state in states:
            return state, found, [], None
    if unknown:
        return "unknown", found, unknown, "effective" if "effective" in possible else "partial"
    return "none", found, [], None


def _why(head, level, mode):
    stake = ""
    if level != "unknown":
        stake = f" (availability need {NEEDS[LEVELS.index(level)]})" if mode == "availability" else f" ({level} data)"
    return (f"likelihood {head['likelihood']:g} of 4 ({EXPOSURE_WORDS[head['exposure']]}), "
            f"impact {head['impact']} of 4{stake}")


def threats(graph, cat, kb):
    every = list(objects(graph))
    by_id = {o["id"]: o for o in every if o["on"] == "element"}
    decisions = {d["threat"]: d for d in graph.review.get("decisions", [])}
    actors = set(graph.objectives.get("threat_actors", []))
    critical = graph.objectives.get("criticality") == "critical"
    out = []
    for rule in cat["rules"]:
        for obj in every:
            if not _matches(rule, obj) or rule["property"] not in properties(cat, obj, graph):
                continue
            prop = rule["property"]
            fact = fact_of(graph, obj, prop)
            if excluded(fact):
                continue
            value = value_of(fact)
            allowed = cat["properties"][obj["kind"]][prop]["values"]

            # where the attacker starts
            exposure = behind(obj["exposure"]) if rule.get("foothold") else obj["exposure"]
            base = {"exposure": exposure, "authn": "single" if rule.get("foothold") else obj["authn"],
                    "privilege": "unknown", "blast_radius": "unknown", **rule.get("context", {})}
            if "insider" in actors and base["exposure"] == "internal":
                base["exposure"] = "partner"
            if "supplier" in actors and rule.get("grants") == "supply":
                base["exposure"] = "internet"

            # what is at stake
            variables, level = {}, "unknown"
            mode = rule.get("data", "confidentiality")
            if mode != "none":
                level, open_facts, low = graph.data_level(obj["assets"], need=mode == "availability")
                if level == "unknown" and open_facts:
                    variables["data"] = (open_facts, LEVELS[low:])
            base["data"] = level
            if base["authn"] == "unknown" and prop != "authentication" and "authn" not in rule.get("context", {}):
                variables["authn"] = (obj["authn_keys"], ["none", "single", "strong"])
            state, compensating, comp_keys, strength = _compensation(rule, obj, graph, cat, by_id)
            base["compensating"] = state
            if state == "unknown":
                variables["compensating"] = (comp_keys, ["none", strength])

            sure = value is not None and trusted(fact)
            if value is None:
                status, values = "conditional", allowed
            elif value in rule["ok"]:
                status, values = ("mitigated", [value]) if sure else ("assumed", allowed)
            else:
                status, values = "open", [value]
            score = lambda v, f: _score(rule, v, f, critical)
            head, worst, factors, band_range, spread = assess(score, values, variables, base)
            if status == "assumed":  # the range runs from "the drawing is right" to the worst answer
                proven = score(value, factors)["band"]
                band_range = (min(band_range[0], proven, key=BANDS.index), band_range[1])
            prop_key = key_of(obj, prop)
            if not sure:
                spread[prop_key] = _weight([score(v, factors) for v in allowed])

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
                "elements": obj["elements"], "status": status, "property": prop, "key": prop_key, "value": value,
                "value_label": short_label(cat["properties"][obj["kind"]][prop], value),
                "fact": fact, "inferred": value is not None and not sure,
                "severity": rule["severity"], "band": head["band"], "score": head["score"], "range": band_range,
                "why": _why(head, factors["data"], mode), "rules_fired": head["rules"], "spread": spread,
                "needs": sorted(spread), "grants": rule.get("grants"), "control": rule["control"],
                "compensating": compensating, "mitigation": rule["mitigation"].format(**obj["names"]),
                "recommend": rule["recommend"], "effort": rule["effort"],
                "after": score(rule["recommend"], factors)["band"],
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


def _question(key, kind, obj, prop, text, why, ask, values=None, **extra):
    return {"id": key, "type": kind, "object": obj, "property": prop, "text": text, "why": why, "ask": ask,
            "values": values, "priority": 0, "threats": [], "best": None, "worst": None, "waiting": None,
            "similar": [], **extra}


def _design_questions(graph):
    """Gaps in the drawing or the objectives; answered with a note, or by changing the graph."""
    out = []

    def add(key, text, why, ask):
        out.append(_question(f"design:{key}", "design", None, None, text, why, ask))

    elements = graph.elements.values()
    objectives = graph.objectives
    has = lambda kind: any(kind in e.get("component_types", []) for e in elements)
    workloads = [e for e in elements if e["class"] == "compute"]
    people = [e["name"] for e in elements if e["class"] == "actor"]
    if people and not has("identity"):
        add("identity-provider", f"No identity provider is shown. How are these users authenticated: {', '.join(people)}?",
            "Spoofing and authorisation threats depend on it.", "development team")
    if workloads and not has("secrets_keys"):
        add("secrets-store", "No secrets store or key management is shown. Where are passwords and keys kept?",
            "Stolen credentials bypass the network design.", "platform team")
    if workloads and not has("ci_cd"):
        add("delivery", "No build or deployment pipeline is shown. Who can change what runs in production, and how?",
            "The pipeline can change everything it deploys.", "platform team")
    if any(graph.zone(e["id"]) == "internet" for e in elements) and not has("dns"):
        add("dns-tls", "No DNS or certificate management is shown. Who controls the public names and certificates?",
            "Control of the name or certificate is control of the traffic.", "platform team")
    if not any(r["type"] == "manages" for r in graph.review["relations"]):
        add("admin-path", "No administrator access is shown. Who administers this, from where, and with what authentication?",
            "Management paths are often the easiest way in.", "platform team")
    with_identity = {r["source"] for r in graph.review["relations"] if r["type"] == "authenticates_as"}
    anonymous = [e["name"] for e in workloads if e["id"] not in with_identity]
    if anonymous:
        add("workload-identity", f"No workload identity is shown for {', '.join(anonymous)}. Which identity does each one use?",
            "It decides what an attacker gets after compromising a workload.", "platform team")
    targets = {f["target"] for f in graph.flows.values()}
    uncalled = [e["name"] for i, e in graph.elements.items()
                if i not in targets and (i in graph.entries or not graph.external(i) and e["class"] in ("compute", "data_store", "integration"))]
    if uncalled:
        add("callers", f"Nothing is drawn calling {', '.join(uncalled)}. Is that right? Who can reach them?",
            "A caller missing from the drawing is missing from the analysis.", "development team")
    cards = [a["name"] for a in graph.assets.values() if "payment_card" in (value_of(a.get("facts", {}).get("categories")) or [])]
    if cards and not any("PCI" in c.upper() for c in objectives.get("compliance", [])):
        add("pci-scope", f"{', '.join(cards)} includes card data. Is this system in PCI DSS scope?",
            "It brings mandatory controls.", "business owner")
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
        outside = any(graph.zone(c["origin"]) == "internet" for c in graph.calls.values() if c["target"] == i)
        if value_of(e.get("facts", {}).get("public_access")) == "no" and outside:
            add(f"conflict:{i}", f"{e['name']} is declared not public, but a flow reaches it from outside. Which is right?",
                "The declared setting and the drawing disagree.", "platform team")
    return out


def questions(graph, cat, found):
    """(open questions, design questions already resolved)."""
    out = {}
    targets = [(o, properties(cat, o, graph)) for o in objects(graph)]
    targets += [({"id": a["id"], "on": "asset", "kind": "data_asset", "source": a, "names": {"name": a["name"]}},
                 cat["properties"]["data_asset"]) for a in graph.assets.values()]
    for obj, definitions in targets:
        for name, d in definitions.items():
            fact = fact_of(graph, obj, name)
            status = (fact or {}).get("status")
            key = key_of(obj, name)
            if excluded(fact) or key in out:
                continue
            text = d["question"].format(**obj["names"])
            why = d["why"].format(**obj["names"])
            if value_of(fact) is None:
                waiting = None
                if status == "unknown" and fact.get("source") == "user":
                    waiting = (fact.get("evidence") or {}).get("note") or "asked"
                out[key] = _question(key, "missing", obj["id"], name, text, why, d["ask"], d["values"], waiting=waiting,
                                     group=f"{obj['kind']}:{obj.get('origin', '')}")
            elif not trusted(fact):
                value = ", ".join(fact["value"]) if isinstance(fact["value"], list) else fact["value"]
                label = short_label(d, fact["value"])
                out[key] = _question(key, "confirm", obj["id"], name,
                                     f"{text} The document suggests: {label}. Is that right?", why, d["ask"], d["values"])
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
    for name, d in cat["properties"]["objectives"].items():
        if name not in graph.objectives:  # PASTA stage 1 comes first
            key = f"objectives.{name}"
            out[key] = _question(key, "missing", "objectives", name, d["question"], d["why"], d["ask"], d["values"], group=key)
            out[key]["priority"] = 10 ** 6
    ranked = sorted(out.values(), key=lambda q: (bool(q["waiting"]), -q["priority"], -BANDS.index(q["worst"] or "Info"),
                                                 -len(q["threats"]), q["id"]))
    for q in ranked:  # the same question about another object can be answered in one go
        if q["type"] == "missing" and q["object"] not in graph.assets:
            q["similar"] = [o["id"] for o in ranked
                            if o is not q and o["type"] == "missing" and o["property"] == q["property"]
                            and o.get("group") == q.get("group")]  # same kind of object, same kind of caller
    notes = {(r["question"], r.get("text")): r["note"] for r in graph.review.get("resolved", [])}
    design = _design_questions(graph)
    note = lambda q: notes.get((q["id"], q["text"]), notes.get((q["id"], None)))
    resolved = [{**q, "note": note(q)} for q in design if note(q)]
    return [q for q in design if not note(q)] + ranked, resolved
