"""Existing controls, proposed mitigations, attack paths, and the assembled results."""
from .engine import BANDS, objects, properties, questions, threats
from .graph import Graph, value_of
from .model import check_references, check_schema

EFFORT = {"low": 0, "medium": 1, "high": 2}
MAX_HOPS = 6


def controls(graph, found):
    """What is already in place: facts that satisfy a rule, and protections drawn in the design."""
    out = {}

    def add(key, control, on, kind, fact, value, covers):
        item = out.setdefault(key, {"id": key, "control": control, "on": on, "type": kind, "value": value,
                                    "evidence": (fact or {}).get("evidence"), "source": (fact or {}).get("source"),
                                    "confirmed": bool((fact or {}).get("confirmed_by_user") or (fact or {}).get("source") == "user"),
                                    "inferred": (fact or {}).get("status") == "inferred", "covers": []})
        item["covers"] += [c for c in covers if c not in item["covers"]]

    for t in found:
        if t["status"] == "mitigated":
            add(f"{t['on']}.{t['property']}", t["control"], t["on"], "primary", t["fact"], t["value"], [t["id"]])
        for c in t["compensating"]:
            add(f"{c['on']}.{c['property']}", c["label"], c["on"], "compensating", c["fact"], c["value"], [t["id"]])
    for r in graph.review["relations"]:
        if r["type"] in ("protected_by", "logs_to"):
            other = graph.elements[r["target"]]["name"]
            label = r.get("control") or (f"Protected by {other}" if r["type"] == "protected_by" else f"Sends logs to {other}")
            add(f"{r['source']}.{r['type']}.{r['target']}", label, r["source"], "declared",
                {"evidence": r.get("evidence"), "source": "document"}, other, [])
    return list(out.values())


def mitigations(found):
    out = {}
    for t in found:
        if t["status"] not in ("open", "conditional"):
            continue
        key = f"{t['on']}.{t['property']}"
        m = out.setdefault(key, {"id": f"M:{key}", "title": t["mitigation"], "on": t["on"], "property": t["property"],
                                 "set": t["recommend"], "effort": t["effort"], "action": "confirm or implement",
                                 "closes": [], "before": "Info", "after": "Info", "checks": [], "related": []})
        m["closes"].append(t["id"])
        if t["status"] == "open":
            m["action"] = "implement"
        m["before"] = max(m["before"], t["range"][1], key=BANDS.index)
        m["after"] = max(m["after"], t["after"], key=BANDS.index)
        for field in ("checks", "related"):
            m[field] += [c for c in t[field] if c["ref"] not in {x["ref"] for x in m[field]}]
    return sorted(out.values(), key=lambda m: (-BANDS.index(m["before"]), m["action"] != "implement",
                                                -(BANDS.index(m["before"]) - BANDS.index(m["after"])),
                                                -len(m["closes"]), EFFORT[m["effort"]], m["id"]))


def attack_paths(graph, found):
    """Ways from outside to data. A path is only as easy as its hardest step."""
    edges = {}
    for c in graph.calls.values():
        if graph.elements[c["target"]]["class"] == "security_service":
            continue
        edges.setdefault(c["origin"], {}).setdefault(c["target"], set()).add(c["id"])
        if c["to_origin"]:  # the caller reads from the target, so poisoned data reaches the caller
            edges.setdefault(c["target"], {}).setdefault(c["origin"], set()).add(c["id"])

    live = [t for t in found if t["status"] in ("open", "conditional") and set(t["stride"]) & set("STE")]

    def step(source, target, call_ids):
        hops = {h for i in call_ids for h in graph.calls[i]["hops"]}
        enabling = [t for t in live if t["on"] in call_ids or t["on"] in hops or t["on"] == target]
        if not enabling:
            return None
        best = max(enabling, key=lambda t: (BANDS.index(t["range"][1]), t["status"] == "open", t["score"]))
        return {"from": source, "to": target, "band": best["range"][1], "threat": best["id"],
                "confirmed": best["status"] == "open", "threats": [t["id"] for t in enabling]}

    def valuable(element):
        if graph.elements[element]["class"] not in ("data_store", "integration"):
            return False
        return graph.data_level(graph.assets_of(element))[0] in ("unknown", "confidential", "regulated")

    out = []

    def walk(path, steps):
        node = path[-1]
        if len(path) > 1 and valuable(node):
            level = graph.data_level(graph.assets_of(node))[0]
            names = [graph.elements[n]["name"] for n in path]
            out.append({"id": ">".join(path), "nodes": path, "names": names, "steps": steps, "data": level,
                        "rating": min((s["band"] for s in steps), key=BANDS.index),
                        "confirmed_steps": sum(s["confirmed"] for s in steps)})
        if len(steps) >= MAX_HOPS:
            return
        for target, call_ids in edges.get(node, {}).items():
            if target in path:
                continue
            next_step = step(node, target, call_ids)
            if next_step:
                walk(path + [target], steps + [next_step])

    for element in graph.elements:
        if graph.external(element):
            walk([element], [])
    return sorted(out, key=lambda p: (-BANDS.index(p["rating"]), len(p["nodes"]), p["id"]))[:10]


def coverage(graph, cat):
    """Share of the applicable facts that are known."""
    total = known = 0
    for obj in objects(graph):
        for name in properties(cat, obj):
            fact = graph.call_fact(obj["id"], name) if obj["on"] == "call" else obj["source"].get("facts", {}).get(name)
            if (fact or {}).get("status") != "not_applicable":
                total += 1
                known += value_of(fact) is not None
    for asset in graph.assets.values():
        for name in cat["properties"]["data_asset"]:
            total += 1
            known += value_of(asset.get("facts", {}).get(name)) is not None
    return {"known": known, "total": total}


def analyse(review, cat, kb):
    check_schema(review)
    graph = Graph(review, cat["classes"])
    check_references(review, cat, graph)
    found = threats(graph, cat, kb)
    live = [t for t in found if t["status"] in ("open", "conditional")]
    summary = {
        "status": {s: sum(t["status"] == s for t in found) for s in ("open", "conditional", "mitigated", "dismissed")},
        "open_by_band": {b: sum(t["status"] == "open" and t["band"] == b for t in found) for b in BANDS[::-1]},
        "worst_by_band": {b: sum(t["range"][1] == b for t in live) for b in BANDS[::-1]},
        "facts": coverage(graph, cat),
    }
    result = {"review": review["review"], "summary": summary, "threats": found,
              "questions": questions(graph, cat, found), "controls": controls(graph, found),
              "mitigations": mitigations(found), "attack_paths": attack_paths(graph, found)}
    return graph, result
