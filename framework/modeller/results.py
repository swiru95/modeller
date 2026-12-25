"""Existing controls, proposed mitigations, attack paths, coverage, and the assembled results."""
from functools import lru_cache

from .engine import BANDS, fact_of, objects, properties, questions, threats
from .graph import Graph, excluded, trusted, value_of
from .model import check_references, check_schema
from .process import apply_states, assess, kept_by_model

EFFORT = {"low": 0, "medium": 1, "high": 2}
MAX_HOPS = 6
SHOWN_PATHS = 12
STRIDE_WORDS = {"S": "spoofing", "T": "tampering", "R": "repudiation", "I": "information disclosure",
                "D": "denial of service", "E": "elevation of privilege"}
LIVE = ("open", "conditional", "assumed")


def controls(graph, found):
    """What is already in place: confirmed facts, claims still to confirm, and protections drawn in the design."""
    out = {}

    def add(key, control, on, kind, fact, value, covers):
        item = out.setdefault(key, {"id": key, "control": control, "on": on, "type": kind, "value": value,
                                    "evidence": (fact or {}).get("evidence"), "source": (fact or {}).get("source"),
                                    "covers": []})
        item["covers"] += [c for c in covers if c not in item["covers"]]

    for t in found:
        if t["status"] in ("mitigated", "assumed"):
            add(t["key"], t["control"], t["on"], "primary" if t["status"] == "mitigated" else "assumed",
                t["fact"], t["value_label"], [t["id"]])
        for c in t["compensating"]:
            add(f"{c['on']}.{c['property']}.{c['label']}", c["label"], c["on"], "compensating",
                c["fact"] or {"source": "document"}, c["value"], [t["id"]])
    for r in graph.review["relations"]:
        if r["type"] not in ("protected_by", "logs_to"):
            continue
        protector = graph.elements[r["target"]]
        kinds = set(protector.get("component_types", []))
        if r["type"] == "logs_to":
            covers = [t["id"] for t in found if t["rule"] == "repudiation" and t["on"] == r["source"]]
        elif "firewall_waf" in kinds:
            guarded = {t for t, c in graph.calls.items() if r["source"] == c["target"] or r["source"] in c["via"]}
            behind_it = {graph.calls[c]["target"] for c in guarded} | {r["source"]}
            covers = [t["id"] for t in found if t["rule"] in ("injection", "flood") and t["on"] in behind_it]
        else:
            covers = [t["id"] for t in found if t["rule"] in ("transit", "spoof-service") and r["source"] in t["elements"]]
        label = r.get("control") or (f"Protected by {protector['name']}" if r["type"] == "protected_by"
                                     else f"Sends logs to {protector['name']}")
        add(f"{r['source']}.{r['type']}.{r['target']}", label, r["source"], "declared",
            {"evidence": r.get("evidence"), "source": "document"}, protector["name"], covers)
    return list(out.values())


def mitigations(found, names):
    """One entry per kind of change: the same rule on several objects is one piece of work."""
    out = {}
    for t in found:
        if t["status"] not in LIVE:
            continue
        m = out.setdefault(t["rule"], {"id": f"M:{t['rule']}", "control": t["control"], "set": t["recommend"],
                                       "property": t["property"], "effort": t["effort"], "action": "confirm or implement",
                                       "targets": [], "closes": [], "before": "Info", "after": "Info",
                                       "checks": [], "related": [], "steps": [], "decided": [], "suggestions": []})
        m["targets"].append({"on": t["on"], "name": names.get(t["on"], t["on"]), "key": t["key"]})
        m["closes"].append(t["id"])
        m["steps"].append(t["mitigation"])
        if t["state"] in ("accepted", "planned"):
            m["decided"].append(f"{names.get(t['on'], t['on'])}: {t['state_note']}")
        m["suggestions"] += [{"title": p["title"], "detail": p.get("detail", ""), "model": p.get("model")}
                             for p in t["suggestions"]]
        if t["status"] == "open":
            m["action"] = "implement"
        m["before"] = max(m["before"], t["range"][1], key=BANDS.index)
        m["after"] = max(m["after"], t["after"], key=BANDS.index)
        for field in ("checks", "related"):
            m[field] += [c for c in t[field] if c["ref"] not in {x["ref"] for x in m[field]}]
    for m in out.values():
        m["title"] = f"{m['control']}: {', '.join(x['name'] for x in m['targets'])}"
    return sorted(out.values(), key=lambda m: (-BANDS.index(m["before"]), m["action"] != "implement",
                                                -(BANDS.index(m["before"]) - BANDS.index(m["after"])),
                                                -len(m["closes"]), EFFORT[m["effort"]], m["id"]))


def attack_paths(graph, found):
    """(the best path to each target per way in, how many there are in all).

    A compromised element uses its legitimate access freely; only taking control of a new one needs a weakness.
    The search visits each element once per severity level, so its cost grows with the size of the graph, not
    with the number of routes through it.
    """
    live = [t for t in found if t["status"] in LIVE and t["grants"]]
    index = {}
    for t in live:
        index.setdefault(t["on"], []).append(t)
    on = lambda ids, grants: [t for i in ids for t in index.get(i, []) if t["grants"] in grants]
    role = lambda i: graph.elements[i]["class"]
    vaults = {i for i in graph.elements if role(i) == "security_service" and graph.types(i) & {"secrets_keys", "identity"}}
    holds = {i for i in graph.elements if role(i) in ("data_store", "integration")} | vaults
    name = lambda i: graph.caller_name(i) if i in graph.elements else graph.boundaries[i]["name"]
    directory_accounts = [t for t in live if t["grants"] == "user" and role_of(graph, t["on"]) != "actor"]
    calls_from = {}
    for c in graph.calls.values():
        calls_from.setdefault(c["origin"], []).append(c)

    def scope(element):
        """The account (or outermost boundary) an element lives in."""
        chain = graph.chain(graph.elements[element]["boundary"])
        return next((b for b in chain if graph.boundaries[b]["type"] == "account"), chain[-1] if chain else None)

    near = {}
    for i in holds:
        near.setdefault(scope(i), []).append(i)

    def fenced(element):
        """Confirmed to accept only its drawn callers: a stolen password is not enough from outside."""
        restriction = graph.elements[element].get("facts", {}).get("network_restriction")
        return value_of(restriction) == "callers_only" and trusted(restriction)

    def borrowed(target, threats_found):
        """Using a leaked password from outside: not confirmed while nobody has said who else the target accepts."""
        move = step("attacker", target, threats_found)
        element = graph.elements[target]
        restriction = element.get("facts", {}).get("network_restriction")
        if element["class"] == "data_store" and not trusted(restriction) and not excluded(restriction):
            move = {**move, "sure": None, "confirmed": False, "proof": None}
        return move

    def step(source, target, threats_found=(), how=""):
        """One move. "worst" is the weakness that could be worst, "proof" the worst one the facts confirm."""
        if not threats_found:
            return {"from": source, "to": target, "band": None, "sure": None, "threat": None, "how": how,
                    "confirmed": False, "proof": None}
        best = max(threats_found, key=lambda t: (BANDS.index(t["range"][1]), t["floor"] is not None, t["score"]))
        known = [t for t in threats_found if t["floor"]]
        proof = max(known, key=lambda t: (BANDS.index(t["floor"]), BANDS.index(t["range"][1]), t["score"])) if known else None
        return {"from": source, "to": target, "band": best["range"][1], "sure": proof["floor"] if proof else None,
                "threat": best["id"], "how": best["title"], "confirmed": bool(proof),
                "proof": {"threat": proof["id"], "how": proof["title"], "band": proof["range"][1]} if proof else None}

    @lru_cache(maxsize=None)
    def moves(node, state):
        """[(next element, step, state there: 'control' or 'use')]."""
        out, external = [], graph.external(node)
        for c in calls_from.get(node, []):
            target = c["target"]
            if role(target) == "security_service" and target not in vaults:
                continue
            weakness = on({c["id"], target}, ("access", "control"))
            if not external:
                if target in holds:
                    out.append((target, step(node, target, how="its normal access"), "use"))
                elif weakness and (state == "control" or on({target}, ("control",))):
                    # input that breaks the next element can be passed along by ordinary requests
                    out.append((target, step(node, target, weakness if state == "control" else on({target}, ("control",))), "control"))
                else:  # whoever can ask this element for something can have it ask the next one
                    out.append((target, step(node, target, how="its normal requests"), "use"))
                continue
            stolen = on({node}, ("user",)) + directory_accounts if role(node) == "actor" else []
            if weakness:
                out.append((target, step(node, target, weakness), "use" if target in holds else "control"))
            if stolen:  # someone else signs in as this user, and gets what the user gets
                out.append((target, step(node, target, stolen), "use"))
            if not weakness:  # a legitimate caller can still send whatever it likes
                opened = value_of(graph.call_fact(c["id"], "authentication")) == "none"
                out.append((target, step(node, target, how="open access" if opened else "its normal requests"), "use"))
        for c in graph.calls.values():  # poisoned content reaches whoever reads it
            if c["target"] == node and c["to_origin"] and role(node) in ("integration", "data_store"):
                weakness = on({c["origin"]}, ("control",))
                if weakness:
                    out.append((c["origin"], step(node, c["origin"], weakness), "control"))
        if state != "control" or external:
            return out
        for r in graph.review["relations"]:
            if r["type"] == "manages" and r["source"] == node:
                out.append((r["target"], step(node, r["target"], how="administration"), "control"))
            if r["type"] == "authenticates_as" and r["source"] == node:
                out += [(p["target"], step(node, p["target"], how=f"permissions of {name(r['target'])}"), "use")
                        for p in graph.review["relations"] if p["type"] == "has_permission" and p["source"] == r["target"]]
        if role(node) != "compute":
            return out
        for boundary in graph.chain(graph.elements[node]["boundary"]):
            lateral = on({boundary}, ("lateral",))
            if lateral:
                for other in graph.members(boundary):
                    weakness = on({other}, ("control", "access"))
                    if other != node and role(other) == "compute" and weakness:
                        out.append((other, step(node, other, lateral + weakness), "control"))
        cloud = on({node}, ("cloud",))
        for store in near.get(scope(node), []):
            if cloud:
                out.append((store, step(node, store, cloud), "use"))
            for grant in ("network", "secret_store"):
                open_door = on({store}, (grant,))
                if open_door:
                    out.append((store, step(node, store, open_door), "use"))
        return out

    # ways in: who starts where
    entries = {}
    for element in graph.elements:
        if graph.external(element):
            entries[element] = (name(element), [(element, None, "control")])
    direct = {"Attacker": [], "Supplier": []}
    for t in live:
        grant, where = t["grants"], t["on"]
        if grant == "admin_account":
            direct["Attacker"] += [(m, step("attacker", m, [t]), "control") for m in graph.members(where) if m in holds]
        elif grant == "admin_cluster":
            direct["Attacker"] += [(m, step("attacker", m, [t]), "control") for m in graph.members(where) if role(m) == "compute"]
        elif grant == "supply":
            direct["Supplier"].append((where, step("attacker", where, [t]), "control"))
        elif grant == "admin_store" or (t["rule"] == "public-store" and where in graph.elements):
            direct["Attacker"].append((where, step("attacker", where, [t]), "use"))
        elif grant == "secret":  # a leaked password lets its holder ask for whatever the workload may ask for
            direct["Attacker"] += [(c["target"], borrowed(c["target"], [t]), "use")
                                   for c in calls_from.get(where, [])
                                   if (c["target"] in holds or role(c["target"]) == "compute") and not fenced(c["target"])]
        elif grant == "cloud" and t["value"] in ("static_keys", None):  # keys that leave the workload work from anywhere
            direct["Attacker"] += [(m, step("attacker", m, [t]), "use") for m in near.get(scope(where), [])]
    for who, starts in direct.items():
        if starts:
            entries[who] = (who, starts)

    levels = {i: graph.data_level(graph.assets_of(i))[0] for i in holds}
    view = graph.vouched_view()

    def known_stake(element):
        """Vouched-for facts alone show there is something to lose there."""
        level, _, low = view.data_level(view.assets_of(element))
        return low >= 1 if level == "unknown" else level != "public"

    def search(proven):
        """The shortest way to each holding of data at the highest band: over possible, or over confirmed, weaknesses."""
        best = {}
        band = (lambda s: s["sure"]) if proven else (lambda s: s["band"])
        for entry, (label, starts) in entries.items():
            # an unknown caller that only an unsettled route suggests confirms nothing
            guessed = entry in graph.elements and not view.external(entry)
            if proven and guessed:
                continue
            for floor in range(len(BANDS) - 1, -1, -1):
                strong = lambda s: s is None or s["band"] is None or (band(s) is not None and BANDS.index(band(s)) >= floor)
                queue, seen = [], set()
                for target, first, state in starts:
                    if strong(first):
                        nodes = (entry,) if first is None else ("attacker", target)
                        queue.append((target, state, bool(first and first["threat"]), nodes, () if first is None else (first,)))
                position = 0
                while position < len(queue):
                    node, state, exploited, nodes, steps = queue[position]
                    position += 1
                    if node in holds and exploited and levels[node] != "public" and (entry, node) not in best \
                            and (not proven or known_stake(node)):
                        if proven:      # tell the path by the weaknesses that confirm it
                            steps = tuple({**s, **s["proof"]} if s["threat"] else s for s in steps)
                        weak = [s for s in steps if s["threat"]]
                        sure = bool(weak) and all(s["sure"] for s in weak) and known_stake(node) and not guessed
                        best[entry, node] = {
                            "id": f"{entry}>{'>'.join(nodes[1:])}", "nodes": list(nodes),
                            "names": [label if n in ("attacker", entry) and i == 0 else name(n) for i, n in enumerate(nodes)],
                            "steps": [{k: v for k, v in s.items() if k != "proof"} for s in steps], "data": levels[node],
                            "rating": min((s["band"] for s in weak), key=BANDS.index),
                            "confirmed_steps": sum(s["confirmed"] for s in weak), "exploit_steps": len(weak),
                            # proven only when every weakness on the way is: a path is as sure as its least sure step
                            "sure": min((s["sure"] for s in weak), key=BANDS.index) if sure else None}
                    if len(steps) >= MAX_HOPS:
                        continue
                    for target, move, new_state in moves(node, state):
                        used = exploited or bool(move["threat"])
                        key = (target, new_state, used)
                        if key not in seen and target not in nodes and target in graph.elements and strong(move):
                            seen.add(key)
                            queue.append((target, new_state, used, nodes + (target,), steps + (move,)))
        return best

    level_of = lambda band: BANDS.index(band) if band else -1
    found_paths = {p["id"]: p for p in search(proven=False).values()}
    for p in search(proven=True).values():
        other = found_paths.get(p["id"])
        if other is None or level_of(p["sure"]) > level_of(other["sure"]):
            # keep the surer telling of the route, and the worst it could be
            found_paths[p["id"]] = {**p, "rating": max(p["rating"], (other or p)["rating"], key=level_of)}
    order = lambda p: (-level_of(p["rating"]), -level_of(p["sure"]), -p["confirmed_steps"], len(p["nodes"]), p["id"])
    ranked = sorted(found_paths.values(), key=order)
    # confirmed paths keep up to half of the places, so that possible ones cannot push them off the list
    kept = sorted((p for p in ranked if p["sure"]), key=lambda p: (-level_of(p["sure"]), order(p)))[:SHOWN_PATHS // 2]
    kept += [p for p in ranked if p not in kept][:SHOWN_PATHS - len(kept)]
    return sorted(kept, key=order), len(ranked)


def role_of(graph, element_id):
    return graph.elements.get(element_id, {}).get("class")


def not_assessed(graph, cat, found, paths_total):
    """What the analysis left out, so silence is not mistaken for safety."""
    out = []
    add = lambda obj, name, why: out.append({"id": obj, "name": name, "why": why})
    for i, e in graph.elements.items():
        if e.get("in_scope", True) is False:
            add(i, e["name"], f"Out of scope: {e.get('reason')}")
    for key in graph.review.get("call_facts", {}):
        if key not in graph.calls and graph.review["call_facts"][key]:
            origin, _, target = key.partition("~")
            add(key, f"{graph.elements[origin]['name']} → {graph.elements[target]['name']}",
                "An answer is stored for a call the drawing no longer has")
    for i, b in graph.boundaries.items():
        if b["type"] not in ("internet", "partner") and f"boundary:{b['type']}" not in cat["properties"]:
            add(i, b["name"], f"No rule for a {b['type'].replace('_', ' ')} boundary itself")
    for source in graph.review.get("sources", []):
        for key, why in (("unused", "Said in a document and not in the model"), ("unplaced", "In a table and not placed")):
            for line in source.get(key) if isinstance(source.get(key), list) else []:
                add("documents", "From your documents", f"{why}: {line}")
    if paths_total > SHOWN_PATHS:
        add("attack-paths", "Attack paths", f"Only the {SHOWN_PATHS} highest rated of {paths_total} are shown")
    for i, a in graph.assets.items():
        for prop in cat["properties"]["data_asset"]:
            fact = a.get("facts", {}).get(prop)
            if excluded(fact):
                treated = {"classification": "; treated as confidential", "availability_need": "; treated as high"}.get(prop, "")
                add(i, a["name"], f"{prop.replace('_', ' ')} marked not applicable: {fact.get('reason')}{treated}")
    for obj in objects(graph):
        for prop in cat["properties"].get(obj["kind"], {}):
            fact = fact_of(graph, obj, prop)
            if excluded(fact):
                label = obj["names"].get("name") or f"{obj['names'].get('source', obj['names'].get('origin'))} → {obj['names'].get('target')}"
                add(obj["id"], label, f"{prop.replace('_', ' ')} marked not applicable: {fact.get('reason')}")
        if obj["on"] != "element":
            continue
        letters = set()
        for t in found:
            if t["on"] == obj["id"] or t["kind"] == "call" and t["elements"][-1] == obj["id"] \
                    or t["kind"] == "hop" and obj["id"] in t["elements"]:
                letters |= set(t["stride"])
        applies = cat["classes"]["classes"][obj["class"]]["stride"]
        missing = [STRIDE_WORDS[x] for x in applies if x not in letters]
        if not letters:
            why = ("a security control, assessed through the elements it protects" if "firewall_waf" in obj["types"]
                   else "no rule applies to this kind of object")
            add(obj["id"], obj["source"]["name"], f"Not assessed: {why}")
        elif missing:
            add(obj["id"], obj["source"]["name"], f"No rule for: {', '.join(missing)}")
    return out


def coverage(graph, cat):
    """Share of the applicable facts that are known."""
    total = known = 0
    seen = set()
    for obj in objects(graph):
        for name in properties(cat, obj, graph):
            fact = fact_of(graph, obj, name)
            key = (obj.get("fact_id", obj["id"]), name)
            if not excluded(fact) and key not in seen:
                seen.add(key)
                total += 1
                known += value_of(fact) is not None
    for asset in graph.assets.values():
        for name in cat["properties"]["data_asset"]:
            total += 1
            known += value_of(asset.get("facts", {}).get(name)) is not None
    return {"known": known, "total": total}


def headline(found, questions):
    """What the facts confirm, what they still allow, and how many answers separate the two."""
    live = [t for t in found if t["status"] in LIVE]
    possible = [t for t in live if t["range"][1] == "Critical" and t["floor"] != "Critical"]
    asked = {q["id"] for q in questions if q["type"] != "design"}
    return {"confirmed": {b: sum(t["floor"] == b for t in live) for b in BANDS[::-1]},
            "confirmed_critical": sum(t["floor"] == "Critical" for t in live),
            "possible_critical": len(possible),
            "settle": len({key for t in possible for key in t["decides"]} & asked)}


def analyse(review, cat, kb, directory=None):
    """directory: where review.json lives; evidence files are looked for there, and without it nothing is verified."""
    check_schema(review)
    graph = Graph(review, cat["classes"])
    check_references(review, cat, graph)
    found = apply_states(review, threats(graph, cat, kb), directory)
    live = [t for t in found if t["status"] in LIVE]
    names = {i: x["name"] for group in (graph.elements, graph.boundaries) for i, x in group.items()}
    for obj in objects(graph):
        if obj["on"] == "hop":
            names[obj["id"]] = f"{obj['names']['source']} → {obj['names']['target']}"
        elif obj["on"] == "call":
            names[obj["id"]] = f"{obj['names']['origin']} → {obj['names']['target']}"
    open_questions, resolved = questions(graph, cat, found)
    targets = {o["id"] for o in objects(graph)}
    summary = {
        "status": {s: sum(t["status"] == s for t in found) for s in ("open", "conditional", "assumed", "mitigated", "dismissed")},
        "open_by_band": {b: sum(t["status"] == "open" and t["band"] == b for t in found) for b in BANDS[::-1]},
        "worst_by_band": {b: sum(t["range"][1] == b for t in live) for b in BANDS[::-1]},
        "facts": coverage(graph, cat),
    }
    paths, paths_total = attack_paths(graph, found)
    summary["headline"] = headline(found, open_questions)
    summary["states"] = {s: sum(t["state"] == s for t in found) for s in (
        "open", "conditional", "assumed", "planned", "accepted", "covered", "verified", "reopened", "rejected")}
    gates, criteria, changes = assess(review, found, open_questions)
    process = {"gates": gates, "criteria": criteria, "changes": changes, "good_enough": all(c["met"] for c in criteria),
               "proposals": review.get("proposals", []), "models": kept_by_model(review), "log": review.get("changes", [])}
    unplaced = [{"id": p["id"], "name": p["title"], "why": "A kept proposal points at something the drawing no longer has"}
                for p in review.get("proposals", [])
                if p["kind"] == "threat" and p["state"] in ("kept", "confirmed") and p.get("target") not in targets]
    result = {"review": review["review"], "summary": summary, "threats": found, "questions": open_questions,
              "resolved": resolved, "controls": controls(graph, found), "mitigations": mitigations(found, names),
              "attack_paths": paths, "not_assessed": not_assessed(graph, cat, found, paths_total) + unplaced,
              "names": names, "process": process}
    return graph, result
