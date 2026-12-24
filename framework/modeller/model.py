"""Loading, saving and checking review.json."""
import json
import pathlib

import jsonschema

ROOT = pathlib.Path(__file__).resolve().parent.parent
EVIDENCE_REQUIRED = ("document", "parsed", "ai_extracted")


class ReviewError(Exception):
    def __init__(self, errors):
        super().__init__("\n".join(errors))
        self.errors = errors


def catalog():
    read = lambda name: json.loads((ROOT / "catalog" / name).read_text(encoding="utf-8"))
    return {"classes": read("classes.json"), "properties": read("properties.json"), "rules": read("stride_rules.json")}


def load(directory):
    return json.loads((pathlib.Path(directory) / "review.json").read_text(encoding="utf-8"))


def save(directory, review):
    path = pathlib.Path(directory) / "review.json"
    path.write_text(json.dumps(review, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def check_schema(review):
    schema = json.loads((ROOT / "schema" / "review.schema.json").read_text(encoding="utf-8"))
    errors = [f"{'/'.join(map(str, e.absolute_path)) or '(root)'}: {e.message}"
              for e in jsonschema.Draft202012Validator(schema).iter_errors(review)]
    if errors:
        raise ReviewError(errors)


def check_references(review, cat, graph):
    """Unknown ids, properties, values and unsupported facts are errors, whoever wrote them."""
    errors, seen = [], set()
    for section in ("boundaries", "elements", "data_assets", "flows"):
        for obj in review[section]:
            if obj["id"] in seen:
                errors.append(f"duplicate id: {obj['id']}")
            seen.add(obj["id"])

    for section, key in (("proposals", "id"), ("decisions", "threat"), ("verifications", "threat"), ("signoffs", "gate")):
        values = [x[key] for x in review.get(section, [])]
        errors += [f"{section}: {v} appears twice" for v in sorted({v for v in values if values.count(v) > 1}, key=str)]
    if "objectives" in seen:
        errors.append("objectives: reserved id")
    parents = {b["id"]: b.get("parent") for b in review["boundaries"]}
    for start in parents:
        walked, node = set(), start
        while node in parents and node not in walked:
            walked.add(node)
            node = parents[node]
        if node in walked:
            errors.append(f"{start}: boundary parents form a loop")
    for b in review["boundaries"]:
        if b["type"] not in cat["classes"]["boundary_types"]:
            errors.append(f"{b['id']}: unknown boundary type {b['type']}")
        if b.get("parent") and b["parent"] not in graph.boundaries:
            errors.append(f"{b['id']}: unknown parent {b['parent']}")
    for e in review["elements"]:
        if e["class"] not in cat["classes"]["classes"]:
            errors.append(f"{e['id']}: unknown class {e['class']}")
        if e["boundary"] not in graph.boundaries:
            errors.append(f"{e['id']}: unknown boundary {e['boundary']}")
    for e in review["elements"]:
        if e.get("in_scope", True) is False and not e.get("reason"):
            errors.append(f"{e['id']}: out of scope needs a reason")
    for f in review["flows"]:
        errors += [f"{f['id']}: unknown element {f[k]}" for k in ("source", "target") if f[k] not in graph.elements]
        errors += [f"{f['id']}: unknown data asset {a}" for a in f.get("data", []) if a not in graph.assets]
    for r in review["relations"]:
        errors += [f"relation {r['type']}: unknown element {r[k]}" for k in ("source",) if r[k] not in graph.elements]
        target = graph.assets if r["type"] in ("stores", "processes") else graph.elements
        if r["target"] not in target:
            errors.append(f"relation {r['type']}: unknown target {r['target']}")
    if errors:  # the checks below walk the graph, which needs sound references
        raise ReviewError(errors)

    def facts(owner, kind, values):
        definitions = cat["properties"].get(kind, {})
        for name, fact in values.items():
            where = f"{owner}.{name}"
            if name not in definitions:
                errors.append(f"{where}: not a property of {kind}")
                continue
            if fact.get("status") == "not_applicable" and not fact.get("reason"):
                errors.append(f"{where}: not applicable needs a reason")
            given = fact.get("value")
            if fact.get("source") == "derived":
                errors.append(f"{where}: 'derived' facts are worked out by the tool; say user or document")
            if fact.get("status", "known") in ("known", "inferred"):
                if isinstance(given, list) != (name == "categories"):
                    errors.append(f"{where}: {'give a list' if name == 'categories' else 'give one value, not a list'}")
                    continue
                items = given if isinstance(given, list) else [given]
                errors.extend(f"{where}: value {v!r} is not one of {definitions[name]['values']}"
                              for v in items if v not in definitions[name]["values"])
            if fact.get("source") in EVIDENCE_REQUIRED and fact.get("status") != "unknown" and not fact.get("evidence"):
                errors.append(f"{where}: a fact from {fact['source']} needs evidence")

    for b in review["boundaries"]:
        facts(b["id"], f"boundary:{b['type']}", b.get("facts", {}))
    for e in review["elements"]:
        facts(e["id"], e["class"], e.get("facts", {}))
    for a in review["data_assets"]:
        facts(a["id"], "data_asset", a.get("facts", {}))
    for f in review["flows"]:
        facts(f["id"], "flow", f.get("facts", {}))
    for key, values in review.get("call_facts", {}).items():
        origin, _, target = key.partition("~")
        if origin not in graph.elements or target not in graph.elements:
            errors.append(f"call_facts: {key} does not name two elements")
        facts(key, "call", values)
    if errors:
        raise ReviewError(errors)
