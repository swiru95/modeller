"""Command line: run, validate, view (for editors), answer, clear, dismiss, restore."""
import argparse
import json
import pathlib
import sys

from .engine import objects, properties
from .graph import Graph, value_of
from .kb import KB
from .model import ReviewError, catalog, check_references, check_schema, load, save
from .report import map_data, render, tables
from .results import analyse


def write(directory, review, cat, kb):
    directory = pathlib.Path(directory)
    graph, result = analyse(review, cat, kb)
    (directory / "results.json").write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    (directory / "report.html").write_text(render(graph, cat, kb, result), encoding="utf-8")
    return graph, result


def describe(result):
    s = result["summary"]
    print(f"threats: {s['status']['open']} open, {s['status']['conditional']} conditional, {s['status']['mitigated']} covered; "
          f"facts known {s['facts']['known']}/{s['facts']['total']}; questions {len(result['questions'])}")


def locate(review, cat, key):
    """(the facts of the object a key like 'rds.backup' belongs to, the property name)."""
    object_id, _, name = key.rpartition(".")
    if object_id in Graph(review, cat["classes"]).calls:
        return review.setdefault("call_facts", {}).setdefault(object_id, {}), name
    for section in ("elements", "boundaries", "flows", "data_assets"):
        for obj in review[section]:
            if obj["id"] == object_id:
                return obj.setdefault("facts", {}), name
    raise ReviewError([f"no object for {key}"])


def set_answer(review, cat, question_id, raw, note):
    """Record the user's answer as a fact on the object the question belongs to."""
    facts, name = locate(review, cat, question_id)
    fact = {"value": raw.split(",") if name == "categories" else raw, "status": "known", "source": "user",
            "confirmed_by_user": True}
    if note:
        fact["evidence"] = {"note": note}
    facts[name] = fact


def editable(graph, cat):
    """Every fact an editor may offer to change: the question, the allowed values and the current one."""
    out = {}
    targets = [(o, properties(cat, o)) for o in objects(graph)]
    targets += [({"id": a["id"], "on": "asset", "source": a, "names": {"name": a["name"]}},
                 cat["properties"]["data_asset"]) for a in graph.assets.values()]
    for obj, definitions in targets:
        for name, d in definitions.items():
            fact = graph.call_fact(obj["id"], name) if obj["on"] == "call" else obj["source"].get("facts", {}).get(name)
            out[f"{obj['id']}.{name}"] = {"question": d["question"].format(**obj["names"]), "values": d["values"],
                                          "multiple": name == "categories", "value": value_of(fact),
                                          "source": (fact or {}).get("source")}
    return out


def view(review, cat, kb):
    """Everything an editor shows, as one JSON object. Writes nothing."""
    graph, result = analyse(review, cat, kb)
    names = {i: x["name"] for group in (graph.elements, graph.boundaries, graph.assets) for i, x in group.items()}
    for i, f in graph.flows.items():
        names[i] = f"{graph.elements[f['source']]['name']} → {graph.elements[f['target']]['name']}"
    for i, call in graph.calls.items():
        names[i] = f"{graph.elements[call['origin']]['name']} → {graph.elements[call['target']]['name']}"
    owner = {i: call["target"] for i, call in graph.calls.items()}
    owner.update({i: f["target"] for i, f in graph.flows.items()})
    return {**result, "objectives": review["objectives"], "names": names, "owner": owner,
            "editable": editable(graph, cat), "map": map_data(graph, cat, result), "tables": tables(graph, cat, kb, result)}


def main(argv=None):
    parser = argparse.ArgumentParser(prog="tm", description="Design review and threat modelling")
    sub = parser.add_subparsers(dest="command", required=True)
    for name, help_text in (("run", "analyse and write results.json and report.html"), ("validate", "check review.json"),
                            ("view", "print everything an editor shows, as JSON")):
        sub.add_parser(name, help=help_text).add_argument("directory")
    for name, help_text, target in (("clear", "make a fact unknown again", "question"),
                                    ("restore", "undo a dismissal", "threat")):
        command = sub.add_parser(name, help=help_text)
        command.add_argument("directory")
        command.add_argument(target)
    answer = sub.add_parser("answer", help="answer a question, then rerun")
    answer.add_argument("directory")
    answer.add_argument("question", help="answer id from the report, e.g. rds.encryption_at_rest")
    answer.add_argument("value", help="one of the listed values; separate several with commas")
    answer.add_argument("--note", help="who said so, or where it is written")
    dismiss = sub.add_parser("dismiss", help="mark a threat as not applicable, with a reason")
    dismiss.add_argument("directory")
    dismiss.add_argument("threat")
    dismiss.add_argument("--reason", required=True)
    args = parser.parse_args(argv)

    try:
        cat, review = catalog(), load(args.directory)
        check_schema(review)
        check_references(review, cat, Graph(review, cat["classes"]))
        if args.command == "validate":
            print("review.json is valid")
            return 0
        kb = KB()
        if args.command == "view":
            json.dump(view(review, cat, kb), sys.stdout, ensure_ascii=False)
            return 0
        before = None
        if args.command != "run":
            before = {t["id"]: (t["status"], t["range"]) for t in analyse(review, cat, kb)[1]["threats"]}
        if args.command == "answer":
            set_answer(review, cat, args.question, args.value, args.note)
        if args.command == "clear":
            facts, name = locate(review, cat, args.question)
            if facts.pop(name, None) is None:
                raise ReviewError([f"{args.question} is already unknown"])
            review["call_facts"] = {k: v for k, v in review.get("call_facts", {}).items() if v}
        if args.command == "restore":
            kept = [d for d in review.get("decisions", []) if d["threat"] != args.threat]
            if len(kept) == len(review.get("decisions", [])):
                raise ReviewError([f"{args.threat} is not dismissed"])
            review["decisions"] = kept
        if args.command == "dismiss":
            if args.threat not in before:
                raise ReviewError([f"no threat {args.threat}"])
            review.setdefault("decisions", []).append({"threat": args.threat, "decision": "dismissed", "reason": args.reason})
        _, result = write(args.directory, review, cat, kb)
        if before is not None:
            save(args.directory, review)  # only after the new facts passed validation
            for t in result["threats"]:
                old = before.get(t["id"])
                if old != (t["status"], t["range"]):
                    was = f"{old[0]} {old[1][0]}-{old[1][1]}" if old else "new"
                    print(f"  {t['id']}: {was} -> {t['status']} {t['range'][0]}-{t['range'][1]}")
        describe(result)
        print(f"report: {pathlib.Path(args.directory) / 'report.html'}")
        return 0
    except ReviewError as error:
        print("review rejected:", *error.errors, sep="\n  ", file=sys.stderr)
        return 1
    except (FileNotFoundError, json.JSONDecodeError) as error:
        print(f"cannot read review.json: {error}", file=sys.stderr)
        return 1
