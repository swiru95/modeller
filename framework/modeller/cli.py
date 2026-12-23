"""Command line: run, validate, view (for editors), answer, clear, resolve, reopen, dismiss, restore."""
import argparse
import json
import pathlib
import sys

from .engine import fact_of, key_of, objects, outside, properties
from .graph import Graph, trusted, value_of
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
    status = s["status"]
    print(f"threats: {status['open']} open, {status['conditional']} conditional, {status['assumed']} assumed, "
          f"{status['mitigated']} covered; facts known {s['facts']['known']}/{s['facts']['total']}; "
          f"questions {len(result['questions'])}")
    top = s["headline"]
    print(f"critical: {top['confirmed_critical']} confirmed, {top['possible_critical']} possible; "
          f"{top['settle']} answers settle the possible ones")


def locate(review, cat, key):
    """(the facts of the object a key like 'rds.backup' belongs to, the property name)."""
    object_id, _, name = key.rpartition(".")
    graph = Graph(review, cat["classes"])
    if object_id in graph.calls:
        return review.setdefault("call_facts", {}).setdefault(object_id, {}), name
    for section in ("elements", "boundaries", "flows", "data_assets"):
        for obj in review[section]:
            if obj["id"] == object_id:
                return obj.setdefault("facts", {}), name
    raise ReviewError([f"no object for {key}"])


def holders(review, cat, key):
    """(the fact dictionary an answer is written to, the property, later hops it may correct, is it a connection).

    An answer about a connection is kept on its first hop. It only ever writes further along to replace a "none"
    on a hop of an unforked connection that no other connection uses, so that an answer about one path cannot
    overwrite, or leave copies behind on, another.
    """
    object_id, _, name = key.rpartition(".")
    if name == "encryption_in_transit":
        segments = Graph(review, cat["classes"]).segments()
        own = [s for s in segments if s["fact_id"] == object_id]
        if own:
            shared = {h for s in segments if s["fact_id"] != object_id for h in s["hops"]}
            later = [h for h in own[0]["hops"][1:] if h not in shared] if len(own) == 1 else []
            of = lambda hop: locate(review, cat, f"{hop}.{name}")[0]
            return of(object_id), name, [of(h) for h in later], True
    facts, name = locate(review, cat, key)
    return facts, name, [], False


def set_objective(review, cat, name, raw):
    choices = cat["properties"]["objectives"].get(name, {}).get("values")
    values = (raw or "").split(",")
    if not choices or not set(values) <= set(choices) or (name != "threat_actors" and len(values) != 1):
        raise ReviewError([f"objectives.{name}: choose from {choices}"])
    review["objectives"][name] = values if name == "threat_actors" else values[0] == "yes" if name == "multi_tenant" else values[0]


def set_answer(review, cat, key, raw=None, note=None, waiting=False, not_applicable=None):
    """Record what the user said about one property."""
    if key.startswith("objectives."):
        if waiting or not_applicable is not None:
            raise ReviewError([f"{key}: give a value"])
        return set_objective(review, cat, key.split(".", 1)[1], raw)
    target, name, later, connection = holders(review, cat, key)
    if waiting:  # asked somebody: stays unknown, and moves to the end of the queue
        asked = note or "asked, waiting for an answer"
        claim = target.get(name)
        if value_of(claim) is not None and not trusted(claim):  # what a document says stays, marked as asked about
            target[name] = {**claim, "asked": asked}
            return
        fact = {"status": "unknown", "source": "user", "evidence": {"note": asked}}
    elif not_applicable is not None:
        fact = {"status": "not_applicable", "source": "user", "reason": not_applicable}
    else:
        if not raw:
            raise ReviewError([f"{key}: give a value, --waiting or --not-applicable"])
        fact = {"value": raw.split(",") if name == "categories" else raw, "status": "known", "source": "user",
                "confirmed_by_user": True}
        if note:
            fact["evidence"] = {"note": note}
    target[name] = {**fact, "whole_connection": True} if connection else dict(fact)
    if value_of(fact) not in (None, "none"):
        for facts in later:
            if value_of(facts.get(name)) == "none":
                facts[name] = dict(fact)


def editable(graph, cat):
    """Every fact an editor may offer to change: the question, the choices and the current value."""
    out = {}
    safe = {}
    for rule in cat["rules"]:
        safe.setdefault(rule["property"], set()).update(rule["ok"])

    def option(definition, name, value):
        closes = safe.get(name)
        note = None if closes is None or value not in definition["values"] else "safe" if value in closes else "leaves a threat open"
        return {"value": value, "label": definition.get("labels", {}).get(value, value), "note": note}

    for name, d in cat["properties"]["objectives"].items():
        given = graph.objectives.get(name)
        out[f"objectives.{name}"] = {
            "question": d["question"], "why": d["why"], "ask": d["ask"],
            "options": [{"value": v, "label": d["labels"][v], "note": None} for v in d["values"]],
            "multiple": name == "threat_actors", "source": "user" if given is not None else None,
            "value": ("yes" if given else "no") if name == "multi_tenant" and given is not None else given,
            "status": "known" if given is not None else "unknown"}
    targets = [(o, properties(cat, o, graph)) for o in objects(graph)]
    targets += [({"id": a["id"], "on": "asset", "source": a, "names": {"name": a["name"]}},
                 cat["properties"]["data_asset"]) for a in graph.assets.values()]
    targets += list(outside(graph, cat))
    for obj, definitions in targets:
        for name, d in definitions.items():
            fact = fact_of(graph, obj, name)
            out.setdefault(key_of(obj, name), {
                "question": d["question"].format(**obj["names"]), "why": d["why"].format(**obj["names"]), "ask": d["ask"],
                "options": [option(d, name, v) for v in d["values"]],
                "multiple": name == "categories", "value": value_of(fact), "source": (fact or {}).get("source"),
                "status": (fact or {}).get("status", "known") if fact else "unknown"})
    return out


def view(review, cat, kb):
    """Everything an editor shows, as one JSON object. Writes nothing."""
    graph, result = analyse(review, cat, kb)
    owner = {o["id"]: o["elements"][-1] for o in objects(graph) if o["on"] in ("hop", "call")}
    owner.update({i: f["target"] for i, f in graph.flows.items()})
    choices = editable(graph, cat)
    return {**result, "objectives": review["objectives"], "owner": owner, "editable": choices,
            "map": map_data(graph, cat, result, choices), "tables": tables(graph, cat, kb, result)}


def _parser():
    parser = argparse.ArgumentParser(prog="tm", description="Design review and threat modelling")
    sub = parser.add_subparsers(dest="command", required=True)

    def command(name, help_text, *positional):
        p = sub.add_parser(name, help=help_text)
        p.add_argument("directory")
        for argument in positional:
            p.add_argument(argument)
        return p

    command("run", "analyse and write results.json and report.html")
    command("validate", "check review.json")
    command("view", "print everything an editor shows, as JSON")
    answer = command("answer", "answer a question, then rerun", "question")
    answer.add_argument("value", nargs="?", help="one of the listed values; separate several with commas")
    answer.add_argument("--note", help="who said so, or where it is written")
    answer.add_argument("--waiting", action="store_true", help="asked, no answer yet")
    answer.add_argument("--not-applicable", metavar="REASON", help="the property does not apply here, and why")
    answer.add_argument("--also", action="append", default=[], metavar="KEY", help="give the same answer to another object")
    command("clear", "make a fact unknown again", "question")
    command("resolve", "close a design question with a note", "question").add_argument("--note", required=True)
    command("reopen", "open a resolved design question again", "question")
    command("dismiss", "mark a threat as not applicable, with a reason", "threat").add_argument("--reason", required=True)
    command("restore", "undo a dismissal", "threat")
    return parser


def _apply(args, review, cat, before):
    if args.command == "answer":
        for key in [args.question, *args.also]:
            set_answer(review, cat, key, args.value, args.note, args.waiting, args.not_applicable)
    elif args.command == "clear":
        if args.question.startswith("objectives."):
            removed = review["objectives"].pop(args.question.split(".", 1)[1], None) is not None
        else:
            target, name, later, _ = holders(review, cat, args.question)
            said = [target, *[f for f in later if (f.get(name) or {}).get("source") == "user"]]
            removed = any([facts.pop(name, None) is not None for facts in said])
        if not removed:
            raise ReviewError([f"{args.question} is already unknown"])
        review["call_facts"] = {k: v for k, v in review.get("call_facts", {}).items() if v}
    elif args.command in ("resolve", "reopen"):
        kept = [r for r in review.get("resolved", []) if r["question"] != args.question]
        if args.command == "resolve":
            if args.question not in before["questions"]:
                raise ReviewError([f"no open design question {args.question}"])
            kept.append({"question": args.question, "note": args.note, "text": before["questions"][args.question]})
        elif len(kept) == len(review.get("resolved", [])):
            raise ReviewError([f"{args.question} is not resolved"])
        review["resolved"] = kept
    elif args.command == "dismiss":
        if args.threat not in before["threats"]:
            raise ReviewError([f"no threat {args.threat}"])
        review.setdefault("decisions", []).append({"threat": args.threat, "decision": "dismissed", "reason": args.reason})
    elif args.command == "restore":
        kept = [d for d in review.get("decisions", []) if d["threat"] != args.threat]
        if len(kept) == len(review.get("decisions", [])):
            raise ReviewError([f"{args.threat} is not dismissed"])
        review["decisions"] = kept


def main(argv=None):
    args = _parser().parse_args(argv)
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
            old = analyse(review, cat, kb)[1]
            before = {"threats": {t["id"]: (t["status"], t["range"]) for t in old["threats"]},
                      "questions": {q["id"]: q["text"] for q in old["questions"] if q["type"] == "design"}}
            _apply(args, review, cat, before)
        _, result = write(args.directory, review, cat, kb)
        if before is not None:
            save(args.directory, review)  # only after the new facts passed validation
            for t in result["threats"]:
                old = before["threats"].get(t["id"])
                if old != (t["status"], t["range"]):
                    was = f"{old[0]} {old[1][0]}-{old[1][1]}" if old else "new"
                    print(f"  {t['id']}: {was} -> {t['status']} {t['range'][0]}-{t['range'][1]}")
        describe(result)
        print(f"report: {pathlib.Path(args.directory) / 'report.html'}")
        return 0
    except ReviewError as error:
        print("review rejected:", *error.errors, sep="\n  ", file=sys.stderr)
        return 1
    except (FileNotFoundError, json.JSONDecodeError, UnicodeDecodeError) as error:
        print(f"cannot read review.json: {error}", file=sys.stderr)
        return 1
