"""Command line. Everything that changes a review goes through here: answers, decisions, sign-offs, proposals."""
import argparse
import datetime
import json
import os
import pathlib
import sys

from . import ai, doctables
from .engine import fact_of, key_of, objects, outside, properties
from .graph import Graph, trusted, value_of
from .kb import KB
from .model import ReviewError, catalog, check_references, check_schema, load, save
from .process import PLANS, _plain, file_digest, sign, today
from .report import map_data, render, tables
from .results import analyse

TRIGGERS = ("design", "cloud", "exposure", "data", "incident", "rules", "periodic")
ACCEPT_DAYS, LONGEST_DAYS = 180, 730


def write(directory, review, cat, kb):
    directory = pathlib.Path(directory)
    graph, result = analyse(review, cat, kb, directory)
    (directory / "results.json").write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    (directory / "report.html").write_text(render(graph, cat, kb, result), encoding="utf-8")
    return graph, result


def describe(result):
    s = result["summary"]
    status = s["status"]
    print(f"threats: {status['open']} open, {status['conditional']} conditional, {status['assumed']} assumed, "
          f"{status['mitigated']} covered; facts known {s['facts']['known']}/{s['facts']['total']}; "
          f"questions {len(result['questions'])}")
    states = ", ".join(f"{n} {state}" for state, n in s["states"].items()
                       if n and state in ("planned", "accepted", "verified", "reopened"))
    if states:
        print(f"decided: {states}")
    process = result["process"]
    met = sum(c["met"] for c in process["criteria"])
    print(f"review: {met} of {len(process['criteria'])} exit criteria met")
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


def set_answer(review, cat, key, raw=None, note=None, waiting=False, not_applicable=None, by=None):
    """Record what the user said about one property."""
    if key.startswith("objectives."):
        if waiting or not_applicable is not None:
            raise ReviewError([f"{key}: give a value"])
        return set_objective(review, cat, key.split(".", 1)[1], raw)
    target, name, later, connection = holders(review, cat, key)
    who = {"at": today(), **({"by": by} if by else {})}
    if waiting:  # asked somebody: stays unknown, and moves to the end of the queue
        asked = note or "asked, waiting for an answer"
        claim = target.get(name)
        if value_of(claim) is not None and not trusted(claim):  # what a document says stays, marked as asked about
            earlier = {k: v for k, v in claim.items() if k not in ("by", "at")}     # whoever said it did not ask
            target[name] = {**earlier, "asked": asked, **who}
            return
        fact = {"status": "unknown", "source": "user", "evidence": {"note": asked}, **who}
    elif not_applicable is not None:
        fact = {"status": "not_applicable", "source": "user", "reason": not_applicable, **who}
    else:
        if not raw:
            raise ReviewError([f"{key}: give a value, --waiting or --not-applicable"])
        fact = {"value": raw.split(",") if name == "categories" else raw, "status": "known", "source": "user",
                "confirmed_by_user": True, **who}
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


def view(review, cat, kb, directory=None):
    """Everything an editor shows, as one JSON object. Writes nothing."""
    graph, result = analyse(review, cat, kb, directory)
    owner = {o["id"]: o["elements"][-1] for o in objects(graph) if o["on"] in ("hop", "call")}
    owner.update({i: f["target"] for i, f in graph.flows.items()})
    choices = editable(graph, cat)
    try:
        offered = [{"name": name, "kind": entry["kind"], "selfHosted": entry["self_hosted"],
                    "refused": ai.refusal(review, directory or ".", entry)} for name, entry in ai.models().items()]
    except ReviewError as error:    # a broken models file must not hide the review
        offered = [{"name": "models file", "kind": "error", "selfHosted": False, "refused": error.errors[0]}]
    parts = [{"id": x["id"], "name": x["name"], "kind": kind}
             for section, kind in (("elements", "element"), ("boundaries", "boundary"), ("data_assets", "data"))
             for x in review[section]]
    parts += [{"id": f["id"], "name": f"{graph.elements[f['source']]['name']} → {graph.elements[f['target']]['name']}",
               "kind": "flow"} for f in review["flows"]]
    return {**result, "models": offered, "parts": parts, "objectives": review["objectives"], "owner": owner, "editable": choices,
            "map": map_data(graph, cat, result, choices), "tables": tables(graph, cat, kb, result)}


def _parser():
    parser = argparse.ArgumentParser(prog="tm", description="Design review and threat modelling")
    sub = parser.add_subparsers(dest="command", required=True)

    def command(name, help_text, *positional, directory=True):
        p = sub.add_parser(name, help=help_text)
        if directory:
            p.add_argument("directory")
        for argument in positional:
            p.add_argument(argument)
        return p

    def by(p, required=True):
        p.add_argument("--by", required=required, help="who did or said this")
        return p

    command("run", "analyse and write results.json and report.html")
    command("validate", "check review.json")
    command("view", "print everything an editor shows, as JSON")
    answer = by(command("answer", "answer a question, then rerun", "question"), required=False)
    answer.add_argument("value", nargs="?", help="one of the listed values; separate several with commas")
    answer.add_argument("--note", help="who said so, or where it is written")
    answer.add_argument("--waiting", action="store_true", help="asked, no answer yet")
    answer.add_argument("--not-applicable", metavar="REASON", help="the property does not apply here, and why")
    answer.add_argument("--also", action="append", default=[], metavar="KEY", help="give the same answer to another object")
    command("clear", "make a fact unknown again", "question")
    command("resolve", "close a design question with a note", "question").add_argument("--note", required=True)
    command("reopen", "open a resolved design question again", "question")
    by(command("dismiss", "mark a threat as not applicable, with a reason", "threat"), required=False).add_argument(
        "--reason", required=True)
    command("restore", "undo a decision or a verification on a threat", "threat")

    def threats(name, help_text):
        p = by(command(name, help_text))
        p.add_argument("threats", nargs="+", metavar="THREAT")
        return p

    accept = threats("accept", "accept the risk of threats, unknowns included, until a date")
    accept.add_argument("--reason", required=True)
    accept.add_argument("--expires", help=f"YYYY-MM-DD; {ACCEPT_DAYS} days from today when left out")
    plan = threats("plan", "decide to mitigate, eliminate or transfer, with an owner and a date")
    plan.add_argument("--owner", required=True)
    plan.add_argument("--due", required=True, help="YYYY-MM-DD")
    plan.add_argument("--check", help="how it will be checked: a baseline control id or a written test")
    plan.add_argument("--decision", choices=PLANS, default="mitigate")
    plan.add_argument("--reason")
    threats("done", "report a planned mitigation as done")
    threats("verify", "attach the artifact that shows a control is there").add_argument(
        "--artifact", required=True, help="a file: code, configuration export, test result")

    signing = by(command("sign", "sign off a gate", "gate"))
    signing.set_defaults(command="sign")
    command("gate", "show the sign-offs and exit criteria").add_argument(
        "--check", action="store_true", help="exit with 2 unless every criterion is met")
    command("diff", "what changed since gate 4 was signed")
    change = by(command("change", "record that something changed, so old answers need confirming", "trigger"))
    change.add_argument("--reason", required=True)
    change.add_argument("--on", action="append", default=[], metavar="ID", help="an element, boundary, flow or data asset")
    change.add_argument("--older-than", type=int, metavar="DAYS", help="also every answer older than this")

    propose = by(command("propose", "add a threat no rule covers, for review"))
    propose.add_argument("--target", required=True, help="an element, boundary or call id")
    propose.add_argument("--title", required=True)
    propose.add_argument("--stride", required=True, help="letters, such as TI")
    propose.add_argument("--severity", type=int, choices=range(1, 5), required=True)
    for extra in ("--detail", "--control", "--mitigation"):
        propose.add_argument(extra)
    triage = by(command("triage", "keep, confirm or reject proposals", "verdict"))
    triage.add_argument("proposals", nargs="+", metavar="ID")
    triage.add_argument("--reason")

    command("ai-models", "the models the AI steps can use", directory=False)
    for name, help_text in (("ai", "ask a model, and file what it proposes"),
                            ("ai-ingest", "file a reply you got from a model yourself"),
                            ("ai-prompt", "print what a model would be asked")):
        step = command(name, help_text, "task")
        if name == "ai-ingest":
            step.add_argument("reply", help="a file with the reply")
        if name != "ai-prompt":
            step.add_argument("--model", required=True)
        step.add_argument("--doc", action="append", default=[], metavar="FILE", help="a document or diagram to read")
        if name == "ai":
            step.add_argument("--out", metavar="FILE", help="only save the reply; file it later with ai-ingest")
    draft = by(command("accept-draft", "take what decompose drafted into the review"))
    draft.add_argument("--replace", action="store_true", help="replace the drawing; answers for the same ids stay")
    return parser


def _threats_named(args, before):
    missing = [t for t in args.threats if t not in before["threats"]]
    if missing:
        raise ReviewError([f"no threat {t}" for t in missing])
    return [before["threats"][t] for t in args.threats]


def _decide(review, record, threat=None):
    """One decision per threat. Accepting or planning it anew also sets aside evidence that no longer applies."""
    stale = ((threat or {}).get("fact") or {}).get("stale")
    if stale:
        record["over"] = stale
    if record["decision"] != "dismissed" and "verifications" in review:
        review["verifications"] = [v for v in review["verifications"] if v["threat"] != record["threat"]]
    review["decisions"] = [d for d in review.get("decisions", []) if d["threat"] != record["threat"]] + [record]


def _day(value, what):
    try:
        datetime.date.fromisoformat(value)
    except ValueError as error:
        raise ReviewError([f"{what}: give a date as YYYY-MM-DD, not {value!r}"]) from error
    return value


def _lifecycle(args, review, cat, directory, before):
    """Decisions on threats: accept, plan, report done, verify."""
    found = _threats_named(args, before)
    for threat in found:
        identifier = threat["id"]
        if threat["status"] == "dismissed":
            raise ReviewError([f"{identifier} is dismissed; restore it first"])
        if args.command in ("accept", "plan") and threat["status"] == "mitigated":
            raise ReviewError([f"{identifier} is already covered"])
        if args.command == "accept":
            expires = _day(args.expires, "--expires") if args.expires else \
                (datetime.date.fromisoformat(today()) + datetime.timedelta(days=ACCEPT_DAYS)).isoformat()
            if expires < today():
                raise ReviewError([f"--expires {expires} is in the past"])
            limit = (datetime.date.fromisoformat(today()) + datetime.timedelta(days=LONGEST_DAYS)).isoformat()
            if expires > limit:
                raise ReviewError([f"--expires {expires} is too far off: an acceptance comes back within two years ({limit})"])
            _decide(review, {"threat": identifier, "decision": "accepted", "reason": args.reason, "by": args.by,
                             "at": today(), "expires": expires, "band": threat["range"][1]}, threat)
        elif args.command == "plan":
            due = _day(args.due, "--due")
            limit = (datetime.date.fromisoformat(today()) + datetime.timedelta(days=LONGEST_DAYS)).isoformat()
            if not today() <= due <= limit:
                raise ReviewError([f"--due {due}: give a date from today to {limit}"])
            _decide(review, {"threat": identifier, "decision": args.decision, "reason": args.reason or threat["mitigation"],
                             "by": args.by, "at": today(), "owner": args.owner, "due": due,
                             **({"check": args.check} if args.check else {})}, threat)
        elif args.command == "done":
            decision = next((d for d in review.get("decisions", []) if d["threat"] == identifier and d["decision"] in PLANS), None)
            if not decision:
                raise ReviewError([f"{identifier}: nothing is planned; use plan first"])
            if decision.get("stale"):
                raise ReviewError([f"{identifier}: the plan was made before something changed ({decision['stale']}); plan it again"])
            if decision["decision"] != "mitigate":
                raise ReviewError([f"{identifier}: done is for mitigations. An elimination shows when the part leaves the "
                                   "drawing; accept what is left of a transferred risk"])
            if not threat.get("proposed"):
                if not threat["key"].endswith(f".{threat['property']}"):
                    raise ReviewError([f"{identifier}: answer {threat['key']} instead; it decides this"])
                recommended = next(r["recommend"] for r in cat["rules"] if r["id"] == threat["rule"])
                set_answer(review, cat, threat["key"], recommended, f"reported done: {decision['reason']}", by=args.by)
            decision["done"] = {"by": args.by, "at": today()}
        else:
            if threat["status"] != "mitigated":
                raise ReviewError([f"{identifier}: the facts do not show the control yet, so there is nothing to verify"])
            artifact = pathlib.Path(args.artifact).resolve()
            if not artifact.is_file():
                raise ReviewError([f"no such file: {args.artifact}"])
            # evidence that it is there leaves nothing to accept
            review["decisions"] = [d for d in review.get("decisions", [])
                                   if d["threat"] != identifier or d["decision"] != "accepted"]
            kept = [v for v in review.get("verifications", []) if v["threat"] != identifier]
            review["verifications"] = kept + [{
                "threat": identifier, "by": args.by, "at": today(), "sha256": file_digest(artifact),
                "file": os.path.relpath(artifact, pathlib.Path(directory).resolve()), "value": _plain(threat["value"])}]


def mark_stale(review, ids, reason, older_than=None):
    """Turn what a person said back into a claim to confirm. Returns (how many facts, where they were)."""
    ids = set(ids)
    known = {x["id"] for s in ("elements", "boundaries", "flows", "data_assets") for x in review[s]}
    if ids - known:
        raise ReviewError([f"no object {i}" for i in sorted(ids - known)])
    touched = ids | {f["id"] for f in review["flows"] if {f["source"], f["target"]} & ids}
    held = [(x["id"] in touched, x["id"], x.get("facts", {}))
            for s in ("elements", "boundaries", "flows", "data_assets") for x in review[s]]
    held += [(bool(set(key.split("~")) & ids), key, facts) for key, facts in review.get("call_facts", {}).items()]
    limit = None
    if older_than is not None:
        limit = (datetime.date.fromisoformat(today()) - datetime.timedelta(days=older_than)).isoformat()
    count, where = 0, set()
    for named, owner, facts in held:
        for fact in facts.values():
            said = (fact.get("source") == "user" or fact.get("confirmed_by_user")) \
                and fact.get("status", "known") in ("known", "not_applicable")
            old = limit is not None and fact.get("at", "") < limit
            if said and (named or old) and not fact.get("stale"):
                fact["stale"] = reason
                count += 1
                where.add(owner)
    return count, where


def reopen_decisions(review, graph, threats, ids, reason):
    """What was accepted, planned, dismissed or verified on a part that changed has to be looked at again.

    A changed data asset touches whatever holds or carries it; a changed flow touches the connection it is a hop of.
    """
    ids = set(ids)
    ids |= {e for e in graph.elements if ids & graph.assets_of(e)}
    ids |= {f["id"] for f in graph.flows.values() if ids & set(f.get("data", []))}
    ids |= {s["id"] for s in graph.segments() if ids & set(s["hops"])}
    ids |= {i for i, c in graph.calls.items() if ids & set(c["hops"])}
    touched = {t["id"] for t in threats if ids & {t["on"], *t["elements"]}}
    records = [x for s in ("decisions", "verifications") for x in review.get(s, []) if x["threat"] in touched]
    for record in records:
        record["stale"] = reason
    return len(records)


def _new_proposal(args, review, result):
    places = {t for t in result["names"] if "→" not in result["names"][t] or "~" in t}
    letters = args.stride.upper()
    if args.target not in places:
        raise ReviewError([f"no element, boundary or call {args.target}"])
    if not letters or set(letters) - set("STRIDE"):
        raise ReviewError(["--stride takes letters out of STRIDE"])
    held = review.setdefault("proposals", [])
    number = ai.last_number(review) + 1
    held.append({"id": f"p-{number}", "kind": "threat", "state": "proposed", "title": args.title, "target": args.target,
                 "stride": sorted(set(letters), key="STRIDE".index), "severity": args.severity, "source": "user",
                 "author": args.by, "at": today(),
                 **{k: getattr(args, k) for k in ("detail", "control", "mitigation") if getattr(args, k)}})
    print(f"proposal p-{number} waits for review")


def _triage(args, review):
    verdicts = {"keep": "kept", "confirm": "confirmed", "reject": "rejected"}
    if args.verdict not in verdicts:
        raise ReviewError([f"verdict is one of {', '.join(verdicts)}"])
    if args.verdict == "reject" and not args.reason:
        raise ReviewError(["rejecting needs --reason"])
    held = {p["id"]: p for p in review.get("proposals", [])}
    for identifier in args.proposals:
        proposal = held.get(identifier)
        if not proposal:
            raise ReviewError([f"no proposal {identifier}"])
        if args.verdict == "confirm" and proposal["kind"] != "threat":
            raise ReviewError([f"{identifier}: only a threat can be confirmed"])
        proposal.update(state=verdicts[args.verdict], by=args.by, triaged=today())
        if args.reason:
            proposal["reason"] = args.reason


def _apply(args, review, cat, before, result):
    if args.command == "answer":
        for key in [args.question, *args.also]:
            set_answer(review, cat, key, args.value, args.note, args.waiting, args.not_applicable, args.by)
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
        _decide(review, {"threat": args.threat, "decision": "dismissed", "reason": args.reason,
                         **({"by": args.by, "at": today()} if args.by else {})})
    elif args.command == "restore":
        removed = False
        for section in ("decisions", "verifications"):
            kept = [d for d in review.get(section, []) if d["threat"] != args.threat]
            removed = removed or len(kept) < len(review.get(section, []))
            if section in review:
                review[section] = kept
        if not removed:
            raise ReviewError([f"{args.threat} has no decision to undo"])
    elif args.command in ("accept", "plan", "done", "verify"):
        _lifecycle(args, review, cat, args.directory, before)
    elif args.command == "sign":
        if args.gate not in "12345" or len(args.gate) != 1:
            raise ReviewError(["gate is 1 to 5"])
        record, blockers = sign(review, result, int(args.gate), args.by)
        if not record:
            raise ReviewError([f"gate {args.gate} cannot be signed yet:", *blockers])
        review["signoffs"] = [x for x in review.get("signoffs", []) if x["gate"] != record["gate"]] + [record]
    elif args.command == "change":
        if args.trigger not in TRIGGERS:
            raise ReviewError([f"trigger is one of {', '.join(TRIGGERS)}"])
        # numbered, so that two changes for the same reason are still told apart
        tag = f"change {len(review.get('changes', [])) + 1}: {args.reason}"
        count, where = (mark_stale(review, args.on, tag, args.older_than)
                        if args.on or args.older_than is not None else (0, set()))
        parts = {i for owner in where for i in (owner, *owner.split("~"))}
        reopened = reopen_decisions(review, Graph(review, cat["classes"]), result["threats"], {*args.on, *parts}, tag)
        redo = {"data": 1, "design": 2}.get(args.trigger)     # the sign-off that has to be given again
        if redo:
            review["signoffs"] = [x for x in review.get("signoffs", []) if x["gate"] != redo]
        review.setdefault("changes", []).append({"trigger": args.trigger, "reason": args.reason, "by": args.by, "at": today(),
                                                 "on": args.on, "facts": count})
        print(f"{count} answer(s) need confirming again, {reopened} decision(s) reopened"
              + (f", gate {redo} to be signed again" if redo else ""))
    elif args.command == "propose":
        _new_proposal(args, review, result)
    elif args.command == "triage":
        _triage(args, review)


def _print_gates(result):
    process = result["process"]
    for g in process["gates"]:
        signed = f" by {g['by']} on {g['at']}" if g["by"] else ""
        print(f"gate {g['gate']} [{g['state']}] {g['title']} ({g['who']}){signed}{': ' + g['why'] if g['why'] else ''}")
    for c in process["criteria"]:
        shown = ", ".join(c["detail"][:4]) + (f" and {len(c['detail']) - 4} more" if len(c["detail"]) > 4 else "")
        print(f"  {'met    ' if c['met'] else 'not met'} {c['id']}. {c['text']}{'' if c['met'] or not shown else ': ' + shown}")


def _print_changes(result):
    changes = result["process"]["changes"]
    if changes is None:
        print("gate 4 has never been signed, so there is nothing to compare with")
        return
    if not any(changes.values()):
        print("no change since gate 4 was signed")
    for kind, ids in changes.items():
        for identifier in ids:
            print(f"  {kind}: {identifier}")


def _run_log(directory, task, record):
    folder = pathlib.Path(directory) / "runs"
    folder.mkdir(exist_ok=True)
    name = f"{datetime.datetime.now().strftime('%Y%m%d-%H%M%S-%f')}-{task}.json"
    (folder / name).write_text(json.dumps(record, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def _file_reply(directory, task, reply, model, documents, material, cat, kb):
    """Check a model's reply and file it: proposals into the review, a decomposition into draft.json."""
    review = load(directory)          # read again: it may have changed while the model was thinking
    _, result = analyse(review, cat, kb, directory)
    if task not in ai.TASKS:
        raise ReviewError([f"unknown task {task}: {', '.join(ai.TASKS)}"])
    data = ai.parse(reply)
    log = {"task": task, "model": model, "prompt": ai.PROMPT_VERSION, "at": today(),
           "documents": [pathlib.Path(d).name for d in documents]}
    if task == "decompose":
        draft, dropped = ai.draft_from(data, cat, *material)
        unplaced = doctables.apply(draft, material[0], cat)     # what the author put in tables needs no model to read
        quotes = [fact["evidence"].get("quote") for section in ("boundaries", "elements", "flows", "data_assets", "calls")
                  for item in draft[section] for fact in item.get("facts", {}).values()]
        unused = doctables.unused(material[0], quotes)
        (pathlib.Path(directory) / "draft.json").write_text(json.dumps(
            {**log, "draft": draft, "dropped": dropped, "unplaced": unplaced, "unused": unused},
            indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        _run_log(directory, task, {**log, "accepted": len(draft["elements"]), "dropped": dropped})
        print(f"draft.json: {len(draft['elements'])} elements, {len(draft['flows'])} flows, {len(dropped)} things dropped, "
              f"{len(unplaced)} table cells or rows not placed, {len(unused)} security sentences not used. "
              "Read it, then run accept-draft.")
        for line in unplaced:
            print(f"not placed: {line}")
        return
    new, dropped = ai.proposals_from(task, data, review, result, cat, model)
    if new:
        review.setdefault("proposals", []).extend(new)
        write(directory, review, cat, kb)
        save(directory, review)
    _run_log(directory, task, {**log, "accepted": len(new), "dropped": dropped})
    print(f"{len(new)} proposal(s) wait for review, {len(dropped)} dropped")
    for p in new:
        print(f"  {p['id']}: {p['title']}")
    for line in dropped:
        print(f"dropped: {line}")


def _ai_command(args, review, cat, kb):
    if args.task not in ai.TASKS:
        raise ReviewError([f"unknown task {args.task}: {', '.join(ai.TASKS)}"])
    if args.command == "ai-ingest":
        text = pathlib.Path(args.reply).read_text(encoding="utf-8")
        _file_reply(args.directory, args.task, text, args.model, args.doc, ai.load_documents(args.doc), cat, kb)
        return
    _, result = analyse(review, cat, kb, args.directory)
    problems = []
    texts, images = ai.load_documents(args.doc, problems)
    for line in problems:
        print(f"note: {line}", file=sys.stderr)
    if images:
        print(f"pictures read: {', '.join(name for name, _, _ in images)}", file=sys.stderr)
    system, user = ai.build_prompt(args.task, review, result, cat, texts, images)
    if args.command == "ai-prompt":
        if ai.is_private(review, args.directory, args.doc):
            raise ReviewError(["the review is private: printing the prompt invites pasting it anywhere. "
                               "Use ai with a self-hosted model"])
        print(system, user, sep="\n\n")
        return
    offered = ai.models()
    entry = offered.get(args.model)
    if not entry:
        raise ReviewError([f"no model {args.model}; there are {', '.join(offered)}"])
    refused = ai.refusal(review, args.directory, entry, args.doc)
    if refused:
        raise ReviewError([f"{args.model} may not see this review: {refused}"])
    reply = ai.call(entry, system, user, images)
    name = f"{args.model} ({entry.get('model', entry['kind'])})"
    if args.out:
        pathlib.Path(args.out).write_text(reply, encoding="utf-8")
        print(f"reply saved; file it with: ai-ingest {args.directory} {args.task} {args.out}")
        return
    try:
        # checked against what the model was given, even if a file changed while it was thinking
        _file_reply(args.directory, args.task, reply, name, args.doc, (texts, images), cat, kb)
    except ReviewError:
        _run_log(args.directory, args.task, {"task": args.task, "model": name, "at": today(), "rejected_reply": reply[:500000]})
        raise


def _accept_draft(args, review, cat, kb):
    path = pathlib.Path(args.directory) / "draft.json"
    if not path.is_file():
        raise ReviewError(["there is no draft.json; run the decompose step first"])
    draft = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(draft, dict) or not isinstance(draft.get("draft"), dict):
        raise ReviewError(["draft.json is not a draft; run the decompose step again"])
    merged, kept = ai.merge_draft(review, draft["draft"], cat, args.replace)
    # what the documents said and the model does not hold stays visible under what was not assessed
    lines = lambda key: [x for x in draft.get(key) or [] if isinstance(x, str)][:80]
    merged["sources"] = [{"files": [x for x in draft.get("documents") or [] if isinstance(x, str)],
                          "unused": lines("unused"), "unplaced": lines("unplaced") + [x for x in kept if "no such call" in x]}]
    merged.setdefault("changes", []).append({"trigger": "design", "reason": f"accepted a draft by {draft.get('model')}",
                                             "by": args.by, "at": today()})
    _, result = write(args.directory, merged, cat, kb)
    save(args.directory, merged)
    path.unlink()
    for line in kept:
        print(line)
    describe(result)


def main(argv=None):
    args = _parser().parse_args(argv)
    try:
        if args.command == "ai-models":
            for name, entry in ai.models().items():
                print(f"{name}: {entry['kind']} {entry.get('model', '')} {'self-hosted' if entry['self_hosted'] else 'hosted'}")
            return 0
        cat, review = catalog(), load(args.directory)
        check_schema(review)
        check_references(review, cat, Graph(review, cat["classes"]))
        if args.command == "validate":
            print("review.json is valid")
            return 0
        kb = KB()
        if args.command == "view":
            json.dump(view(review, cat, kb, args.directory), sys.stdout, ensure_ascii=False)
            return 0
        if args.command in ("gate", "diff"):
            _, result = analyse(review, cat, kb, args.directory)
            (_print_gates if args.command == "gate" else _print_changes)(result)
            return 2 if getattr(args, "check", False) and not result["process"]["good_enough"] else 0
        if args.command in ("ai", "ai-ingest", "ai-prompt"):
            _ai_command(args, review, cat, kb)
            return 0
        if args.command == "accept-draft":
            _accept_draft(args, review, cat, kb)
            return 0
        before = old = None
        if args.command != "run":
            old = analyse(review, cat, kb, args.directory)[1]
            before = {"threats": {t["id"]: t for t in old["threats"]},
                      "questions": {q["id"]: q["text"] for q in old["questions"] if q["type"] == "design"}}
            _apply(args, review, cat, before, old)
        _, result = write(args.directory, review, cat, kb)
        if before is not None:
            save(args.directory, review)  # only after the new facts passed validation
            for t in result["threats"]:
                was = before["threats"].get(t["id"])
                if not was or (was["state"], was["range"]) != (t["state"], t["range"]):
                    old_text = f"{was['state']} {was['range'][0]}-{was['range'][1]}" if was else "new"
                    print(f"  {t['id']}: {old_text} -> {t['state']} {t['range'][0]}-{t['range'][1]}")
        describe(result)
        print(f"report: {pathlib.Path(args.directory) / 'report.html'}")
        return 0
    except ReviewError as error:
        print("review rejected:", *error.errors, sep="\n  ", file=sys.stderr)
        return 1
    except (FileNotFoundError, json.JSONDecodeError, UnicodeDecodeError) as error:
        print(f"cannot read a file: {error}", file=sys.stderr)
        return 1
