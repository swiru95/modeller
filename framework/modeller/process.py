"""The review process: where each threat is in its life, the five sign-offs, and when a review is good enough."""
import datetime
import hashlib
import json
import os
import pathlib

from .engine import BANDS
from .graph import excluded, trusted, value_of

GATES = {
    1: ("Objectives confirmed", "business owner"),
    2: ("The model matches the system", "system owner"),
    3: ("Every proposal kept or rejected", "reviewer"),
    4: ("Decisions and accepted risk", "risk owner"),
    5: ("Evidence checked", "reviewer"),
}
SERIOUS = ("High", "Critical")
# states in which a threat asks nothing more of anyone before sign-off
SETTLED = ("rejected", "covered", "verified", "accepted", "planned")
PLANS = ("mitigate", "eliminate", "transfer")
# what the extension writes into a new review until somebody says what the system is for
PLACEHOLDER_PURPOSE = "Describe what the system is for."


def today():
    return os.environ.get("TM_TODAY") or datetime.date.today().isoformat()


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


def file_digest(path):
    return hashlib.sha256(pathlib.Path(path).read_bytes()).hexdigest()


def artifact_holds(record, value, directory):
    """The artifact is still there, unchanged, and still about the same value. Fails closed without a folder."""
    if directory is None:
        return False
    path = pathlib.Path(directory) / record["file"]
    return path.is_file() and file_digest(path) == record["sha256"] and record.get("value") == _plain(value)


def _plain(value):
    return ",".join(value) if isinstance(value, list) else value


def state_of(threat, decision, record, directory):
    """(state, why it is there when that is not obvious)."""
    if threat["status"] == "dismissed":
        return "rejected", None
    covered = threat["status"] == "mitigated"
    # a covered threat rests on current facts, so only its evidence can be out of date; anything else rests on the decision
    changed = (record or {}).get("stale") if covered else (decision or {}).get("stale") or (record or {}).get("stale")
    if changed:
        return "reopened", f"decided before something changed: {changed}"
    kind = (decision or {}).get("decision")
    fact = threat.get("fact") or {}
    # an acceptance or a plan stands over an old answer only if it was taken knowing that very answer was old
    if fact.get("stale") and not (kind in ("accepted", *PLANS) and decision.get("over") == fact["stale"]):
        return "reopened", f"may be out of date: {fact['stale']}"
    if threat["status"] == "mitigated":
        if fact.get("source") == "derived":
            return "verified", "the service guarantees it"
        if record:
            if artifact_holds(record, threat["value"], directory):
                return "verified", f"{record['file']}, checked by {record['by']} on {record['at']}"
            return "reopened", f"the evidence in {record['file']} changed, is gone, or was about another value"
        return "covered", None
    if record:
        return "reopened", "it was verified, and the facts no longer show the control"
    if kind == "accepted":
        if decision["expires"] < today():
            return "reopened", f"the acceptance expired on {decision['expires']}"
        if BANDS.index(threat["range"][1]) > BANDS.index(decision["band"]):
            return "reopened", f"accepted at {decision['band']}, and it could now be {threat['range'][1]}"
        return "accepted", f"accepted by {decision['by']} until {decision['expires']}"
    if kind in PLANS:
        if decision.get("done"):
            return "reopened", "reported done, but the facts do not show it"
        if decision["due"] < today():
            return "reopened", f"overdue: {decision['owner']} was to {kind} it by {decision['due']}"
        return "planned", f"{kind}: {decision['owner']}, due {decision['due']}"
    return threat["status"], None


def apply_states(review, found, directory=None):
    """Put the recorded decisions and evidence on each threat."""
    decisions = {d["threat"]: d for d in review.get("decisions", [])}
    records = {v["threat"]: v for v in review.get("verifications", [])}
    suggestions = {}
    for p in review.get("proposals", []):
        if p["kind"] == "mitigation" and p["state"] in ("kept", "confirmed"):
            suggestions.setdefault(p.get("threat"), []).append(p)
    for t in found:
        decision = decisions.get(t["id"])
        if decision:
            t["decision"] = decision
        t["state"], t["state_note"] = state_of(t, decision, records.get(t["id"]), directory)
        t["suggestions"] = suggestions.get(t["id"], [])
    return found


# ---------- what each sign-off covers ----------
def _fingerprint(gate, review):
    if gate == 1:
        assets = [(a["id"], _plain(value_of(a.get("facts", {}).get("classification")))) for a in review["data_assets"]]
        return digest([review["objectives"], sorted(assets)])
    if gate == 2:
        keys = ("id", "class", "type", "boundary", "parent", "component_types", "service", "in_scope",
                "source", "target", "data", "data_direction")
        shape = [sorted(json.dumps({k: x[k] for k in keys if k in x}, sort_keys=True) for x in review[section])
                 for section in ("boundaries", "elements", "data_assets", "flows", "relations")]
        return digest(shape)
    if gate == 3:
        return digest(sorted((p["id"], p["state"]) for p in review.get("proposals", []) if p["state"] != "rejected"))
    return digest(None)     # 4 keeps a baseline instead, 5 follows the evidence


def baseline(found):
    """What gate 4 signs: the state and the two risks of every threat."""
    return {t["id"]: [t["state"], t["floor"], t["range"][1]] for t in found}


def differences(signed, found):
    """What moved since the last signed baseline, or None when nothing was ever signed."""
    if signed is None:
        return None
    level = lambda band: BANDS.index(band) if band else -1
    out = {"new": [], "higher": [], "reopened": [], "accepted": [], "dismissed": [], "lower": [], "gone": []}
    for t in found:
        was = signed.get(t["id"])
        if t["state"] == "reopened" and (was is None or was[0] != "reopened"):
            out["reopened"].append(t["id"])     # one that was already reopened when signed has been signed over
        if was is None:
            if t["state"] not in ("rejected", "covered", "verified"):
                out["new"].append(t["id"])
            continue
        state, floor, worst = was
        live = t["state"] not in ("rejected", "covered", "verified")
        if state in ("accepted", "planned") and t["state"] in ("open", "conditional", "assumed"):
            out["reopened"].append(t["id"])     # the decision that was signed has been taken back
        if t["state"] == "rejected" and state != "rejected":
            out["dismissed"].append(t["id"])
        if live and (level(t["floor"]) > level(floor) or level(t["range"][1]) > level(worst)
                     or state in ("rejected", "covered", "verified")):
            out["higher"].append(t["id"])
        elif level(t["floor"]) < level(floor) or level(t["range"][1]) < level(worst):
            out["lower"].append(t["id"])
        if t["state"] == "accepted" and state != "accepted":
            out["accepted"].append(t["id"])
    present = {t["id"] for t in found}
    # gone while it still needed something: a waiver, a rejected proposal or a changed drawing took it off the list
    out["gone"] = [i for i, was in signed.items() if i not in present and was[0] not in ("rejected", "covered", "verified")]
    return out


def _undetermined(review):
    """What gate 1 still needs before anyone can confirm the objectives."""
    missing = [f"objectives: {name.replace('_', ' ')}" for name in ("criticality", "threat_actors")
               if name not in review["objectives"]]
    purpose = review["objectives"].get("business_purpose", "").strip()
    if not purpose or purpose == PLACEHOLDER_PURPOSE:
        missing.append("objectives: business purpose")
    for a in review["data_assets"]:
        fact = a.get("facts", {}).get("classification")
        if not excluded(fact) and (value_of(fact) is None or not trusted(fact)):
            missing.append(f"classification of {a['name']}")
    return missing


def _settled(threat):
    """Nothing more is asked of anyone. A dismissal counts only when somebody put their name to it."""
    return threat["state"] in SETTLED and (threat["state"] != "rejected" or bool(threat["decision"].get("by")))


def _unsettled(found, questions):
    """Threats that are still only possible at High or Critical, with nobody deciding or chasing them."""
    asked = {q["id"] for q in questions if q.get("waiting") and q.get("asked_by")}
    out = []
    for t in found:
        worst = t["range"][1]
        unnamed = t["state"] == "rejected" and not _settled(t)
        if unnamed and t.get("stake") in SERIOUS:
            out.append(t["id"])
            continue
        if t["state"] in SETTLED or worst not in SERIOUS or t["floor"] == worst:
            continue
        if worst == "High" and t["decides"] and set(t["decides"]) <= asked:
            continue
        out.append(t["id"])
    return out


def _unnamed_waivers(review):
    """Answers that take something out of the analysis with nobody's name on them."""
    held = [(x["id"], x.get("facts", {})) for s in ("boundaries", "elements", "flows", "data_assets") for x in review[s]]
    held += list(review.get("call_facts", {}).items())
    return [f"{owner}.{name} is marked not applicable by nobody"
            for owner, facts in held for name, fact in facts.items() if excluded(fact) and not fact.get("by")]


def _unverified(found):
    return [t["id"] for t in found if t["state"] == "reopened" and t.get("stake") in SERIOUS
            or t["state"] == "covered" and t.get("stake") in SERIOUS]


def assess(review, found, questions):
    """(the five gates, the seven exit criteria, what changed since gate 4)."""
    signed = {s["gate"]: s for s in review.get("signoffs", [])}
    changes = differences((signed.get(4) or {}).get("baseline"), found)
    pending = [p["id"] for p in review.get("proposals", []) if p["state"] == "proposed"]
    missing = _undetermined(review)
    unsettled = _unsettled(found, questions) + _unnamed_waivers(review)
    undecided = [t["id"] for t in found if t["floor"] in SERIOUS and not _settled(t)]
    uncheckable = [d["threat"] for d in review.get("decisions", []) if d["decision"] in PLANS and not d.get("check")
                   and any(t["id"] == d["threat"] and (t.get("stake") in SERIOUS or t["range"][1] in SERIOUS) for t in found)]
    unverified = _unverified(found)

    def lapsed(number):
        """Why a signature no longer stands, or None."""
        record = signed[number]
        if number in (1, 2) and record["fingerprint"] != _fingerprint(number, review):
            return "what was signed has changed"
        if number == 1 and missing:
            return "some of it needs confirming again"
        if number == 3 and (pending or record["fingerprint"] != _fingerprint(3, review)):
            return "the proposals have changed"
        if number == 4:
            open_again = [str(g) for g in (1, 2, 3) if g not in valid]
            if open_again:
                return f"gate {', '.join(open_again)} no longer signed"
            moved = [f"{len(changes[k])} {k}" for k in ("new", "higher", "reopened", "accepted", "dismissed", "gone") if changes[k]]
            return f"since it was signed: {', '.join(moved)}" if moved else None
        if number == 5 and 4 not in valid:
            return "gate 4 no longer signed"
        if number == 5 and unverified:
            return f"covered threats without evidence: {len(unverified)}"
        return None

    gates = []
    valid = set()
    for number, (title, who) in GATES.items():
        record = signed.get(number)
        why = lapsed(number) if record else None
        if record and not why:
            valid.add(number)
        blockers = []
        if number == 1:
            blockers = missing
        elif number == 3:
            blockers = [f"proposal {p} is waiting" for p in pending] + ([] if 2 in valid else ["gate 2 is not signed"])
        elif number == 4:
            blockers = [f"gate {g} is not signed" for g in (1, 2, 3) if g not in valid]
            blockers += [f"{label}: {len(ids)}" for ids, label in (
                (unsettled, "threats still only possible at High or Critical"), (undecided, "confirmed High or Critical without a decision"),
                (pending, "proposals waiting"), (uncheckable, "mitigations that do not say how they are checked")) if ids]
        elif number == 5:
            blockers = ([] if 4 in valid else ["gate 4 is not signed"]) + (
                [f"covered High or Critical threats without evidence: {len(unverified)}"] if unverified else [])
        gates.append({"gate": number, "title": title, "who": who, "blockers": blockers,
                      "state": "lapsed" if why else "signed" if record else "open", "why": why,
                      "by": record["by"] if record else None, "at": record["at"] if record else None})

    def criterion(number, text, met, detail=()):
        return {"id": number, "text": text, "met": bool(met), "detail": list(detail)}

    criteria = [
        criterion(1, "A named person answered purpose, criticality, attackers and every data classification",
                  1 in valid and not missing, missing or ([] if 1 in valid else ["gate 1 is not signed"])),
        criterion(2, "The model is confirmed, and what was not assessed has been read", 2 in valid,
                  [] if 2 in valid else ["gate 2 is not signed"]),
        criterion(3, "No Critical or High is merely possible without an answer, a decision or a named person asked",
                  not unsettled, unsettled),
        criterion(4, "Every confirmed High or Critical has a decision with an owner", not undecided, undecided),
        criterion(5, "No proposal is waiting", not pending, pending),
        criterion(6, "Every mitigation of a High or Critical says how it is checked", not uncheckable, uncheckable),
        criterion(7, "The risk owner has signed, and nothing has risen since", 4 in valid,
                  [] if 4 in valid else ["gate 4 is not signed or has lapsed"]),
    ]
    return gates, criteria, changes


def kept_by_model(review):
    """How much of what each model proposed was kept."""
    out = {}
    for p in review.get("proposals", []):
        if p["source"] == "ai":
            row = out.setdefault(p.get("model", "?"), {"proposed": 0, "kept": 0, "rejected": 0})
            row["proposed"] += 1
            row["kept"] += p["state"] in ("kept", "confirmed")
            row["rejected"] += p["state"] == "rejected"
    return out


def sign(review, result, gate, by):
    """The record to store for a signature, or the reasons it cannot be given."""
    status = next(g for g in result["process"]["gates"] if g["gate"] == gate)
    if status["blockers"]:
        return None, status["blockers"]
    record = {"gate": gate, "by": by, "at": today(), "fingerprint": _fingerprint(gate, review)}
    if gate == 4:
        record["baseline"] = baseline(result["threats"])
    return record, []
