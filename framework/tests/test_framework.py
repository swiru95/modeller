"""Run: python -m unittest discover -s framework/tests   (with the data-schema virtualenv)"""
import contextlib
import copy
import io
import json
import random
import pathlib
import shutil
import sys
import tempfile
import unittest

FRAMEWORK = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(FRAMEWORK))

from modeller import cli  # noqa: E402
from modeller.engine import BANDS, objects  # noqa: E402
from modeller.graph import Graph  # noqa: E402
from modeller.kb import KB  # noqa: E402
from modeller.model import ReviewError, catalog, load  # noqa: E402
from modeller.report import render  # noqa: E402
from modeller.results import analyse  # noqa: E402

EXAMPLE = FRAMEWORK.parent / "reviews" / "reference-aws"
CAT, KNOWLEDGE, BASE = catalog(), KB(), load(EXAMPLE)
IMPLIED = ("order-worker~sqs.authentication",)


def run(review):
    return analyse(copy.deepcopy(review), CAT, KNOWLEDGE)[1]


def by_id(items):
    return {i["id"]: i for i in items}


def answered(pairs, review=BASE):
    review = copy.deepcopy(review)
    for key, value in pairs:
        cli.set_answer(review, CAT, key, value, "test")
    return review


def safe_values():
    safe = {r["property"]: r["recommend"] for r in CAT["rules"]}
    safe.update(criticality="medium", threat_actors="external", multi_tenant="no", reachable_from="internal",
                classification="confidential", categories="personal", availability_need="medium", deletion_protection="enabled",
                waf_mode="block")
    return safe


def fully_answered():
    """The example with every missing or unconfirmed fact settled with a safe value."""
    review, safe = copy.deepcopy(BASE), safe_values()
    for _ in range(3):  # an answer can bring up a follow-up question
        for q in run(review)["questions"]:
            if q["type"] != "design":
                value = next((r["recommend"] for r in CAT["rules"]
                              if r["property"] == q["property"] and r["recommend"] in q["values"]), None)
                cli.set_answer(review, CAT, q["id"], value or safe[q["property"]], "test")
    return review


def fact(value, source="user"):
    return {"value": value, "status": "known", "source": source}


def small(elements, flows, boundaries=(), data="confidential", **extra):
    """A minimal review: one asset on every flow, an actor on the internet."""
    return {
        "schema_version": "0.1.0", "review": {"id": "small", "name": "Small", "private": False},
        "objectives": {"business_purpose": "test"},
        "boundaries": [{"id": "internet", "type": "internet", "name": "Internet"},
                       {"id": "acct", "type": "account", "name": "Account"}, *boundaries],
        "elements": [{"id": "anyone", "class": "actor", "name": "Anyone", "boundary": "internet"}, *elements],
        "data_assets": [{"id": "records", "name": "Records", "facts": {"classification": fact(data)}}],
        "flows": [{"id": f"f{n}", "source": s, "target": t, "data": ["records"], "data_direction": "both"}
                  for n, (s, t) in enumerate(flows)],
        "relations": [], **extra,
    }


def bucket(public="yes", authentication="none"):
    review = small([{"id": "bkt", "class": "data_store", "name": "Bucket", "boundary": "acct", "service": "aws:s3",
                     "facts": {"public_access": fact(public)}}], [("anyone", "bkt")])
    review["call_facts"] = {"anyone~bkt": {"authentication": fact(authentication)}}
    return review


class Catalog(unittest.TestCase):
    def test_every_reference_exists_in_the_knowledge_base(self):
        for rule in CAT["rules"]:
            for ref in rule["refs"]:
                self.assertIn(ref, KNOWLEDGE.threats, rule["id"])
            for key, refs in rule["checks"].items():
                for ref in refs:
                    self.assertIsNotNone(KNOWLEDGE.check(key, ref), f"{rule['id']}: {ref}")

    def test_rules_match_the_properties_and_stride_letters(self):
        classes = CAT["classes"]["classes"]
        kinds = {"call": ["call"], "hop": ["flow"]}
        for rule in CAT["rules"]:
            where = rule.get("where", {})
            for kind in kinds.get(rule["on"]) or where.get("class") or [f"boundary:{t}" for t in where["type"]]:
                definition = CAT["properties"][kind][rule["property"]]
                self.assertTrue(set(rule["ok"]) <= set(definition["values"]), rule["id"])
                self.assertTrue(set(definition["values"]) <= set(definition["labels"]), rule["id"])
                self.assertIn(rule["recommend"], rule["ok"], rule["id"])
                if kind in classes:
                    self.assertTrue(set(rule["stride"]) <= set(classes[kind]["stride"]), rule["id"])
        self.assertEqual(len({r["id"] for r in CAT["rules"]}), len(CAT["rules"]))


class Example(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = run(BASE)

    def test_gaps_seen_in_the_diagram_become_questions(self):
        ids = {q["id"] for q in self.result["questions"]}
        for expected in ("design:identity-provider", "design:secrets-store", "design:admin-path", "objectives.threat_actors",
                         "design:workload-identity", "design:queue:order-worker~sqs", "orders.classification",
                         "rds.encryption_at_rest", "sqs.encryption_at_rest", "customer~order-api.authentication",
                         "rds.public_access", "rds.network_restriction"):
            self.assertIn(expected, ids)

    def test_one_connection_has_one_transit_threat(self):
        ids = {t["id"] for t in self.result["threats"] if t["rule"] == "transit"}
        self.assertIn("transit:f-worker-vpce", ids)
        self.assertNotIn("transit:f-vpce-sqs", ids)
        self.assertNotIn("transit:f-svc-api", ids)

    def test_what_the_service_guarantees_is_not_asked(self):
        self.assertNotIn(IMPLIED[0], {q["id"] for q in self.result["questions"]})

    def test_similar_questions_offer_the_same_choices(self):
        questions = by_id(self.result["questions"])
        for q in questions.values():
            for other in q["similar"]:
                self.assertEqual(questions[other]["values"], q["values"], q["id"])
        self.assertNotIn("rds.admin_access", questions["eks.admin_access"]["similar"])

    def test_the_explanation_matches_the_case_being_scored(self):
        threats = by_id(self.result["threats"])
        self.assertIn("reachable from the internet", threats["queue-access:sqs"]["why"])
        self.assertNotIn("data)", threats["flood:order-api"]["why"])

    def test_omissions_are_listed(self):
        names = {n["name"] for n in self.result["not_assessed"]}
        self.assertIn("AWS WAF", names)
        self.assertIn("Order Service", names)

    def test_controls_and_mitigations(self):
        controls = by_id(self.result["controls"])
        self.assertEqual(controls["f-customer-alb.encryption_in_transit"]["type"], "assumed")
        self.assertTrue(controls["alb.protected_by.waf"]["covers"])
        self.assertLess(len(self.result["mitigations"]), len([t for t in self.result["threats"] if t["status"] != "mitigated"]))
        for m in self.result["mitigations"]:
            self.assertLessEqual(BANDS.index(m["after"]), BANDS.index(m["before"]), m["id"])


class NoFalseReassurance(unittest.TestCase):
    """Each of these was a way the tool could look safer than the facts allow."""

    def test_a_hard_coded_secret_behind_a_public_api_is_not_merely_medium(self):
        review = answered([("order-api.secrets_handling", "in_code_or_env"), ("orders.classification", "regulated"),
                           ("customer~order-api.authentication", "none")])
        self.assertGreaterEqual(BANDS.index(by_id(run(review)["threats"])["secrets:order-api"]["band"]), BANDS.index("High"))

    def test_securing_one_link_does_not_hide_the_path_through_the_application(self):
        review = answered([("order-worker~rds.authentication", "cloud_iam"), ("order-worker~rds.authorisation", "fine_grained"),
                           ("f-worker-rds.encryption_in_transit", "tls"), ("rds.network_restriction", "callers_only"),
                           ("rds.admin_access", "named_audited")])
        ends = [p["nodes"][-2:] for p in run(review)["attack_paths"]]
        self.assertIn(["order-worker", "rds"], ends)

    def test_internal_data_still_has_paths(self):
        self.assertTrue(run(answered([("orders.classification", "internal")]))["attack_paths"])

    def test_a_drawing_is_not_proof(self):
        self.assertEqual(by_id(run(BASE)["threats"])["public-store:rds"]["status"], "assumed")
        confirmed = by_id(run(answered([("rds.public_access", "no")]))["threats"])["public-store:rds"]
        self.assertEqual((confirmed["status"], confirmed["band"]), ("mitigated", "Low"))

    def test_outside_input_reaches_past_the_first_element(self):
        elements = ("order-api", "order-worker", "rds")
        private = answered([("subnet-private.internet_route", "no"), ("subnet-data.internet_route", "no")])
        confirmed = Graph(private, CAT["classes"])
        self.assertEqual([confirmed.exposure(i) for i in elements], ["internet", "partner", "partner"])
        # a "private" read from the drawing rules nothing out for the worst case
        drawn_only = Graph(BASE, CAT["classes"])
        self.assertEqual([drawn_only.exposure(i) for i in elements], ["internet", "internet", "internet"])

    def test_a_public_subnet_exposes_what_is_in_it(self):
        subnet = {"id": "net", "type": "subnet", "parent": "acct", "name": "Net", "facts": {"internet_route": fact("yes")}}
        store = {"id": "db", "class": "data_store", "name": "DB", "boundary": "net"}
        review = small([{"id": "app", "class": "compute", "name": "App", "boundary": "acct"}, store],
                       [("anyone", "app"), ("app", "db")], boundaries=[subnet])
        self.assertEqual(Graph(review, CAT["classes"]).exposure("db"), "internet")
        store["facts"] = {"network_restriction": fact("callers_only")}
        self.assertEqual(Graph(review, CAT["classes"]).exposure("db"), "partner")

    def test_people_identities_suppliers_and_processes_get_threats(self):
        elements = [{"id": i, "class": c, "name": i, "boundary": "acct"} for i, c in
                    (("role", "identity"), ("vendor", "external_system"), ("ordering", "process"))]
        rules = {t["rule"] for t in run(small(elements, [("anyone", "vendor"), ("vendor", "ordering")]))["threats"]}
        for expected in ("account-takeover-user", "user-repudiation", "identity-privilege", "third-party", "business-logic"):
            self.assertIn(expected, rules)

    def test_card_data_raises_the_impact_whatever_it_is_labelled(self):
        review = bucket()
        review["data_assets"][0]["facts"] = {"classification": fact("internal"), "categories": fact(["payment_card"])}
        self.assertEqual(Graph(review, CAT["classes"]).data_level({"records"})[0], "regulated")

    def test_leaving_something_out_needs_a_reason(self):
        for change in (lambda r: r["elements"][1].update(in_scope=False),
                       lambda r: r["elements"][1].update(facts={"backup": {"status": "not_applicable", "source": "user"}})):
            review = bucket()
            change(review)
            with self.assertRaises(ReviewError):
                run(review)
        review = bucket()
        review["elements"][1]["facts"]["backup"] = {"status": "not_applicable", "source": "user", "reason": "rebuilt from source"}
        result = run(review)
        self.assertNotIn("data-loss:bkt", by_id(result["threats"]))
        self.assertTrue(any("rebuilt from source" in n["why"] for n in result["not_assessed"]))


def comp(i, **extra):
    return {"id": i, "class": "compute", "name": i, "boundary": "acct", **extra}


def store(i, **facts):
    return {"id": i, "class": "data_store", "name": i, "boundary": "acct", "facts": {k: fact(v) for k, v in facts.items()}}


class FoundByVerification(unittest.TestCase):
    """Defects an independent review found after the first round of fixes."""

    def public_entry(self):
        net = {"id": "net", "type": "subnet", "parent": "acct", "name": "Net", "facts": {"internet_route": fact("yes")}}
        review = small([{"id": "lb", "class": "network", "name": "LB", "boundary": "net", "component_types": ["load_balancer"]},
                        comp("app"), store("db")], [("lb", "app"), ("app", "db")], boundaries=[net])
        review["elements"] = [e for e in review["elements"] if e["id"] != "anyone"]
        return review

    def test_an_entry_point_without_a_drawn_caller_is_still_an_entry_point(self):
        result = run(self.public_entry())
        threats = by_id(result["threats"])
        for expected in ("injection:app", "flood:app", "spoof-external:lb~app", "authorisation:lb~app", "transit:f0"):
            self.assertIn(expected, threats)
        self.assertEqual(threats["injection:app"]["range"][1], "Critical")
        self.assertIn("LB", by_id(result["questions"])["design:callers"]["text"])
        behind_service = small([{"id": "svc", "class": "network", "name": "Svc", "boundary": "acct", "component_types": ["k8s_service"]},
                                comp("app")], [("svc", "app")])
        self.assertIn("transit:f0", by_id(run(behind_service)["threats"]))

    def test_read_only_requests_still_carry_input(self):
        review = small([comp("app"), store("db")], [("anyone", "app"), ("app", "db")])
        for flow in review["flows"]:
            flow["data_direction"] = "target_to_source"
        self.assertIn("injection:app", by_id(run(review)["threats"]))
        self.assertEqual(Graph(review, CAT["classes"]).exposure("db"), "partner")

    def test_what_would_crash_later_is_refused_now(self):
        loop = [{"id": "a", "type": "vpc", "name": "a", "parent": "b"}, {"id": "b", "type": "vpc", "name": "b", "parent": "a"}]
        for change in (lambda r: r["boundaries"].extend(loop),
                       lambda r: r["elements"][1].update(service="aws"),
                       lambda r: r["elements"][1]["facts"].update(backup=fact(["tested"])),
                       lambda r: r["data_assets"][0]["facts"].update(categories=fact("payment_card")),
                       lambda r: r["elements"][1]["facts"].update(backup=fact("tested", "derived"))):
            review = bucket()
            change(review)
            with self.assertRaises(ReviewError):
                run(review)

    def test_large_and_tightly_connected_models_finish_quickly(self):
        import random
        import time
        ns = {"id": "ns", "type": "namespace", "parent": "acct", "name": "ns"}
        pods = [comp(f"pod{i}", boundary="ns") for i in range(30)]
        pods = [{**p, "boundary": "ns"} for p in pods]
        others = [comp(f"c{i}") if i % 3 else store(f"c{i}") for i in range(70)]
        names = [e["id"] for e in pods + others]
        random.seed(1)
        flows = [("anyone", "pod0")] + [tuple(random.sample(names, 2)) for _ in range(250)]
        review = small(pods + others, flows, boundaries=[ns])
        start = time.time()
        graph, result = analyse(review, CAT, KNOWLEDGE)
        render(graph, CAT, KNOWLEDGE, result)
        self.assertLess(time.time() - start, 30)

    def test_guesses_cannot_lower_a_score(self):
        guess = lambda value: {"value": value, "status": "inferred", "source": "ai_extracted", "evidence": {"note": "guess"}}
        review = copy.deepcopy(BASE)
        review["data_assets"][0]["facts"] = {"classification": guess("public")}
        self.assertTrue(run(review)["attack_paths"])
        base = by_id(run(BASE)["threats"])["injection:order-api"]["band"]
        review = copy.deepcopy(BASE)
        review["call_facts"] = {"customer~order-api": {"authentication": guess("sso_mfa")}}
        self.assertEqual(by_id(run(review)["threats"])["injection:order-api"]["band"], base)
        review = copy.deepcopy(BASE)
        next(e for e in review["elements"] if e["id"] == "rds")["facts"]["backup"] = {
            "status": "not_applicable", "source": "ai_extracted", "reason": "guess", "evidence": {"note": "guess"}}
        result = run(review)
        self.assertIn("data-loss:rds", by_id(result["threats"]))
        self.assertIn("rds.backup", by_id(result["questions"]))

    def test_each_weakness_alone_opens_a_path(self):
        def paths(extra_facts, target="app", element_types=()):
            review = fully_answered()
            key, value = extra_facts
            cli.set_answer(review, CAT, key, value, "test")
            return run(review)["attack_paths"]
        self.assertEqual(paths(("orders.classification", "confidential")), [])
        for weakness in (("customer.credential_strength", "password"), ("order-api.secrets_handling", "in_code_or_env"),
                         ("order-api.input_validation", "none"), ("aws.admin_mfa", "none"),
                         ("order-api.workload_identity", "static_keys")):
            self.assertTrue(paths(weakness), weakness)

    def test_one_connections_answer_leaves_the_others_alone(self):
        review = small([{"id": "svc", "class": "network", "name": "Svc", "boundary": "acct", "component_types": ["k8s_service"]},
                        comp("x"), comp("y"), comp("app")], [("x", "svc"), ("y", "svc"), ("svc", "app")])
        after = by_id(run(answered([("f0.encryption_in_transit", "tls")], review))["threats"])
        self.assertEqual([after[f"transit:{f}"]["status"] for f in ("f0", "f1")], ["mitigated", "conditional"])
        after = by_id(run(answered([("f0.encryption_in_transit", "tls"), ("f1.encryption_in_transit", "none")], review))["threats"])
        self.assertEqual([after[f"transit:{f}"]["status"] for f in ("f0", "f1")], ["mitigated", "open"])

    def test_unanswered_categories_are_not_taken_as_harmless(self):
        result = run(answered([("orders.classification", "public")]))
        self.assertTrue(result["attack_paths"])
        self.assertTrue(by_id(result["questions"])["orders.categories"]["threats"])
        self.assertFalse(run(answered([("orders.classification", "public"), ("orders.categories", "none")]))["attack_paths"])

    def test_bad_input_from_a_legitimate_user_is_a_path(self):
        review = fully_answered()
        cli.set_answer(review, CAT, "order-worker.input_validation", "none", "test")
        self.assertIn(["customer", "order-api", "order-worker", "rds"], [p["nodes"] for p in run(review)["attack_paths"]])

    def test_no_route_from_outside_that_needs_to_be_inside_first(self):
        review = fully_answered()
        cli.set_answer(review, CAT, "rds.network_restriction", "network", "test")
        self.assertEqual(run(review)["attack_paths"], [])
        cli.set_answer(review, CAT, "rds.network_restriction", "callers_only", "test")
        cli.set_answer(review, CAT, "order-worker.secrets_handling", "in_code_or_env", "test")
        self.assertNotIn(["attacker", "rds"], [p["nodes"] for p in run(review)["attack_paths"]])

    def test_drawing_the_missing_caller_later_does_not_break_the_review(self):
        review = answered([("lb~app.authentication", "token")], self.public_entry())
        review["elements"].append({"id": "anyone", "class": "actor", "name": "Anyone", "boundary": "internet"})
        review["flows"].append({"id": "f9", "source": "anyone", "target": "lb", "data": ["records"]})
        result = run(review)
        self.assertIn("spoof-external:anyone~app", by_id(result["threats"]))
        self.assertTrue(any("no longer has" in n["why"] for n in result["not_assessed"]))

    def test_a_public_load_balancer_is_an_entry_even_with_an_internal_caller_drawn(self):
        review = self.public_entry()
        review["elements"].append(comp("monitor"))
        review["flows"].append({"id": "f9", "source": "monitor", "target": "lb", "data": ["records"]})
        self.assertEqual(by_id(run(review)["threats"])["injection:app"]["range"][1], "Critical")

    def test_answering_the_objectives_changes_the_scores(self):
        before = {t["id"]: t["score"] for t in run(BASE)["threats"]}
        review = answered([("objectives.criticality", "critical"), ("objectives.threat_actors", "external,insider")])
        self.assertEqual(review["objectives"]["threat_actors"], ["external", "insider"])
        self.assertGreater(sum(t["score"] > before[t["id"]] for t in run(review)["threats"]), 10)
        with self.assertRaises(ReviewError):
            answered([("objectives.criticality", "enormous")])

    def test_a_resolution_does_not_hide_a_new_gap(self):
        review = small([comp("app")], [])
        text = by_id(run(review)["questions"])["design:callers"]["text"]
        review["resolved"] = [{"question": "design:callers", "note": "internal only", "text": text}]
        self.assertNotIn("design:callers", by_id(run(review)["questions"]))
        review["elements"].append(store("db2"))
        self.assertIn("design:callers", by_id(run(review)["questions"]))

    def test_answering_a_connection_covers_all_of_its_hops(self):
        review = copy.deepcopy(BASE)
        next(f for f in review["flows"] if f["id"] == "f-vpce-sqs")["facts"] = {"encryption_in_transit": fact("none")}
        self.assertEqual(by_id(run(review)["threats"])["transit:f-worker-vpce"]["status"], "open")
        review = answered([("f-worker-vpce.encryption_in_transit", "tls")], review)
        self.assertEqual(by_id(run(review)["threats"])["transit:f-worker-vpce"]["status"], "mitigated")

    def test_only_these_rules_can_never_exceed_medium(self):
        """Gaps in detection and record keeping, and what needs access inside already. Anything else is a bug."""
        import itertools
        from modeller.engine import _score
        capped = set()
        for rule in CAT["rules"]:
            where = rule.get("where", {})
            kind = {"call": "call", "hop": "flow"}.get(rule["on"]) or (where.get("class") or [f"boundary:{t}" for t in where["type"]])[0]
            top = max(BANDS.index(_score(rule, v, {"exposure": e, "authn": a, "data": d, "privilege": "unknown",
                                                    "blast_radius": "unknown", "compensating": "none", **rule.get("context", {})}, False)["band"])
                      for v, e, a, d in itertools.product(CAT["properties"][kind][rule["property"]]["values"],
                                                          ["internet", "partner", "internal"], ["none", "single"],
                                                          ["unknown" if rule.get("data") == "none" else "regulated"]))
            if top <= BANDS.index("Medium"):
                capped.add(rule["id"])
        self.assertEqual(capped, {"store-audit", "queue-block", "edge-logs", "endpoint-exfil", "log-read", "log-tamper",
                                  "cluster-audit", "account-audit", "network-audit"})

    def test_cut_lists_and_unruled_boundaries_are_said_out_loud(self):
        stores = [store(f"db{i}") for i in range(20)]
        tenant = {"id": "ten", "type": "tenant", "name": "Tenant"}
        review = small([comp("app"), *stores], [("anyone", "app")] + [("app", s["id"]) for s in stores], boundaries=[tenant])
        result = run(review)
        why = " ".join(n["why"] for n in result["not_assessed"])
        self.assertEqual(len(result["attack_paths"]), 12)
        self.assertIn("highest rated of", why)
        self.assertIn("tenant boundary", why)

    def test_one_answer_is_not_offered_across_kinds_of_caller(self):
        questions = by_id(run(BASE)["questions"])
        self.assertNotIn("order-api~order-worker.authentication", questions["customer~order-api.authentication"]["similar"])


class MissingFacts(unittest.TestCase):
    def test_removing_any_fact_raises_its_question_and_reopens_its_threats(self):
        complete = fully_answered()
        full = run(complete)
        for status in ("conditional", "open", "assumed"):
            self.assertEqual(full["summary"]["status"][status], 0, status)
        keys = [q["id"] for q in run(BASE)["questions"] if q["type"] == "missing"]
        self.assertGreater(len(keys), 60)
        for key in keys:
            review = copy.deepcopy(complete)
            if key.startswith("objectives."):
                del review["objectives"][key.split(".", 1)[1]]
            else:
                target, name, later, _ = cli.holders(review, CAT, key)
                for facts in [target, *later]:
                    facts.pop(name, None)
            result = run(review)
            self.assertIn(key, {q["id"] for q in result["questions"]}, key)
            after = by_id(result["threats"])
            for threat in (t for t in full["threats"] if t["key"] == key):
                self.assertEqual(after[threat["id"]]["status"], "conditional", key)


def answer_round(review, pick):
    """Answer every round-1 fact with pick(question) until the round is empty."""
    for _ in range(5):  # an answer can bring up a follow-up fact that now decides a Critical
        asked = [q for q in run(review)["questions"] if q["tier"] == 1 and q["type"] != "design"]
        if not asked:
            return review
        for q in asked:
            cli.set_answer(review, CAT, q["id"], pick(q), "test")
    raise AssertionError("round 1 does not end")


def safest(question):
    safe = safe_values()
    return next((r["recommend"] for r in CAT["rules"]
                 if r["property"] == question["property"] and r["recommend"] in question["values"]), None) or safe[question["property"]]


def riskiest(question):
    by_name = {"criticality": "critical", "threat_actors": "external,insider,supplier", "multi_tenant": "yes",
               "classification": "regulated", "categories": "payment_card", "availability_need": "critical"}
    if question["property"] in by_name:
        return by_name[question["property"]]
    ok = {v for r in CAT["rules"] if r["property"] == question["property"] for v in r["ok"]}
    return next((v for v in question["values"] if v not in ok), question["values"][0])


def drawn(seed):
    """The example with facts a drawing claims (safe or not) and, at times, stores moved to the public subnet."""
    rng = random.Random(seed)
    review = copy.deepcopy(BASE)
    public = next(b["id"] for b in review["boundaries"] if b.get("facts", {}).get("internet_route", {}).get("value") == "yes")
    for element in review["elements"]:
        if element["id"] in ("rds", "order-worker") and rng.random() < 0.7:
            element["boundary"] = public
    missing = [q for q in run(review)["questions"] if q["type"] == "missing" and not q["id"].startswith("objectives.")]
    for q in rng.sample(missing, 14):
        target, name, _, _ = cli.holders(review, CAT, q["id"])
        value = [rng.choice(q["values"])] if name == "categories" else rng.choice(q["values"])
        target[name] = {"value": value, "status": "inferred", "source": "document", "evidence": {"quote": "drawing"}}
    return review


class ConfirmedAndPossible(unittest.TestCase):
    def test_answers_never_lower_what_was_confirmed_and_round_one_stays_complete(self):
        for seed in range(6):
            review = drawn(seed)
            confirmed = {}
            for pick in (riskiest, safest):
                asked = [q for q in run(review)["questions"] if q["type"] != "design"]
                for q in asked[seed % 3::3]:    # a third of what is open, then look again
                    cli.set_answer(review, CAT, q["id"], pick(q), "test")
                now = by_id(run(review)["threats"])
                for identifier, floor in confirmed.items():
                    self.assertGreaterEqual(BANDS.index(now[identifier]["floor"] or "Info"), BANDS.index(floor), (seed, identifier))
                confirmed = {i: t["floor"] for i, t in now.items() if t["floor"]}
            settled = run(answer_round(review, riskiest if seed % 2 else safest))
            self.assertEqual(settled["summary"]["headline"]["possible_critical"], 0, seed)

    def test_a_caller_nobody_drew_confirms_no_exposure(self):
        subnet = {"id": "net", "type": "subnet", "parent": "acct", "name": "Net", "facts": {"internet_route": fact("no")}}
        balancer = {"id": "lb", "class": "network", "name": "LB", "boundary": "net", "component_types": ["load_balancer"]}
        app = comp("app", boundary="net", facts={"input_validation": fact("none")})
        review = small([balancer, app], [("lb", "app")], boundaries=[subnet], data="regulated")
        review["elements"] = [e for e in review["elements"] if e["id"] != "anyone"]
        review["call_facts"] = {"lb~app": {"authentication": fact("none")}}
        threat = by_id(run(review)["threats"])["injection:app"]
        self.assertNotEqual(threat["floor"], "Critical")
        self.assertNotIn("reachable from the internet", threat["why"].split("Worst case")[0])

    def test_a_new_unknown_caller_cannot_make_the_way_in_stronger(self):
        subnet = lambda i, **facts: {"id": i, "type": "subnet", "parent": "acct", "name": i, "facts": facts}
        balancer = {"id": "lb", "class": "network", "name": "LB", "boundary": "na", "component_types": ["load_balancer"]}
        review = small([balancer, comp("job", boundary="na"), comp("x"),
                        comp("app", boundary="nb", facts={"input_validation": fact("none")})],
                       [("x", "lb"), ("lb", "app"), ("job", "lb")], data="regulated",
                       boundaries=[subnet("na"), subnet("nb", internet_route=fact("yes"))])
        review["call_facts"] = {"x~app": {"authentication": fact("token")}}
        before = by_id(run(review)["threats"])["injection:app"]["floor"]
        after = by_id(run(answered([("na.internet_route", "yes")], review))["threats"])["injection:app"]["floor"]
        self.assertGreaterEqual(BANDS.index(after or "Info"), BANDS.index(before or "Info"))

    def test_a_subnet_that_holds_only_a_load_balancer_is_asked_about(self):
        subnet = {"id": "pub", "type": "subnet", "parent": "acct", "name": "Pub"}
        balancer = {"id": "lb", "class": "network", "name": "LB", "boundary": "pub", "component_types": ["load_balancer"]}
        review = small([balancer, comp("mon"), comp("app")], [("mon", "lb"), ("lb", "app")], boundaries=[subnet])
        result = run(review)
        self.assertIn("pub.internet_route", {q["id"] for q in result["questions"]})
        self.assertNotIn("exposed-subnet:pub", {t["id"] for t in result["threats"]})  # that is what such a subnet is for

    def test_a_fork_in_a_connection_keeps_what_was_said_about_each_branch(self):
        nat = {"id": "nat", "class": "network", "name": "NAT", "boundary": "acct", "component_types": ["nat"]}
        review = small([nat, comp("a"), comp("b")], [("anyone", "nat"), ("nat", "a"), ("nat", "b")])
        review["flows"][1]["facts"] = {"encryption_in_transit": fact("none")}
        review = answered([("f0.encryption_in_transit", "tls")], review)
        threats = by_id(run(review)["threats"])
        self.assertEqual([threats[i]["status"] for i in ("transit:f0--a", "transit:f0--b")], ["open", "mitigated"])

    def test_a_services_own_sign_in_is_only_assumed_until_its_policy_is_known(self):
        threat = by_id(run(BASE)["threats"])["spoof-service:order-worker~sqs"]
        self.assertEqual((threat["status"], threat["key"]), ("assumed", "sqs.access_policy"))
        settled = by_id(run(answered([("sqs.access_policy", "least_privilege")]))["threats"])[threat["id"]]
        self.assertEqual(settled["status"], "mitigated")

    def test_a_waived_label_is_not_taken_as_public(self):
        review = copy.deepcopy(BASE)
        cli.set_answer(review, CAT, "orders.classification", not_applicable="no scheme")
        cli.set_answer(review, CAT, "orders.categories", "none")
        result = run(review)
        self.assertTrue(result["attack_paths"])
        self.assertFalse([t["id"] for t in result["threats"] if "(public data)" in t["why"]])
        self.assertIn("treated as confidential", " ".join(n["why"] for n in result["not_assessed"]))

    def test_round_one_asks_about_things_out_of_scope_that_decide_a_threat(self):
        balancer = {"id": "lb", "class": "network", "name": "LB", "boundary": "acct", "component_types": ["load_balancer"],
                    "in_scope": False, "reason": "run by another team"}
        review = small([balancer, comp("app", facts={"input_validation": fact("none")})], [("lb", "app")], data="regulated")
        review["elements"] = [e for e in review["elements"] if e["id"] != "anyone"]
        review["call_facts"] = {"lb~app": {"authentication": fact("none")}}
        self.assertIn("lb.reachable_from", {q["id"] for q in run(review)["questions"]})
        self.assertEqual(run(answer_round(review, riskiest))["summary"]["headline"]["possible_critical"], 0)

    def test_answering_who_can_reach_it_never_lowers_what_was_confirmed(self):
        partner = {"id": "them", "type": "partner", "name": "Them"}
        balancer = {"id": "lb", "class": "network", "name": "LB", "boundary": "them", "component_types": ["load_balancer"]}
        review = small([balancer, comp("app", facts={"input_validation": fact("none")})], [("lb", "app")],
                       boundaries=[partner], data="regulated")
        review["call_facts"] = {"lb~app": {"authentication": fact("token")}}
        before = by_id(run(review)["threats"])["injection:app"]["floor"]
        for reach in ("internal", "partner", "internet"):
            after = by_id(run(answered([("lb.reachable_from", reach)], review))["threats"])["injection:app"]["floor"]
            self.assertGreaterEqual(BANDS.index(after), BANDS.index(before), reach)

    def test_an_unsafe_value_from_a_document_does_not_cap_the_worst_case(self):
        review = small([comp("app")], [("anyone", "app")], data="internal")
        review["data_assets"][0]["facts"]["categories"] = fact(["none"])     # so that only the claim is unsettled
        review["call_facts"] = {"anyone~app": {"authentication": {"value": "shared_secret", "status": "inferred",
                                                                  "source": "document", "evidence": {"quote": "d"}}}}
        claimed = by_id(run(review)["threats"])["spoof-external:anyone~app"]
        corrected = by_id(run(answered([("anyone~app.authentication", "none")], review))["threats"])[claimed["id"]]
        self.assertGreaterEqual(BANDS.index(claimed["range"][1]), BANDS.index(corrected["range"][1]))

    def test_dont_know_yet_parks_only_the_connection_asked_about(self):
        service = {"id": "svc", "class": "network", "name": "Svc", "boundary": "acct", "component_types": ["k8s_service"]}
        review = small([service, comp("x"), comp("y"), comp("app")], [("x", "svc"), ("y", "svc"), ("svc", "app")])
        review["flows"][2]["facts"] = {"encryption_in_transit": {"value": "none", "status": "inferred", "source": "document",
                                                                "evidence": {"quote": "plain"}}}
        cli.set_answer(review, CAT, "f0.encryption_in_transit", waiting=True, note="asked Ann")
        questions = by_id(run(review)["questions"])
        self.assertEqual([questions[f"{f}.encryption_in_transit"]["waiting"] for f in ("f0", "f1")], ["asked Ann", None])

    def test_a_connection_answer_can_be_corrected_after_the_drawing_grows(self):
        service = {"id": "svc", "class": "network", "name": "Svc", "boundary": "acct", "component_types": ["k8s_service"]}
        review = small([service, comp("x"), comp("y"), comp("app")], [("x", "svc"), ("svc", "app")])
        review = answered([("f0.encryption_in_transit", "none")], review)
        review["flows"].append({"id": "f9", "source": "y", "target": "svc", "data": ["records"], "data_direction": "both"})
        review = answered([("f0.encryption_in_transit", "tls"), ("f9.encryption_in_transit", "tls")], review)
        threats = by_id(run(review)["threats"])
        self.assertEqual([threats[f"transit:{f}"]["status"] for f in ("f0", "f9")], ["mitigated", "mitigated"])

    def test_two_routes_to_one_place_are_one_connection(self):
        box = lambda i: {"id": i, "class": "network", "name": i, "boundary": "acct", "component_types": ["nat"]}
        review = small([box("n1"), box("n2"), box("n3"), comp("a"), comp("b")],
                       [("a", "n1"), ("n1", "n2"), ("n1", "n3"), ("n2", "b"), ("n3", "b")])
        ids = [t["id"] for t in run(review)["threats"]]
        self.assertEqual(len(ids), len(set(ids)))

    def test_answering_about_a_connection_ends_the_question_about_a_shared_hop(self):
        service = {"id": "svc", "class": "network", "name": "Svc", "boundary": "acct", "component_types": ["k8s_service"]}
        review = small([service, comp("x"), comp("y"), comp("app")], [("x", "svc"), ("y", "svc"), ("svc", "app")])
        review["flows"][2]["facts"] = {"encryption_in_transit": {"value": "none", "status": "inferred", "source": "document",
                                                                "evidence": {"quote": "plain"}}}
        review = answered([("f0.encryption_in_transit", "tls"), ("f1.encryption_in_transit", "tls")], review)
        result = run(review)
        self.assertFalse([q["id"] for q in result["questions"] if q["property"] == "encryption_in_transit"])

    def test_how_it_is_reached_is_only_stated_when_somebody_said_so(self):
        subnet = {"id": "net", "type": "subnet", "parent": "acct", "name": "Net",
                  "facts": {"internet_route": {"value": "yes", "status": "inferred", "source": "document",
                                               "evidence": {"quote": "public"}}}}
        review = small([comp("app", boundary="net")], [("anyone", "app")], boundaries=[subnet])
        review["elements"] = [e for e in review["elements"] if e["id"] != "anyone"]
        review["flows"] = []
        review["data_assets"][0]["facts"]["categories"] = {"value": ["payment_card"], "status": "inferred",
                                                           "source": "ai_extracted", "evidence": {"quote": "cards"}}
        review["relations"] = [{"type": "processes", "source": "app", "target": "records"}]
        for threat in run(review)["threats"]:
            stated = threat["why"].split(". Worst case")[0]
            self.assertNotIn("regulated data", stated, threat["id"])

    def test_not_applicable_does_not_leave_a_critical_open_for_good(self):
        review = copy.deepcopy(BASE)
        for key in ("customer~order-api.authentication", "orders.classification", "orders.categories"):
            cli.set_answer(review, CAT, key, not_applicable="not a thing here")
        result = run(answer_round(review, riskiest))
        self.assertEqual(result["summary"]["headline"]["possible_critical"], 0)

    def test_waiting_keeps_what_the_document_says(self):
        review = copy.deepcopy(BASE)
        cli.set_answer(review, CAT, "rds.public_access", waiting=True, note="asked Dana")
        rds = next(e for e in review["elements"] if e["id"] == "rds")
        self.assertEqual((rds["facts"]["public_access"]["value"], rds["facts"]["public_access"]["asked"]), ("no", "asked Dana"))
        question = by_id(run(review)["questions"])["rds.public_access"]
        self.assertEqual(question["waiting"], "asked Dana")

    def test_dont_know_yet_about_a_connection_is_remembered_whichever_hop_has_the_claim(self):
        service = {"id": "svc", "class": "network", "name": "Svc", "boundary": "acct", "component_types": ["k8s_service"]}
        review = small([service, comp("x"), comp("app")], [("x", "svc"), ("svc", "app")])
        claim = lambda value: {"value": value, "status": "inferred", "source": "document", "evidence": {"quote": "d"}}
        review["flows"][0]["facts"] = {"encryption_in_transit": claim("tls")}
        review["flows"][1]["facts"] = {"encryption_in_transit": claim("none")}
        for first in (claim("tls"), None):
            review["flows"][0]["facts"] = {"encryption_in_transit": first} if first else {}
            cli.set_answer(review, CAT, "f0.encryption_in_transit", waiting=True, note="asked Dana")
            self.assertEqual(by_id(run(review)["questions"])["f0.encryption_in_transit"]["waiting"], "asked Dana", first)

    def test_a_confirmed_path_stays_confirmed_when_a_worse_one_becomes_possible(self):
        weak = [("order-api.input_validation", "none"), ("order-worker.input_validation", "none")]
        review = answered([("orders.classification", "confidential"), ("orders.categories", "personal"), *weak])
        sure = lambda r: {(p["names"][0], p["nodes"][-1]) for p in run(r)["attack_paths"] if p["sure"]}
        before = sure(review)
        self.assertIn(("Customer", "rds"), before)
        self.assertTrue(before <= sure(answered([("objectives.criticality", "critical")], review)))
        self.assertNotIn(("Customer", "rds"), sure(answered(weak)))     # nothing says yet that there is anything to lose

    def test_nothing_is_confirmed_until_somebody_says_so(self):
        result = run(BASE)
        top = result["summary"]["headline"]
        self.assertEqual(top["confirmed_critical"], 0)
        self.assertEqual(top["possible_critical"], sum(t["range"][1] == "Critical" and t["status"] != "mitigated" for t in result["threats"]))
        self.assertGreater(top["settle"], 0)
        self.assertFalse([t["id"] for t in result["threats"] if t["floor"]])

    def test_an_answer_confirms_a_threat(self):
        result = run(answered([("orders.classification", "regulated"), ("customer~order-api.authentication", "none")]))
        threat = by_id(result["threats"])["spoof-external:customer~order-api"]
        self.assertEqual((threat["status"], threat["floor"], threat["decides"]), ("open", "Critical", []))
        self.assertGreater(result["summary"]["headline"]["confirmed_critical"], 0)

    def test_what_a_document_says_is_not_confirmed(self):
        review = copy.deepcopy(BASE)
        rds = next(e for e in review["elements"] if e["id"] == "rds")
        rds.setdefault("facts", {})["public_access"] = {"value": "yes", "status": "inferred", "source": "document",
                                                       "evidence": {"quote": "the database has a public address"}}
        threat = by_id(run(review)["threats"])["public-store:rds"]
        self.assertEqual((threat["status"], threat["floor"]), ("open", None))
        self.assertIn("rds.public_access", {q["id"] for q in run(review)["questions"]})

    def test_a_documents_claim_about_the_data_confirms_nothing(self):
        review = answered([("sqs.encryption_at_rest", "none")])
        orders = next(x for x in review["data_assets"] if x["id"] == "orders")
        orders["facts"] = {"classification": {"value": "regulated", "status": "inferred", "source": "document",
                                              "evidence": {"quote": "the diagram says regulated"}}}
        claimed = by_id(run(review)["threats"])["at-rest:sqs"]
        later = by_id(run(answered([("orders.classification", "public"), ("orders.categories", "none")], review))["threats"])
        self.assertEqual(claimed["range"][1], "High")           # the claim still raises the worst case
        self.assertLessEqual(BANDS.index(claimed["floor"]), BANDS.index(later["at-rest:sqs"]["floor"]))

    def test_an_unsettled_network_restriction_confirms_no_exposure(self):
        subnet = {"id": "net", "type": "subnet", "parent": "acct", "name": "Net", "facts": {"internet_route": fact("yes")}}
        store = {"id": "db", "class": "data_store", "name": "DB", "boundary": "net", "service": "aws:rds",
                 "facts": {"change_tracking": fact("none")}}
        review = small([{"id": "app", "class": "compute", "name": "App", "boundary": "acct"}, store],
                       [("anyone", "app"), ("app", "db")], boundaries=[subnet])
        review["data_assets"][0]["facts"]["categories"] = fact(["none"])
        before = by_id(run(review)["threats"])["integrity:db"]
        store["facts"]["network_restriction"] = fact("callers_only")
        after = by_id(run(review)["threats"])["integrity:db"]
        self.assertEqual(before["range"][1], "High")            # open to the internet until somebody says otherwise
        self.assertLessEqual(BANDS.index(before["floor"]), BANDS.index(after["floor"]))

    def test_round_one_settles_every_critical_whatever_the_answers_are(self):
        for pick in (safest, riskiest):
            result = run(answer_round(copy.deepcopy(BASE), pick))
            self.assertEqual(result["summary"]["headline"]["possible_critical"], 0, pick.__name__)
            self.assertEqual(result["summary"]["headline"]["settle"], 0, pick.__name__)

    def test_questions_come_in_rounds(self):
        facts = [q for q in run(BASE)["questions"] if q["type"] != "design"]
        tiers = [q["tier"] for q in facts]
        self.assertEqual(tiers, sorted(tiers))
        self.assertEqual(set(tiers), {1, 2, 3})
        first = {q["id"] for q in facts if q["tier"] == 1}
        for expected in ("objectives.criticality", "orders.classification", "customer~order-api.authentication"):
            self.assertIn(expected, first)

    def test_an_assumption_behind_the_worst_case_is_said_as_one(self):
        threats = by_id(run(BASE)["threats"])
        why = threats["spoof-external:customer~order-api"]["why"]
        self.assertIn("Worst case, if", why)
        self.assertIn("the data is regulated", why)
        self.assertNotIn("(regulated data)", why)
        review = bucket()
        open_data = by_id(run(review)["threats"])["public-store:bkt"]["why"]  # could it be card data? not yet said
        self.assertNotIn("data)", open_data)
        review["data_assets"][0]["facts"]["categories"] = fact(["personal"])
        known = by_id(run(review)["threats"])["public-store:bkt"]["why"]
        self.assertIn("(confidential data)", known)
        self.assertNotIn("Worst case", known)


class KnownAnswer(unittest.TestCase):
    def test_public_unauthenticated_confidential_bucket_is_critical_and_fixing_it_helps(self):
        threats = by_id(run(bucket())["threats"])
        for key in ("spoof-external:anyone~bkt", "public-store:bkt"):
            self.assertEqual((threats[key]["status"], threats[key]["band"]), ("open", "Critical"), key)
        fixed = by_id(run(bucket("no", "mutual_tls"))["threats"])
        for key in ("spoof-external:anyone~bkt", "public-store:bkt"):
            self.assertEqual((fixed[key]["status"], fixed[key]["band"]), ("mitigated", "Low"), key)
        weaker = by_id(run(bucket("no", "token"))["threats"])["spoof-external:anyone~bkt"]
        self.assertEqual(weaker["band"], "Medium")  # a token can still be stolen


class BadInput(unittest.TestCase):
    def rejected(self, change):
        review = copy.deepcopy(BASE)
        change(review)
        with self.assertRaises(ReviewError):
            run(review)

    def test_unknown_ids_properties_values_and_unsupported_facts_are_refused(self):
        element = lambda r, i: next(e for e in r["elements"] if e["id"] == i)
        self.rejected(lambda r: r["flows"][0].update(target="nobody"))
        self.rejected(lambda r: r["flows"][0].update(data=["nothing"]))
        self.rejected(lambda r: element(r, "rds").update(facts={"colour": fact("blue")}))
        self.rejected(lambda r: element(r, "rds").update(facts={"backup": fact("maybe")}))
        self.rejected(lambda r: element(r, "rds").update(facts={"backup": fact("tested", "ai_extracted")}))
        self.rejected(lambda r: r.update(call_facts={"customer~nobody": {}}))
        self.rejected(lambda r: r.update(invented=True))

    def test_text_from_a_document_cannot_become_markup(self):
        review = copy.deepcopy(BASE)
        review["elements"][0]["name"] = "</script><img src=x onerror=alert(1)>"
        graph, result = analyse(review, CAT, KNOWLEDGE)
        page = render(graph, CAT, KNOWLEDGE, result)
        self.assertNotIn("<img src=x", page)
        self.assertEqual(page.count("</script>"), 1)


class CommandLine(unittest.TestCase):
    def setUp(self):
        self.dir = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.dir)
        shutil.copy(EXAMPLE / "review.json", self.dir)

    def tm(self, *args):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            code = cli.main([args[0], str(self.dir), *args[1:]])
        return code, out.getvalue()

    def results(self):
        return json.loads((self.dir / "results.json").read_text())

    def test_answer_updates_the_threats(self):
        code, out = self.tm("answer", "customer~order-api.authentication", "none", "--note", "team lead")
        self.assertEqual(code, 0, out)
        self.assertIn("spoof-external:customer~order-api: conditional", out)
        self.assertEqual(by_id(self.results()["threats"])["spoof-external:customer~order-api"]["status"], "open")

    def test_one_answer_for_several_objects(self):
        code, out = self.tm("answer", "order-api.security_logging", "security_events", "--also", "order-worker.security_logging")
        self.assertEqual(code, 0, out)
        threats = by_id(self.results()["threats"])
        self.assertEqual({threats[f"repudiation:{i}"]["status"] for i in ("order-api", "order-worker")}, {"mitigated"})

    def test_waiting_and_not_applicable(self):
        self.assertEqual(self.tm("answer", "rds.backup", "--waiting", "--note", "asked Ann")[0], 0)
        question = by_id(self.results()["questions"])["rds.backup"]
        self.assertEqual(question["waiting"], "asked Ann")
        self.assertEqual(self.results()["questions"][-1]["waiting"] is not None, True)
        self.assertEqual(self.tm("answer", "rds.backup", "--not-applicable=it is a cache")[0], 0)
        self.assertNotIn("data-loss:rds", by_id(self.results()["threats"]))

    def test_design_questions_can_be_resolved_and_reopened(self):
        self.assertEqual(self.tm("resolve", "design:admin-path", "--note", "break-glass role with MFA")[0], 0)
        self.assertNotIn("design:admin-path", by_id(self.results()["questions"]))
        self.assertEqual(self.results()["resolved"][0]["note"], "break-glass role with MFA")
        self.assertEqual(self.tm("reopen", "design:admin-path")[0], 0)
        self.assertIn("design:admin-path", by_id(self.results()["questions"]))
        self.assertEqual(self.tm("resolve", "design:nothing", "--note", "x")[0], 1)

    def test_a_bad_answer_changes_nothing(self):
        before = (self.dir / "review.json").read_text()
        for args in (("rds.backup", "sometimes"), ("nothing.backup", "tested"), ("rds.backup",)):
            self.assertEqual(self.tm("answer", *args)[0], 1)
        self.assertEqual((self.dir / "review.json").read_text(), before)

    def test_clear_makes_a_fact_unknown_again_without_leftovers(self):
        key = "customer~order-api.authentication"
        self.assertEqual(self.tm("answer", key, "none")[0], 0)
        self.assertEqual(self.tm("clear", key)[0], 0)
        self.assertEqual(load(self.dir)["call_facts"], {})
        self.assertEqual(self.tm("clear", key)[0], 1)

    def test_dismiss_needs_a_real_threat_and_keeps_the_reason(self):
        self.assertEqual(self.tm("dismiss", "nope:rds", "--reason", "x")[0], 1)
        code, out = self.tm("dismiss", "queue-block:sqs", "--reason", "handled elsewhere")
        self.assertEqual(code, 0, out)
        self.assertEqual(load(self.dir)["decisions"][0]["reason"], "handled elsewhere")

    def test_broken_json_is_reported(self):
        (self.dir / "review.json").write_text("{")
        code, out = self.tm("run")
        self.assertEqual(code, 1)
        self.assertIn("cannot read", out)


if __name__ == "__main__":
    unittest.main()
