"""Run: python -m unittest discover -s framework/tests   (with the data-schema virtualenv)"""
import contextlib
import copy
import io
import json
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
    safe.update(criticality="medium", threat_actors="external", multi_tenant="no",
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
        graph = Graph(BASE, CAT["classes"])
        self.assertEqual([graph.exposure(i) for i in ("order-api", "order-worker", "rds")], ["internet", "partner", "partner"])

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
                targets, name = cli.holders(review, CAT, key)  # a connection is answered on all its hops
                for facts in targets:
                    facts.pop(name, None)
            result = run(review)
            self.assertIn(key, {q["id"] for q in result["questions"]}, key)
            after = by_id(result["threats"])
            for threat in (t for t in full["threats"] if t["key"] == key):
                self.assertEqual(after[threat["id"]]["status"], "conditional", key)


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
