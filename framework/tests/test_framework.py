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
from modeller.engine import BANDS  # noqa: E402
from modeller.kb import KB  # noqa: E402
from modeller.model import ReviewError, catalog, load  # noqa: E402
from modeller.report import render  # noqa: E402
from modeller.results import analyse  # noqa: E402

EXAMPLE = FRAMEWORK.parent / "reviews" / "reference-aws"
CAT, KNOWLEDGE, BASE = catalog(), KB(), load(EXAMPLE)


def run(review):
    return analyse(copy.deepcopy(review), CAT, KNOWLEDGE)


def by_id(items):
    return {i["id"]: i for i in items}


def fully_answered():
    """The example with every missing fact answered with a safe value."""
    review = copy.deepcopy(BASE)
    safe = {r["property"]: r["recommend"] for r in CAT["rules"]}
    safe.update(classification="confidential", categories=["personal"])
    for q in run(review)[1]["questions"]:
        if q["type"] == "missing":
            value = safe[q["property"]]
            cli.set_answer(review, CAT, q["id"], ",".join(value) if isinstance(value, list) else value, "test")
    return review


def facts_of(review, key):
    object_id, _, name = key.rpartition(".")
    if "~" in object_id:
        return review["call_facts"][object_id], name
    for section in ("elements", "boundaries", "flows", "data_assets"):
        for obj in review[section]:
            if obj["id"] == object_id:
                return obj["facts"], name
    raise KeyError(key)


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
            targets = kinds.get(rule["on"]) or where.get("class") or [f"boundary:{t}" for t in where["type"]]
            for kind in targets:
                definition = CAT["properties"][kind][rule["property"]]
                self.assertTrue(set(rule["ok"]) <= set(definition["values"]), rule["id"])
                self.assertIn(rule["recommend"], rule["ok"], rule["id"])
                if kind in classes:
                    self.assertTrue(set(rule["stride"]) <= set(classes[kind]["stride"]), rule["id"])
        self.assertEqual(len({r["id"] for r in CAT["rules"]}), len(CAT["rules"]))


class Example(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.graph, cls.result = run(BASE)

    def test_gaps_seen_in_the_diagram_become_questions(self):
        ids = {q["id"] for q in self.result["questions"]}
        for expected in ("design:identity-provider", "design:secrets-store", "design:admin-path",
                         "design:workload-identity", "design:queue:order-worker~sqs", "orders.classification",
                         "rds.encryption_at_rest", "sqs.encryption_at_rest", "customer~order-api.authentication",
                         "rds.public_access"):
            self.assertIn(expected, ids)

    def test_missing_facts_give_a_range(self):
        threat = by_id(self.result["threats"])["spoof-external:customer~order-api"]
        self.assertEqual(threat["status"], "conditional")
        self.assertLess(BANDS.index(threat["range"][0]), BANDS.index(threat["range"][1]))

    def test_path_from_the_customer_to_the_database(self):
        self.assertIn(["customer", "order-api", "order-worker", "rds"], [p["nodes"] for p in self.result["attack_paths"]])

    def test_controls_and_mitigations(self):
        controls = {c["id"] for c in self.result["controls"]}
        self.assertIn("f-customer-alb.encryption_in_transit", controls)
        self.assertIn("alb.protected_by.waf", controls)
        for m in self.result["mitigations"]:
            self.assertLessEqual(BANDS.index(m["after"]), BANDS.index(m["before"]), m["id"])


class MissingFacts(unittest.TestCase):
    def test_removing_any_fact_raises_its_question_and_reopens_its_threats(self):
        answered = fully_answered()
        _, full = run(answered)
        self.assertEqual(full["summary"]["status"]["conditional"], 0)
        self.assertEqual(full["summary"]["status"]["open"], 0)
        keys = [q["id"] for q in run(BASE)[1]["questions"] if q["type"] == "missing"]
        self.assertGreater(len(keys), 40)
        for key in keys:
            review = copy.deepcopy(answered)
            facts, name = facts_of(review, key)
            del facts[name]
            _, result = run(review)
            self.assertIn(key, {q["id"] for q in result["questions"]}, key)
            affected = [t for t in full["threats"] if f"{t['on']}.{t['property']}" == key]
            after = by_id(result["threats"])
            for threat in affected:
                self.assertEqual(after[threat["id"]]["status"], "conditional", key)


def bucket(public="yes", authentication="none"):
    fact = lambda value: {"value": value, "status": "known", "source": "user"}
    return {
        "schema_version": "0.1.0", "review": {"id": "bucket", "name": "Public bucket", "private": False},
        "objectives": {"business_purpose": "test"},
        "boundaries": [{"id": "internet", "type": "internet", "name": "Internet"},
                       {"id": "acct", "type": "account", "name": "Account"}],
        "elements": [{"id": "anyone", "class": "actor", "name": "Anyone", "boundary": "internet"},
                     {"id": "bkt", "class": "data_store", "name": "Bucket", "boundary": "acct", "service": "aws:s3",
                      "facts": {"public_access": fact(public)}}],
        "data_assets": [{"id": "records", "name": "Records", "facts": {"classification": fact("confidential")}}],
        "flows": [{"id": "f1", "source": "anyone", "target": "bkt", "data": ["records"], "data_direction": "target_to_source"}],
        "relations": [{"type": "stores", "source": "bkt", "target": "records"}],
        "call_facts": {"anyone~bkt": {"authentication": fact(authentication)}},
    }


class KnownAnswer(unittest.TestCase):
    def test_public_unauthenticated_confidential_bucket_is_critical_and_fixing_it_helps(self):
        threats = by_id(run(bucket())[1]["threats"])
        for key in ("spoof-external:anyone~bkt", "public-store:bkt"):
            self.assertEqual((threats[key]["status"], threats[key]["band"]), ("open", "Critical"), key)
        fixed = by_id(run(bucket("no", "token"))[1]["threats"])
        for key in ("spoof-external:anyone~bkt", "public-store:bkt"):
            self.assertEqual((fixed[key]["status"], fixed[key]["band"]), ("mitigated", "Low"), key)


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
        self.rejected(lambda r: element(r, "rds").update(facts={"colour": {"value": "blue", "source": "user"}}))
        self.rejected(lambda r: element(r, "rds").update(facts={"backup": {"value": "maybe", "source": "user"}}))
        self.rejected(lambda r: element(r, "rds").update(facts={"backup": {"value": "tested", "source": "ai_extracted"}}))
        self.rejected(lambda r: r.update(call_facts={"customer~rds": {}}))
        self.rejected(lambda r: r.update(invented=True))

    def test_text_from_a_document_cannot_become_markup(self):
        review = copy.deepcopy(BASE)
        review["elements"][0]["name"] = "</script><img src=x onerror=alert(1)>"
        graph, result = run(review)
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
            code = cli.main(list(args))
        return code, out.getvalue()

    def test_answer_updates_the_threats(self):
        code, out = self.tm("answer", str(self.dir), "customer~order-api.authentication", "none", "--note", "team lead")
        self.assertEqual(code, 0, out)
        self.assertIn("spoof-external:customer~order-api: conditional", out)
        threats = by_id(json.loads((self.dir / "results.json").read_text())["threats"])
        self.assertEqual(threats["spoof-external:customer~order-api"]["status"], "open")

    def test_a_bad_answer_changes_nothing(self):
        before = (self.dir / "review.json").read_text()
        for question, value in (("rds.backup", "sometimes"), ("nothing.backup", "tested")):
            self.assertEqual(self.tm("answer", str(self.dir), question, value)[0], 1)
        self.assertEqual((self.dir / "review.json").read_text(), before)

    def test_clear_makes_a_fact_unknown_again_without_leftovers(self):
        key = "customer~order-api.authentication"
        self.assertEqual(self.tm("answer", str(self.dir), key, "none")[0], 0)
        self.assertEqual(self.tm("clear", str(self.dir), key)[0], 0)
        self.assertEqual(load(self.dir)["call_facts"], {})
        self.assertEqual(self.tm("clear", str(self.dir), key)[0], 1)

    def test_dismiss_needs_a_real_threat_and_keeps_the_reason(self):
        self.assertEqual(self.tm("dismiss", str(self.dir), "nope:rds", "--reason", "x")[0], 1)
        code, out = self.tm("dismiss", str(self.dir), "queue-block:sqs", "--reason", "handled elsewhere")
        self.assertEqual(code, 0, out)
        self.assertEqual(load(self.dir)["decisions"][0]["reason"], "handled elsewhere")

    def test_broken_json_is_reported(self):
        (self.dir / "review.json").write_text("{")
        code, out = self.tm("run", str(self.dir))
        self.assertEqual(code, 1)
        self.assertIn("cannot read", out)


if __name__ == "__main__":
    unittest.main()
