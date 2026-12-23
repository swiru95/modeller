"""Read-only access to the knowledge base in ../data-schema."""
import collections
import importlib.util
import json
import pathlib

DATA = pathlib.Path(__file__).resolve().parents[2] / "data-schema"


def _script(name):
    spec = importlib.util.spec_from_file_location(name, DATA / "scripts" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


risk = _script("risk")
SERVICE_DOC = {"alb": "elb"}  # element service -> Security Hub document name


def _rows(name):
    for line in (DATA / "rag" / f"{name}.jsonl").read_text(encoding="utf-8").split("\n"):
        if line:
            yield json.loads(line)


def _title(row, ref):
    head = row["text"].split("\n")[0].split(" > ")[-1]
    return head[len(ref):].strip() if ref and head.startswith(ref + " ") else head


class KB:
    def __init__(self):
        self.threats, self.aws, self.chunks = {}, {}, {}
        for row in _rows("threats"):
            m = row["metadata"]
            self.threats.setdefault(m["ref"], {"id": m["ref"], "title": _title(row, m["ref"]), "url": m.get("url")})
        for row in _rows("baselines"):
            m = row["metadata"]
            ref = m.get("ref")
            record = {"ref": ref, "chunk_id": m["chunk_id"], "title": _title(row, ref), "url": m.get("url"),
                      "severity": m.get("severity"), "document_id": m["document_id"]}
            self.chunks.setdefault(m["chunk_id"], record)
            if ref and m["document_id"].startswith("aws-fsbp"):
                self.aws.setdefault(ref, record)
        self.addresses = collections.defaultdict(list)
        for rel in _rows("relations"):
            if rel["type"] == "addresses" and rel["target_status"] == "in_corpus":
                self.addresses[rel["target"]].append((rel["source"], rel["provenance"]))

    def check(self, key, ref):
        """A control named by a rule. key is 'aws:<service>' or 'kubernetes'. None when not in the corpus."""
        return self.aws.get(ref) if key.startswith("aws:") else self.chunks.get(ref)

    def related(self, refs, service, exclude, limit=3):
        """Other controls of the same AWS service that the corpus links to these techniques."""
        if not (service or "").startswith("aws:"):
            return []
        name = service.split(":", 1)[1]
        document = f"aws-fsbp-{SERVICE_DOC.get(name, name)}"
        out = {}
        for ref in refs:
            for source, provenance in self.addresses.get(ref, []):
                record = self.chunks.get(source)
                if record and record["document_id"] == document and record["ref"] not in exclude:
                    out.setdefault(record["ref"], {**record, "provenance": provenance, "via": ref})
        return list(out.values())[:limit]
