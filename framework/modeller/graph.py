"""The review graph: boundaries, elements, end-to-end calls and what can be derived from them."""

LEVELS = ["public", "internal", "confidential", "regulated"]
STRENGTH = {"none": "none", "shared_secret": "single", "token": "single", "mutual_tls": "strong",
            "cloud_iam": "strong", "sso_mfa": "strong"}
ZONES = ["internal", "partner", "internet"]


def value_of(fact):
    """The value a fact may be used with, or None when it has to be treated as unknown."""
    if not fact or fact.get("status", "known") not in ("known", "inferred"):
        return None
    if fact.get("source") in ("document", "parsed", "ai_extracted") and not fact.get("evidence"):
        return None
    return fact.get("value")


class Graph:
    def __init__(self, review, classes):
        self.review = review
        self.boundaries = {b["id"]: b for b in review["boundaries"]}
        self.elements = {e["id"]: e for e in review["elements"]}
        self.assets = {a["id"]: a for a in review["data_assets"]}
        self.flows = {f["id"]: f for f in review["flows"]}
        self.pass_through = {i for i, e in self.elements.items()
                             if classes["classes"].get(e["class"], {}).get("pass_through")}
        self.calls = self._calls()

    def chain(self, boundary_id):
        """Boundary ids from the innermost outwards."""
        out = []
        while boundary_id in self.boundaries and boundary_id not in out:
            out.append(boundary_id)
            boundary_id = self.boundaries[boundary_id].get("parent")
        return out

    def zone(self, element_id):
        types = {self.boundaries[b]["type"] for b in self.chain(self.elements[element_id]["boundary"])}
        return "internet" if "internet" in types else "partner" if "partner" in types else "internal"

    def external(self, element_id):
        return self.elements[element_id]["class"] in ("actor", "external_system")

    def _calls(self):
        """A call runs from a caller to the first element that is not a pass-through (load balancer, endpoint...)."""
        requests = [f for f in self.flows.values()
                    if f.get("type", "request") == "request" and f["source"] in self.elements and f["target"] in self.elements]
        out = {}

        def walk(origin, flow, hops, via):
            node, hops = flow["target"], hops + [flow]
            if node in self.pass_through and node not in via:
                onward = [f for f in requests if f["source"] == node]
                for f in onward:
                    walk(origin, f, hops, via + [node])
                if onward:
                    return
            if node == origin:
                return
            key = f"{origin}~{node}"  # typed on the command line, so no shell metacharacters
            call = out.setdefault(key, {
                "id": key, "origin": origin, "target": node, "hops": [], "via": [],
                "to_target": False, "to_origin": False, "data": set()})
            call["hops"] += [h["id"] for h in hops if h["id"] not in call["hops"]]
            call["via"] += [v for v in via if v not in call["via"]]
            for hop in hops:
                direction = hop.get("data_direction", "source_to_target")
                call["to_target"] |= direction in ("source_to_target", "both")
                call["to_origin"] |= direction in ("target_to_source", "both")
                call["data"] |= set(hop.get("data", []))

        for f in requests:
            if f["source"] not in self.pass_through:
                walk(f["source"], f, [], [])
        return out

    def assets_of(self, element_id):
        """Data an element stores, processes, sends or receives."""
        out = {r["target"] for r in self.review["relations"]
               if r["type"] in ("stores", "processes") and r["source"] == element_id}
        for f in self.flows.values():
            sends_only = f.get("type") == "telemetry" and element_id == f["source"]
            if element_id in (f["source"], f["target"]) and not sends_only:
                out |= set(f.get("data", []))
        return out

    def members(self, boundary_id):
        return [i for i, e in self.elements.items() if boundary_id in self.chain(e["boundary"])]

    def data_level(self, asset_ids):
        """(level, assets still unclassified, highest known index). Level is 'unknown' when an answer could raise it."""
        known, unknown = [], []
        for asset in sorted(asset_ids):
            value = value_of(self.assets[asset].get("facts", {}).get("classification"))
            (unknown.append(asset) if value is None else known.append(LEVELS.index(value)))
        floor = max(known, default=0)
        if not asset_ids or (unknown and floor < len(LEVELS) - 1):
            return "unknown", unknown, floor
        return LEVELS[floor], [], floor

    def _calls_through(self, element_id):
        return [c for c in self.calls.values() if c["target"] == element_id or element_id in c["via"]]

    def exposure(self, element_id):
        zones = [self.zone(element_id)] + [self.zone(c["origin"]) for c in self._calls_through(element_id)]
        return max(zones, key=ZONES.index)

    def authn(self, element_id):
        """(weakest authentication on the way in, call facts that are still unknown)."""
        values, unknown = [], []
        for call in self._calls_through(element_id):
            value = value_of(self.call_fact(call["id"], "authentication"))
            if value is None:
                unknown.append(f"{call['id']}.authentication")
            values.append("unknown" if value is None else STRENGTH[value])
        for level in ("none", "unknown", "single"):
            if level in values:
                return level, unknown
        return ("strong" if values else "single"), unknown

    def call_fact(self, call_id, name):
        return self.review.get("call_facts", {}).get(call_id, {}).get(name)

    def receives_data(self, element_id):
        return any((c["target"] == element_id and c["to_target"]) or (c["origin"] == element_id and c["to_origin"])
                   for c in self.calls.values())
