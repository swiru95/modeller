"""The review graph: boundaries, elements, end-to-end calls, connections and what can be derived from them."""

LEVELS = ["public", "internal", "confidential", "regulated"]
NEEDS = ["low", "medium", "high", "critical"]  # availability need, on the same four steps as LEVELS
STRENGTH = {"none": "none", "shared_secret": "single", "token": "single", "mutual_tls": "strong",
            "cloud_iam": "strong", "sso_mfa": "strong"}
ZONES = ["internal", "partner", "internet"]
WAIVED = 2  # a label marked "does not apply" is treated as confidential data, or a high need: never as the lowest
CATEGORY_FLOOR = {"personal": 2, "credentials": 2, "payment_card": 3, "health": 3}
NOT_A_TERMINATOR = {"k8s_service", "private_endpoint", "nat"}  # traffic passes without the connection ending
USUALLY_PUBLIC = {"load_balancer", "cdn_edge", "api_gateway"}  # worth an unknown caller in a public subnet
IMPLIED_AUTHENTICATION = {"aws:sqs": "Amazon SQS accepts only IAM-signed requests",
                          "aws:cloudwatch": "Amazon CloudWatch accepts only IAM-signed requests"}


def value_of(fact):
    """The value a fact may be used with, or None when it has to be treated as unknown."""
    if not fact or fact.get("status", "known") not in ("known", "inferred"):
        return None
    if fact.get("source") in ("document", "parsed", "ai_extracted") and not fact.get("evidence"):
        return None
    return fact.get("value")


def trusted(fact):
    """Only what a person confirmed, or what follows from the service itself, can close a threat."""
    if not fact or fact.get("stale"):     # something changed since it was said: it is a claim again
        return False
    if fact.get("confirmed_by_user"):
        return True
    return fact.get("source") in ("user", "derived") and fact.get("status", "known") == "known"


def excluded(fact):
    """'Not applicable' removes a property only when a person said it, and nothing has changed since."""
    return bool(fact) and not fact.get("stale") and fact.get("status") == "not_applicable" and (fact.get("source") == "user" or bool(fact.get("confirmed_by_user")))


def behind(zone):
    """One step further from the outside: what needs a foothold, or sits behind an entry point."""
    return "partner" if zone == "internet" else "internal"


def vouched(review):
    """The review with only the facts a person or a service vouches for; the drawing keeps its shape."""
    def facts(holder):
        return {name: f for name, f in holder.items() if trusted(f) or excluded(f)}

    out = dict(review)
    for section in ("boundaries", "elements", "flows", "data_assets"):
        out[section] = [{**x, "facts": facts(x["facts"])} if "facts" in x else x for x in review[section]]
    out["call_facts"] = {call: facts(held) for call, held in review.get("call_facts", {}).items()}
    return out


class Graph:
    def __init__(self, review, classes, proven=False):
        """proven: the view used to say what is confirmed, where nothing unsettled may make things look worse."""
        self.proven, self.classes = proven, classes
        self.review = review
        self.objectives = review.get("objectives", {})
        self.boundaries = {b["id"]: b for b in review["boundaries"]}
        self.elements = {e["id"]: e for e in review["elements"]}
        self.assets = {a["id"]: a for a in review["data_assets"]}
        self.flows = {f["id"]: f for f in review["flows"]}
        self.pass_through = {i for i, e in self.elements.items()
                             if classes["classes"].get(e["class"], {}).get("pass_through")}
        self.entries = self._entries()
        self.calls = self._calls()
        self.tenant_stated = {e["id"] for e in review["elements"] if "tenant_isolation" in e.get("facts", {})}
        self._reached = None

    def vouched_view(self):
        view = Graph(vouched(self.review), self.classes, proven=True)
        view.tenant_stated = self.tenant_stated      # what is asked does not depend on who vouched for the answer
        return view

    # ---------- structure ----------
    def chain(self, boundary_id):
        """Boundary ids from the innermost outwards."""
        out = []
        while boundary_id in self.boundaries and boundary_id not in out:
            out.append(boundary_id)
            boundary_id = self.boundaries[boundary_id].get("parent")
        return out

    def types(self, element_id):
        return set(self.elements[element_id].get("component_types", []))

    def _entries(self):
        """Pass-throughs where someone the drawing does not show can come in."""
        requests = [f for f in self._linked_flows() if f.get("type", "request") == "request"]
        onward = {}
        for f in requests:
            onward.setdefault(f["source"], []).append(f["target"])

        def reach(starts):
            """Pass-throughs that these elements lead to through pass-throughs only."""
            seen, pending = set(), list(starts)
            while pending:
                for nxt in onward.get(pending.pop(), []):
                    if nxt in self.pass_through and nxt not in seen:
                        seen.add(nxt)
                        pending.append(nxt)
            return seen

        named = reach(i for i in self.elements if i not in self.pass_through)
        entries = (self.pass_through & set(onward)) - named
        from_outside = reach(i for i, e in self.elements.items()
                             if e["class"] in ("actor", "external_system") and self._placed(i) == "internet")
        for i in self.pass_through & set(onward) & named - from_outside:
            public = self._placed(i) == "internet" or self.in_public_subnet(i)
            if public and self.types(i) & USUALLY_PUBLIC:
                entries.add(i)
        return entries

    def _placed(self, element_id):
        types = {self.boundaries[b]["type"] for b in self.chain(self.elements[element_id]["boundary"])}
        return "internet" if "internet" in types else "partner" if "partner" in types else "internal"

    def external(self, element_id):
        return self.elements[element_id]["class"] in ("actor", "external_system") or element_id in self.entries

    def caller_name(self, element_id):
        name = self.elements[element_id]["name"]
        return f"an unknown caller of {name}" if element_id in self.entries else name

    def members(self, boundary_id):
        return [i for i, e in self.elements.items() if boundary_id in self.chain(e["boundary"])]

    def _linked_flows(self):
        return [f for f in self.flows.values() if f["source"] in self.elements and f["target"] in self.elements]

    def _calls(self):
        """A call runs from a caller to the first element that is not a pass-through (load balancer, endpoint...)."""
        requests = [f for f in self._linked_flows() if f.get("type", "request") == "request"]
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
            call = out.setdefault(key, {"id": key, "origin": origin, "target": node, "hops": [], "via": [],
                                        "to_target": False, "to_origin": False, "data": set()})
            call["hops"] += [h["id"] for h in hops if h["id"] not in call["hops"]]
            call["via"] += [v for v in via if v not in call["via"]]
            for hop in hops:
                direction = hop.get("data_direction", "source_to_target")
                call["to_target"] |= direction in ("source_to_target", "both")
                call["to_origin"] |= direction in ("target_to_source", "both")
                call["data"] |= set(hop.get("data", []))

        for f in requests:
            if f["source"] not in self.pass_through or f["source"] in self.entries:
                walk(f["source"], f, [], [])
        return out

    def segments(self):
        """Encrypted connections: a hop plus the hops after it that do not end the connection."""
        flows = self._linked_flows()
        passing = {i for i in self.pass_through if self.types(i) & NOT_A_TERMINATOR}
        out = []
        for first in flows:
            if first["source"] in passing and first["source"] not in self.entries:
                continue
            pending, chains = [[first]], []
            while pending:
                chain = pending.pop()
                end = chain[-1]["target"]
                onward = [f for f in flows if f["source"] == end and end in passing and f not in chain]
                if onward:
                    pending += [chain + [f] for f in onward]
                else:
                    chains.append(chain)
            ends = {}           # two routes to the same place are one connection, so its id stays unique
            for chain in chains:
                ends.setdefault(chain[-1]["target"], []).append(chain)
            for end, routes in ends.items():
                out.append({"id": first["id"] if len(ends) == 1 else f"{first['id']}--{end}", "fact_id": first["id"],
                            "source": first["source"], "target": end,
                            "hops": list(dict.fromkeys(f["id"] for chain in routes for f in chain)),
                            "via": list(dict.fromkeys(f["target"] for chain in routes for f in chain[:-1])),
                            "data": set().union(*[set(f.get("data", [])) for chain in routes for f in chain])})
        return out

    def segment_fact(self, segment, name):
        """The fact that decides the whole connection.

        A vouched-for "none" on any hop, else what was said about the connection as a whole (kept on its first
        hop), else an unsafe claim on any hop, else the first hop.
        """
        facts = [self.flows[h].get("facts", {}).get(name) for h in segment["hops"]]
        stated = next((f for f in facts if value_of(f) == "none" and trusted(f)), None)
        if stated:
            return stated
        if facts[0] and facts[0].get("whole_connection"):
            return facts[0]
        deciding = next((f for f in facts if value_of(f) == "none"), facts[0])
        asked = facts[0] and facts[0].get("asked")      # somebody was asked about this connection
        return {**deciding, "asked": asked} if asked and deciding is not facts[0] else deciding

    # ---------- data ----------
    def assets_of(self, element_id):
        """Data an element stores, processes, sends or receives (a log sender does not hold the logs)."""
        out = {r["target"] for r in self.review["relations"]
               if r["type"] in ("stores", "processes") and r["source"] == element_id}
        for f in self.flows.values():
            sends_only = f.get("type") == "telemetry" and element_id == f["source"]
            if element_id in (f["source"], f["target"]) and not sends_only:
                out |= set(f.get("data", []))
        return out

    def _asset_value(self, asset, name):
        return value_of(self.assets[asset].get("facts", {}).get(name))

    def data_level(self, asset_ids, need=False):
        """(level, facts still open as answer ids, lowest index it can be). 'unknown' means an answer could raise it.

        need=False: how sensitive the data is (classification, raised by personal, card or health data).
        need=True: how badly the business needs it available.
        """
        name, scale = ("availability_need", NEEDS) if need else ("classification", LEVELS)
        known, unknown = [], []
        for asset in sorted(asset_ids):
            facts = self.assets[asset].get("facts", {})
            value = self._asset_value(asset, name)
            floor = 0
            if not need:
                categories = self._asset_value(asset, "categories")
                floor = max((CATEGORY_FLOOR.get(c, 0) for c in categories or []), default=0)
                if floor < len(LEVELS) - 1 and not excluded(facts.get("categories")) \
                        and (categories is None or not trusted(facts["categories"])):
                    unknown.append(f"{asset}.categories")
            if value is not None:
                floor = max(scale.index(value), floor)
            if excluded(facts.get(name)):
                floor = max(floor, WAIVED)
            elif value is None or not trusted(facts[name]):
                unknown.append(f"{asset}.{name}")  # a guess can raise the level, never cap it
            known.append(floor)
        low = max(known, default=0)
        if not asset_ids or (unknown and low < len(LEVELS) - 1):
            return "unknown", unknown, low
        return LEVELS[low], [], low

    def waived(self, asset_ids, need=False):
        """Is the level used for these assets a stand-in, because a label was marked not applicable?"""
        name = "availability_need" if need else "classification"
        return any(excluded(self.assets[a].get("facts", {}).get(name)) for a in asset_ids) \
            and self.data_level(asset_ids, need)[2] == WAIVED

    # ---------- reachability ----------
    def zone(self, element_id):
        placed = self._placed(element_id)
        if placed == "internet":
            return "internet"
        if element_id not in self.entries:
            return placed
        reach = self.elements[element_id].get("facts", {}).get("reachable_from")
        said = value_of(reach)
        if said is not None and trusted(reach):
            return said
        if self.proven:                 # a caller nobody drew confirms nothing by itself, wherever it is drawn
            return "internal"
        if excluded(reach):
            return placed
        public = said == "internet" or self.in_public_subnet(element_id) or not self._closed_subnet(element_id)
        return "internet" if public else "partner"   # undrawn means unknown, not safe

    def _calls_through(self, element_id):
        return [c for c in self.calls.values() if c["target"] == element_id or element_id in c["via"]]

    def _routes(self, element_id):
        return [self.boundaries[b].get("facts", {}).get("internet_route")
                for b in self.chain(self.elements[element_id]["boundary"]) if self.boundaries[b]["type"] == "subnet"]

    def in_public_subnet(self, element_id):
        """May a subnet around it be reached from the internet?

        For the worst case, yes until a person or a service says otherwise: an unanswered route, or a "private"
        read from a drawing, rules nothing out. In the proven view only a vouched-for "yes" counts.
        """
        return any(not excluded(route) and (value_of(route) == "yes" if trusted(route) else not self.proven)
                   for route in self._routes(element_id))

    def _closed_subnet(self, element_id):
        return any(trusted(route) and value_of(route) == "no" for route in self._routes(element_id))

    def reached(self):
        """What outside input arrives at indirectly: element -> zone one step behind its origin."""
        if self._reached is None:
            onward = {}
            for c in self.calls.values():
                onward.setdefault(c["origin"], set()).add(c["target"])
                if c["to_origin"]:
                    onward.setdefault(c["target"], set()).add(c["origin"])
            self._reached = {}
            for origin in self.elements:
                if not self.external(origin):
                    continue
                zone, seen = behind(self.zone(origin)), {origin}
                pending = [c["target"] for c in self.calls.values() if c["origin"] == origin]
                while pending:
                    node = pending.pop()
                    for nxt in onward.get(node, ()):
                        if nxt not in seen and not self.external(nxt):
                            seen.add(nxt)
                            pending.append(nxt)
                            self._reached[nxt] = max(zone, self._reached.get(nxt, "internal"), key=ZONES.index)
        return self._reached

    def exposure(self, element_id):
        zones = [self.zone(element_id), self.reached().get(element_id, "internal")]
        zones += [self.zone(c["origin"]) for c in self._calls_through(element_id)]
        element = self.elements[element_id]
        restriction = element.get("facts", {}).get("network_restriction")
        restricted = value_of(restriction) == "callers_only" and trusted(restriction)
        # An unsettled restriction counts as open for the worst case, and as closed for what is confirmed.
        # Only data stores are asked about it; for the rest a confirmed public subnet is all there is to know.
        restricted = restricted or (self.proven and element["class"] == "data_store"
                                    and value_of(restriction) is None and not excluded(restriction))
        if element["class"] in ("compute", "data_store", "integration") and self.in_public_subnet(element_id) and not restricted:
            zones.append("internet")
        return max(zones, key=ZONES.index)

    def authn(self, element_id):
        """(weakest authentication on the way in, call facts that are still unknown, what the answer can be)."""
        values, unknown = [], []
        for call in self._calls_through(element_id):
            fact = self.call_fact(call["id"], "authentication")
            if excluded(fact):
                continue
            value = value_of(fact)
            pending = self.implied_pending(call["id"])
            if pending:                             # guaranteed only while the policy is not public
                value = None
                unknown.append(pending)
            elif value is None or (value != "none" and not trusted(fact)):
                value = None
                unknown.append(f"{call['id']}.authentication")
            values.append("unknown" if value is None else STRENGTH[value])
        # the weakest way in cannot turn out stronger than one already known to be weak
        options = ["none", "single"] if "single" in values else ["none", "single", "strong"]
        for level in ("none", "unknown", "single"):
            if level in values:
                return level, unknown, options
        return ("strong" if values else "single"), unknown, options

    def call_fact(self, call_id, name):
        """A stated fact about a call, or what the called service guarantees by itself."""
        fact = self.review.get("call_facts", {}).get(call_id, {}).get(name)
        if fact is None and name == "authentication" and call_id in self.calls:
            target = self.elements[self.calls[call_id]["target"]]
            public = value_of(target.get("facts", {}).get("access_policy")) == "public"
            if target.get("service") in IMPLIED_AUTHENTICATION and not public:
                return {"value": "cloud_iam", "status": "known", "source": "derived",
                        "evidence": {"note": IMPLIED_AUTHENTICATION[target["service"]]}}
        return fact

    def implied_pending(self, call_id):
        """The answer that the service's own sign-in still hangs on: whether its policy is public. Or None."""
        if "authentication" in self.review.get("call_facts", {}).get(call_id, {}) or call_id not in self.calls:
            return None
        target = self.elements[self.calls[call_id]["target"]]
        if target.get("service") not in IMPLIED_AUTHENTICATION or target["class"] != "integration":
            return None
        policy = target.get("facts", {}).get("access_policy")
        return None if trusted(policy) or excluded(policy) else f"{target['id']}.access_policy"

    def receives_data(self, element_id):
        """Every request carries input to its target; a caller receives what it reads."""
        return any(c["target"] == element_id or (c["origin"] == element_id and c["to_origin"]) for c in self.calls.values())

    def consumes(self, element_id):
        """Does it take messages from a queue or bus?"""
        return any(c["origin"] == element_id and c["to_origin"] and self.elements[c["target"]]["class"] == "integration"
                   or c["target"] == element_id and c["to_target"] and self.elements[c["origin"]]["class"] == "integration"
                   for c in self.calls.values())
