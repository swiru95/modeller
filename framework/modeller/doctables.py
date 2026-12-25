"""What the tables of an architecture reference say, read by code and laid over what a model drafted.

A table is the author's own cell-by-cell statement, so no model is asked what it means. The vocabulary is fixed: a
cell that is not understood is reported, never guessed, and an empty one stays unknown and becomes a question.
What is read is still a claim from a document, to be confirmed like any other.
"""
import re

UNSAID = ("", "-", "?", "unknown", "n/a", "tbd", "not known")

# column heading -> property; "Encryption" and "Lifetime" mean one thing between two parts and another about one
COLUMNS = {
    "from": "from", "to": "to", "what is sent": "sends", "used by": "used by",
    "store": "name", "queue": "name", "store or queue": "name", "service": "name", "service or function": "name",
    "component": "name", "part": "name", "credential": "credential",
    "how the receiver checks the caller": "authentication", "authentication": "authentication",
    "what the caller may do": "authorisation", "authorisation": "authorisation", "credential lifetime": "credential_lifetime",
    "encryption at rest": "encryption_at_rest", "public": "public_access", "public access": "public_access",
    "who can connect": "network_restriction", "backup": "backup", "deletion protection": "deletion_protection",
    "access logging": "access_logging", "change tracking": "change_tracking", "who may send and read": "access_policy",
    "dead letter queue": "dead_letter_queue", "volume limit": "quota", "input validation": "input_validation",
    "rate limiting": "rate_limiting", "repeated messages": "replay_protection", "tenant isolation": "tenant_isolation",
    "secrets": "secrets_handling", "cloud identity": "workload_identity", "images": "image_assurance",
    "security logging": "security_logging", "may do": "privilege",
}

_NO = ("no", "none", "off", "disabled")
_YES = ("yes", "on", "enabled")
_LIFE = {"long_lived": ("long lived", "never expires"), "short_lived": ("short lived", "rotated")}
WORDS = {
    "encryption_in_transit": {"none": ("none", "no", "not encrypted", "plain", "plain http", "http", "plaintext"),
                              "tls": ("tls", "https"), "mutual_tls": ("mutual tls", "mtls"), "vpn": ("vpn",)},
    "authentication": {"none": ("none", "not at all", "anonymous"), "shared_secret": ("shared secret", "password", "api key"),
                       "token": ("token", "signed token", "jwt", "oauth", "oidc"),
                       "mutual_tls": ("mutual tls", "mtls", "client certificate"),
                       "cloud_iam": ("cloud iam", "iam", "iam role", "managed identity"),
                       "sso_mfa": ("sso with mfa", "single sign on with mfa")},
    "authorisation": {"none": ("anything", "none"), "coarse": ("by role", "coarse"),
                      "fine_grained": ("fine grained", "per object", "least privilege")},
    "credential_lifetime": _LIFE, "credential_type": _LIFE,
    "encryption_at_rest": {"none": ("none", "no", "not encrypted"), "provider_key": ("provider key",),
                           "customer_key": ("customer key", "own key", "customer managed key")},
    "public_access": {"yes": ("yes",), "no": ("no",)},
    "network_restriction": {"any": ("any", "anyone"), "network": ("the network", "network"), "callers_only": ("callers only",)},
    "backup": {"none": _NO, "enabled": ("enabled", "yes", "not tested"), "tested": ("tested", "restore tested")},
    "deletion_protection": {"none": _NO, "enabled": _YES},
    "access_logging": {"none": _NO, "enabled": _YES},
    "change_tracking": {"none": _NO, "enabled": _YES},
    "access_policy": {"public": ("public", "anyone"), "broad": ("broad",), "least_privilege": ("least privilege",)},
    "dead_letter_queue": {"none": _NO, "configured": ("yes", "configured")},
    "quota": {"none": _NO, "enforced": ("yes", "enforced")},
    "rate_limiting": {"none": _NO, "enforced": ("yes", "enforced")},
    "input_validation": {"none": _NO, "partial": ("partial",), "enforced": ("yes", "enforced")},
    "replay_protection": {"none": _NO, "idempotent": ("yes", "idempotent")},
    "tenant_isolation": {"none": _NO, "enforced": ("yes", "enforced")},
    "secrets_handling": {"in_code_or_env": ("in code", "environment variables"), "kubernetes_secret": ("kubernetes secret",),
                         "secrets_manager": ("secrets manager", "vault", "key vault"), "no_secrets": ("no secrets",)},
    "workload_identity": {"node_role": ("node role", "host identity"), "static_keys": ("static keys", "access keys"),
                          "broad_role": ("broad role",), "least_privilege_role": ("least privilege role", "least privilege")},
    "image_assurance": {"none": ("none", "neither"), "scanned": ("scanned", "scanned not signed"),
                        "signed_and_scanned": ("signed and scanned", "scanned and signed")},
    "security_logging": {"none": ("none",), "application": ("application logs", "application"),
                         "security_events": ("security events",)},
    "privilege": {"broad": ("broad", "admin"), "least_privilege": ("least privilege", "only what it needs")},
}


def _plain(text):
    """Lower case words only: how cells, headings and names are compared."""
    return " ".join(re.sub(r"[^a-z0-9]+", " ", str(text).casefold()).split())


def _singular(text):
    """Plain words with a plural "s" taken off: a table says "Line collectors" where the drawing has "Line collector"."""
    return " ".join(w[:-1] if len(w) > 3 and w.endswith("s") and not w.endswith("ss") else w for w in _plain(text).split())


def read(body):
    """[(columns, [(row text, {column: cell})])] for every Markdown table outside code blocks."""
    out, block = [], []
    body = re.sub(r"(?ms)^(```|~~~).*?^\1[^\n]*$", "", body)
    for line in [*body.splitlines(), ""]:
        if line.strip().startswith("|"):
            block.append(line.strip())
            continue
        if len(block) > 2 and re.fullmatch(r"[|\s:-]+", block[1]):
            split = lambda row: [c.strip() for c in re.split(r"(?<!\\)\|", row.strip().strip("|"))]
            columns = [COLUMNS.get(_plain(c), _plain(c)) for c in split(block[0])]
            out.append((columns, [(row, dict(zip(columns, split(row)))) for row in block[2:]]))
        block = []
    return out


def understood(columns):
    """Whether code reads a table with these columns; any other table is left to the model."""
    return "from" in columns and "to" in columns or "name" in columns or "credential" in columns


def rows_read(body):
    """The rows code reads. A model's facts may not rest on those: it would read its own meaning into them, such as
    "none" into an empty cell."""
    return {raw for columns, table in read(body) if understood(columns) for raw, _ in table}


def without_read_tables(body):
    rows = rows_read(body)
    return "\n".join(line for line in body.splitlines() if line.strip() not in rows)


def _value(prop, cell, problems, where):
    said = _plain(cell)
    if cell.strip().lower() in UNSAID or not said:
        return None
    for value, words in WORDS.get(prop, {}).items():
        if said == _plain(value) or said in (_plain(w) for w in words):
            return value
    allowed = ", ".join(w[0] for w in WORDS.get(prop, {}).values())
    problems.append(f"{where}: '{cell}' is not understood for {prop.replace('_', ' ')}; write one of: {allowed}")
    return None


def _finder(items):
    """name -> id: the same words, or else the one part whose name contains them or is contained in them.
    Words are tried as written first, and only then without the plural."""
    def find(cell):
        for form in (_plain, _singular):
            said = form(cell)
            if said.startswith("the "):
                said = said[4:]
            if not said:
                return None
            names = {x["id"]: form(x["name"]) for x in items}
            exact = [i for i, n in names.items() if n == said or form(i) == said]
            if len(exact) == 1:
                return exact[0]
            near = [i for i, n in names.items() if f" {said} " in f" {n} " or f" {n} " in f" {said} "]
            if len(near) == 1:
                return near[0]
            if exact or near:       # several parts fit: say so rather than pick one
                return None
        return None

    return find


def _path(flows, source, target, between):
    """The flows from source to target: the direct one, else the way through load balancers and the like."""
    direct = [f for f in flows if f["source"] == source and f["target"] == target]
    if direct:
        return direct
    queue = [(source, [])]
    seen = {source}
    while queue:
        node, taken = queue.pop(0)
        for flow in flows:
            if flow["source"] != node or flow["target"] in seen:
                continue
            if flow["target"] == target:
                return taken + [flow]
            if flow["target"] in between:
                seen.add(flow["target"])
                queue.append((flow["target"], taken + [flow]))
    return []


def apply(draft, texts, cat):
    """Lay the tables of the documents over the draft, in place. Returns what could not be placed or understood."""
    problems = []
    rows = [(name, columns, raw, row) for name, body in texts for columns, table in read(body) for raw, row in table]
    elements = {e["id"]: e for e in draft["elements"]}
    find, find_data = _finder(draft["elements"]), _finder(draft["data_assets"])
    calls = {(c["source"], c["target"]): c for c in draft.setdefault("calls", [])}

    def put(owner, kind, prop, value, raw, file):
        definition = cat["properties"].get(kind, {}).get(prop)
        if definition and value in definition["values"]:
            owner.setdefault("facts", {})[prop] = {"value": value, "status": "inferred", "source": "ai_extracted",
                                                   "evidence": {"quote": raw[:600], "note": f"from a table in {file}"}}
            return True
        return False

    between = {i for i, e in elements.items() if e["class"] == "network" or e["class"] == "security_service"}
    connections = [r for r in rows if "from" in r[1] and "to" in r[1]]
    # rows about a longer way first, so that a row about one link of it has the last word on that link
    connections.sort(key=lambda r: any(f["source"] == find(r[3].get("from", "")) and f["target"] == find(r[3].get("to", ""))
                                       for f in draft["flows"]))
    for file, _, raw, row in connections:
        source, target = find(row.get("from", "")), find(row.get("to", ""))
        where = f"{row.get('from', '?')} to {row.get('to', '?')}"
        if not source or not target:
            if any(c.strip() for c in row.values()):
                problems.append(f"{where}: no part of the drawing is called {row.get('from' if not source else 'to')!r}")
            continue
        hops = _path(draft["flows"], source, target, between)
        if not hops:    # the table says they talk; the drawing missed it
            taken = {f["id"] for f in draft["flows"]}
            number = next(n for n in range(1, len(taken) + 2) if f"table-{n}" not in taken)
            data = [a for a in [find_data(row.get("sends", ""))] if a]
            hops = [{"id": f"table-{number}", "source": source, "target": target, "data": data}]
            draft["flows"].append(hops[0])
        for column, cell in row.items():
            if column not in ("from", "to", "sends", "encryption", "authentication", "authorisation", "credential_lifetime") \
                    and cell.strip().lower() not in UNSAID:
                problems.append(f"{where}: the column '{column.replace('_', ' ')}' is not one the tool reads")
        value = _value("encryption_in_transit", row.get("encryption", ""), problems, where)
        if value:
            for flow in hops:
                put(flow, "flow", "encryption_in_transit", value, raw, file)
        for prop in ("authentication", "authorisation", "credential_lifetime"):
            value = _value(prop, row.get(prop, ""), problems, where)
            if value:
                call = calls.setdefault((source, target), {"source": source, "target": target})
                put(call, "call", prop, value, raw, file)

    for file, columns, raw, row in rows:
        if "credential" in columns and row.get("credential", "").strip():
            user = find(row.get("used by", ""))
            if not user:
                problems.append(f"{row['credential']}: no part of the drawing is called {row.get('used by', '')!r}")
                continue
            slug = "credential-" + _plain(row["credential"]).replace(" ", "-")[:40]
            identity = next((e for e in elements.values()      # the model may have drawn it already
                             if e["class"] == "identity" and _singular(e["name"]) == _singular(row["credential"])),
                            elements.get(slug))
            if not identity:
                identity = elements[slug] = {"id": slug, "class": "identity", "name": row["credential"][:120],
                                             "boundary": elements[user]["boundary"]}
                draft["elements"].append(identity)
            used = {"type": "authenticates_as", "source": user, "target": identity["id"]}
            if used not in draft["relations"]:
                draft["relations"].append(used)
            for prop, column in (("credential_type", "lifetime"), ("privilege", "privilege")):
                value = _value(prop, row.get(column, ""), problems, row["credential"])
                if value:
                    put(identity, "identity", prop, value, raw, file)
        elif "name" in columns and row.get("name", "").strip():
            found = find(row["name"])
            said = {c: v for c, v in row.items() if c != "name" and v.strip().lower() not in UNSAID}
            if not found:
                if said:
                    problems.append(f"{row['name']}: no part of the drawing has that name")
                continue
            kind = elements[found]["class"]
            for column, cell in said.items():
                if column not in WORDS:
                    problems.append(f"{row['name']}: the column '{column.replace('_', ' ')}' is not one the tool reads")
                    continue
                value = _value(column, cell, problems, row["name"])
                if value and not put(elements[found], kind, column, value, raw, file):
                    problems.append(f"{row['name']}: {column.replace('_', ' ')} does not apply to a {kind.replace('_', ' ')}")
    draft["calls"] = list(calls.values())
    return problems


SECURITY = re.compile(r"(?i)\b(encrypt\w*|tls|https?|vpn|authenticat\w*|authoris\w*|authoriz\w*|passwords?|secrets?|tokens?|keys?|"
                      r"certificates?|mfa|sign|signed|signs|sso|roles?|permissions?|admin\w*|access\w*|public\w*|private|internet|"
                      r"firewall|waf|logs?|logged|logging|audit\w*|alerts?|backups?|restore[ds]?|delet\w*|retention|scan\w*|"
                      r"validat\w*|rate|tenants?|credentials?)\b")


def unused(texts, quotes, limit=40):
    """Sentences that speak of security and that no kept fact quotes: said, and not in the model."""
    flat = lambda value: " ".join(value.split()).lower()
    held = [flat(q) for q in quotes if q]
    out = []
    for _, body in texts:
        body = re.sub(r"(?ms)^(```|~~~).*?^\1[^\n]*$", "", body)
        body = re.sub(r"\[picture [^\]]*\]", "", body)
        paragraphs = re.split(r"\n\s*\n", "\n".join(x for x in body.splitlines() if not x.strip().startswith(("#", "|"))))
        for paragraph in paragraphs:
            for sentence in re.split(r"(?<=[.!?])\s+", " ".join(paragraph.split())):
                said = flat(sentence)
                if SECURITY.search(sentence) and sentence not in out and not any(q in said or said in q for q in held):
                    out.append(sentence)
    return out[:limit]
