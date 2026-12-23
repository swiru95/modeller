# Design review and threat modelling

PASTA as the process, STRIDE as the threat finder, over a graph of the architecture. This is step 1:
the model and the rules, with no AI. It uses the knowledge base in `../data-schema`.

## Run

    PY=data-schema/.venv/bin/python          # needs jsonschema
    $PY framework/tm.py run reviews/reference-aws
    open reviews/reference-aws/report.html

Answer a question (the id is in the report), which reruns the analysis and lists what changed:

    $PY framework/tm.py answer reviews/reference-aws orders.classification confidential --note "product owner"
    $PY framework/tm.py answer reviews/reference-aws 'customer~order-api.authentication' token --note "API team"
    $PY framework/tm.py dismiss reviews/reference-aws queue-block:sqs --reason "handled by the consumer"

Tests: `$PY -m unittest discover -s framework/tests`

The VS Code extension that shows the same review is in [../extension](../extension/README.md).

## Files

| Path | Content |
|---|---|
| `reviews/<name>/review.json` | The only source of truth: boundaries, elements, data, flows, facts, decisions |
| `reviews/<name>/results.json`, `report.html` | Regenerated on every run; do not edit |
| `catalog/classes.json` | Object classes and their STRIDE letters |
| `catalog/properties.json` | Security properties per class, with the follow-up question for each |
| `catalog/stride_rules.json` | Rules: the property that closes a threat, severity, mitigation, control ids |
| `modeller/` | `graph` (derived facts), `engine` (threats, questions), `results` (controls, mitigations, paths), `report`, `holo.js` |

## How a threat is judged

- A rule names one property. A safe value makes the threat **covered**, another value **open**,
  no value **conditional**, with a risk range over the possible answers.
- A fact from a document or a model counts only with evidence.
- Scores come from `data-schema/scripts/risk.py`, with two additions: a control in place caps the
  risk at Low, and availability and logging threats ignore data classification.
- A call (`origin~target`) runs through load balancers and endpoints to the first element behind
  them, so authentication is asked once, end to end.
- Questions are ordered by how far the answer can move the risk, weighted towards High and Critical.
- A log sender is not counted as holding the log data; the collector is.

## The map

Drag objects, or a zone title to move everything in it; drag empty space to rotate; shift-drag to
pan; click the map and scroll to zoom. **Layers** separates actors, security, network, compute,
messaging and data by height. Positions are kept in the browser; **Export layout** downloads them.
The page makes no network requests.

## Not done yet

Decomposition from a diagram (step 2), AI threats and mitigations (step 4), privacy threats and Azure, M365 and on-premises coverage (step 5). Rules, severities,
control mappings and risk weights are unreviewed drafts.
