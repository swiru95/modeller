# Design review and threat modelling

PASTA as the process, STRIDE as the threat finder, over a graph of the architecture. This is step 1:
the model, the rules, the review process and the AI gateway. The rules alone compute risk; a model only
proposes. It uses the knowledge base in `../data-schema`. The process and its commands are described in
[docs/threat-modelling-process.md](../docs/threat-modelling-process.md).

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

- A rule names one property. A safe value that a person confirmed, or that the service guarantees,
  makes the threat **covered**. A safe value only read from a document makes it **assumed**. An unsafe
  value makes it **open**; no value makes it **conditional**, with a range over the possible answers.
- Scores come from `data-schema/scripts/risk.py`, plus framework rules in `engine.py`: a confirmed
  control lowers likelihood (to 0.5, or 1 for weaker controls), a partial one by a step, threats
  needing a foothold count one step less exposed, and availability threats use availability need.
- Every threat has two risks. **Confirmed** is the band the known facts prove, and only an unsafe
  value that a person or the service itself vouches for confirms anything. It is worked out a second
  time on those facts alone, so a claim read from a document or an unanswered question about who can
  reach something never confirms. **Could be** is the worst the missing facts still allow, and the
  explanation says what it takes for granted.
- A drawing can raise a risk but never cap it: until somebody confirms a subnet is private, the worst
  case includes the internet. The drawing's components and arrows themselves are taken as given.
- A data label marked not applicable is treated as confidential (or a high availability need), never
  as the lowest.
- Objectives are not guessed: answering criticality or who attacks can raise what could be. So can an
  answer that contradicts an earlier one.
- Questions come in three rounds: the facts that decide the possible Criticals, then the Highs, then
  the rest (`tier` in `results.json`).
- A call (`origin~target`) runs through load balancers and endpoints to the first element behind them.
  Encryption is one threat per connection.
- Attack paths follow legitimate access freely; taking control of a new workload needs a weakness.
- What was not assessed is listed, never silently dropped.

## The map

`holo.js` draws it on a canvas with no dependencies; the report and the extension share it. The page
makes no network requests.

## Not done yet

Parsers for Terraform, Bicep and Kubernetes files, privacy threats, and rules for Azure, M365 and on-premises. Rules, severities,
control mappings and risk weights are unreviewed drafts.
