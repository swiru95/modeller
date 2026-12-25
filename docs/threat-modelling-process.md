# Threat modelling and security design review: the process

This is the process the tool follows. What it still lacks is listed under [Where the current tool stands](#where-the-current-tool-stands).

**Summary.** PASTA gives the order of work and STRIDE classifies the threats, both trimmed. There are seven steps and five recorded human gates. The rules engine is the deterministic baseline and the only thing that computes risk. AI proposes (graph, extra threats, mitigations, challenges) and a named person confirms each proposal before it counts. A missing fact is carried at its worst case until someone answers it or the risk owner accepts it unanswered. A review is a living file that re-runs when something changes.

There are two paths: **full** (new or critical system, all steps) and **light** (a change to a reviewed system: steps 2 to 7 for the changed part only).

Two trims to the textbook methods:

- **PASTA stage 5** means design weaknesses checked against vendor baselines, not scanner findings, because no scanner data is loaded.
- **STRIDE** misses business abuse and privacy. AI and human proposals cover that gap; a privacy pack (LINDDUN) can come later.

## 1. End to end

```mermaid
flowchart TD
    T(["Trigger: new design, or a change"]) --> P{"New or critical system?"}
    P -->|"yes: full path"| S1["1 Objectives<br/>PERSON: purpose, data classes, criticality, attackers"]
    P -->|"no: light path, changed part only"| S2
    S1 --> G1{{"GATE 1 - business owner<br/>objectives confirmed"}}
    G1 --> S2["2 Decompose into a graph<br/>AI proposes from diagram or IaC, PERSON corrects<br/>missing facts stay marked unknown"]
    S2 --> G2{{"GATE 2 - system owner<br/>the model matches the system"}}
    G2 -->|"no"| S2
    G2 -->|"yes"| S3["3 Find threats<br/>RULES: STRIDE on every element, call, hop, boundary<br/>AI: proposes threats the rules cannot express"]
    S3 --> G3{{"GATE 3 - reviewer<br/>each AI threat kept or rejected"}}
    G3 --> S4["4 Rank<br/>RULES: confirmed and could-be risk,<br/>attack paths, questions in rounds"]
    S4 --> Q{"Does an unknown fact still decide<br/>a possible Critical or High?"}
    Q -->|"yes"| S5["5 Interview round<br/>PERSON answers with evidence, or names who to ask"]
    S5 -->|"new facts, rules rerun"| S4
    Q -->|"no, or time is up"| S6["6 Respond<br/>RULES and AI propose mitigations, AI challenges the result<br/>PERSON decides: mitigate, eliminate, transfer, accept"]
    S6 --> G4{{"GATE 4 - risk owner<br/>signs decisions, accepted risk and accepted unknowns"}}
    G4 -->|"not accepted"| S6
    G4 -->|"signed"| S7["7 Verify and watch<br/>PERSON attaches evidence that mitigations exist<br/>RULES rerun on every trigger and diff"]
    S7 --> G5{{"GATE 5 - reviewer<br/>evidence checked"}}
    G5 -->|"evidence missing"| S6
    G5 -->|"change trigger"| P
    classDef gate fill:#ffe08a,stroke:#b35900,stroke-width:3px,color:#000
    class G1,G2,G3,G4,G5 gate
```

Hexagons are human gates. Each is a recorded action (name and date), even when one person holds every role.

| Step (PASTA stage) | Goal | Inputs | Outputs | Who | To move on |
|---|---|---|---|---|---|
| 1 Objectives (1) | Know what is worth protecting | Business purpose, data classification, compliance, attackers | Objectives, impact scale | Person | Gate 1: no objective unknown |
| 2 Decompose (2, 3) | A graph that matches the system | Reference architecture, diagram, IaC, documents | Asset map, components with properties, unknowns marked | AI proposes, person corrects | Gate 2: every element in scope, or out with a reason |
| 3 Find threats (4, 5) | A complete candidate list | Graph, rule catalog, baselines | Threats, each tied to the fact that decides it; a "not assessed" list | Rules, then AI | Gate 3: no AI threat left untriaged |
| 4 Rank (6, 7) | Know what matters first | Threats, facts | Confirmed and could-be risk, attack paths, questions in rounds | Rules | Automatic |
| 5 Interview (loop) | Turn unknowns into facts | Round 1 decides Criticals, 2 Highs, 3 the rest | Facts with who, when and evidence | Person | No unknown decides a possible Critical; Highs settled, or asked with a name and date |
| 6 Respond | A decision per threat | Ranked threats, existing and compensating controls | Mitigations as testable requirements with owner and date; acceptances with expiry | Rules and AI propose, person decides | Gate 4: risk owner signs |
| 7 Verify and watch | Keep it true | Evidence, change triggers | Verified threats, changes since last sign-off | Person, rules | Gate 5: evidence checked; never final |

## 2. Life of one threat

```mermaid
stateDiagram-v2
    [*] --> Proposed: AI or a person suggests it
    [*] --> Conditional: a rule fires and the deciding fact is unknown
    [*] --> Assumed: a rule fires and the safe value is only a document claim
    Proposed --> Conditional: reviewer keeps it
    Proposed --> Rejected: reviewer rejects it with a reason
    Assumed --> Covered: a person confirms the safe value
    Assumed --> Open: a person confirms it is unsafe
    Conditional --> Covered: safe answer from a named person
    Conditional --> Open: unsafe answer from a named person
    Conditional --> Accepted: risk owner accepts the worst case
    Open --> Planned: mitigation with owner and date
    Open --> Accepted: risk owner signs with an expiry date
    Open --> Rejected: not applicable, with a reason
    Planned --> Covered: owner reports it done
    Covered --> Verified: evidence checked
    Verified --> Reopened: change trigger or failed check
    Accepted --> Reopened: expiry or change trigger
    Rejected --> Reopened: the reason no longer holds
    Reopened --> Conditional: affected facts reset to unknown
```

A rule can also put a threat straight into Open or Covered when a person has already confirmed the fact. No state is final. **Covered** means a named person said so; **Verified** means an artifact shows it.

## 3. Using AI safely

```mermaid
sequenceDiagram
    actor R as Reviewer
    participant T as Tool
    participant G as Model gateway
    participant M as Chosen model
    participant V as Validator
    R->>T: Run an AI step and pick the model
    T->>G: Task, graph and source documents
    alt review is private and the model is not self-hosted
        G-->>R: Refused, nothing leaves the machine
    else allowed
        G->>M: Minimum context, documents passed as data only
        M-->>G: Proposals as JSON, each with a quote or a reason
        G->>V: Proposals plus model name and prompt version
        V->>V: Check schema, ids, catalog values, quotes
        V-->>T: Valid proposals (failures are logged and dropped)
        T->>T: Store as proposals, never trusted
        T-->>R: Each proposal with its evidence
        R->>T: Confirm, correct or reject each one
        T->>T: Record who and when, rerun the rules
    end
```

For every AI step (decompose, find threats, propose mitigations, challenge):

- AI output may raise the could-be risk. It never lowers confirmed risk, closes a threat or computes a score.
- The model has no tools and no write access. Text inside diagrams and documents is untrusted input.
- Track how many proposals are kept, per model and per step.

## 4. Running it again

```mermaid
flowchart LR
    subgraph TR["Triggers, each with an owner"]
        A["Design change: element, flow,<br/>boundary, third party, AI component"]
        B["IaC or cloud change,<br/>posture finding"]
        C["New exposure or identity change"]
        D["Data or business change"]
        E["Incident, pentest, red team finding"]
        F["Rule or knowledge base update"]
        H["Clock: old fact, expired acceptance,<br/>periodic refresh"]
    end
    A --> U2["Step 2 for the changed part,<br/>then gate 2"]
    B --> U3["Affected facts reset to unknown<br/>or marked conflicting"]
    C --> U3
    H --> U3
    D --> U1["Step 1 objectives,<br/>then gate 1"]
    E --> U4["Add or reopen the threat,<br/>reset contradicted facts"]
    U1 --> RR["Rules rerun on the whole graph"]
    U2 --> RR
    U3 --> RR
    U4 --> RR
    F --> RR
    RR --> DF["Compare with the last signed baseline"]
    DF --> X{"New threat, higher risk,<br/>or reopened?"}
    X -->|"yes"| L["Light path for the changes,<br/>then gate 4 again"]
    X -->|"no"| N["Log: no change.<br/>Sign-off stands"]
```

Events drive the review. A periodic refresh (quarterly for the most critical systems) is only the backstop. The rules are cheap, so they rerun on everything; AI steps rerun only for new or changed elements.

## 5. Roles and "good enough"

| Role | Does | Must not |
|---|---|---|
| Reviewer (security architect) | Runs the process, triages AI output, checks evidence | Accept risk for the business |
| System owner | Confirms the model, answers technical questions, owns mitigations | Leave a question without a name and date |
| Business or risk owner | Sets objectives and data classes, signs acceptances | Sign without seeing the could-be risk |
| Rules engine | Threats, both risks, questions, attack paths, changes | Guess a missing fact |
| AI | Proposes and challenges | Decide, score or confirm anything |

A review is good enough when all of these hold (on the light path, for threats on changed elements, with no risk raised elsewhere):

1. A named person has answered purpose, criticality, attackers and the classification of every data asset.
2. Gate 2 is recorded, every element is in scope or out with a reason, and the "not assessed" list has been read.
3. No Critical is still merely possible: each is settled, accepted or has a planned mitigation. Every possible High is too, or has a named person asked and a date.
4. Every confirmed High or Critical has a mitigation with an owner and date, or an acceptance with an expiry.
5. No AI proposal is waiting for triage.
6. Every mitigation for a High or Critical says how it will be checked (a baseline control or a written test).
7. Gate 4 is signed with name and date, against the state and both risks of every threat. It lapses when a threat is new, higher, reopened, newly accepted or dismissed, or disappears while it still needed something, and while gate 1, 2 or 3 is not signed.

**When to stop asking:** interview rounds 1 and 2 are required, round 3 is optional. When the time set aside runs out, the remaining questions go to the risk owner as unknowns to accept.

## Rules the tool applies

- An acceptance runs for at most two years, and a plan is due within two years. A plan past its due date reopens the threat.
- When a drafted drawing replaces a part with something else, the answers about it become claims to confirm.
- A dismissal or a "does not apply" answer counts only with a name on it.
- Recording a change makes earlier answers on the touched parts claims to confirm, and reopens the decisions and evidence on them. A data change also removes the gate 1 signature, a design change the gate 2 signature.
- "Report done" is for mitigations. An elimination shows when the part leaves the drawing; a transfer is followed by accepting what is left.

## Where the current tool stands

| Step | Status | Exists | Missing |
|---|---|---|---|
| 1 Objectives | Built | Objective and classification answers, signed at gate 1 | Attackers are three broad kinds; no impact scale of your own |
| 2 Decompose | Built | A model drafts from a document and its diagrams; tables are read by code; unused security sentences are listed; gate 2 | No parser for Terraform, Bicep or Kubernetes files (a model can read them as text) |
| 3 Find threats | Partly | 54 rules, "not assessed" list, proposed threats from a person or a model, gate 3 | Rules for Azure, M365 and on-premises |
| 4 Rank | Built | Confirmed and could-be risk, attack paths | Proposed threats are not part of attack paths |
| 5 Interview | Built | Three rounds; who and when on each answer | |
| 6 Respond | Built | Accept, mitigate, eliminate, transfer with owner and dates; AI mitigation and challenge; gate 4 | |
| 7 Verify and watch | Built | Evidence files, baseline and changes, change triggers, expiry, gate 5 | Nothing watches your systems: a person records each trigger |

Limits worth knowing:

- A name is what somebody typed. Nothing authenticates it, and the file can be edited by hand. Use version control as the record.
- Evidence is checked for being there and unchanged, not for what it says.
- A drafted diagram is taken as given once accepted, including any protective component in it. Read it first.
- The address of a self-hosted model is checked when the step starts, not again when it connects: use a name you control.
- A proposed threat rests on the severity its proposer gave.

## Using it

```bash
python3 framework/tm.py gate reviews/reference-aws      # sign-offs and exit criteria
python3 framework/tm.py sign reviews/reference-aws 1 --by "Your name"
python3 framework/tm.py accept reviews/reference-aws THREAT --by "Your name" --reason "why"
python3 framework/tm.py plan reviews/reference-aws THREAT --by "Your name" --owner team --due 2027-03-01 --check "how"
python3 framework/tm.py done reviews/reference-aws THREAT --by "Your name"
python3 framework/tm.py verify reviews/reference-aws THREAT --by "Your name" --artifact main.tf
python3 framework/tm.py change reviews/reference-aws cloud --by "Your name" --reason "what" --on ELEMENT
python3 framework/tm.py diff reviews/reference-aws      # what moved since gate 4
python3 framework/tm.py ai reviews/reference-aws challenge --model opus
python3 framework/tm.py triage reviews/reference-aws keep p-1 --by "Your name"
python3 framework/tm.py ai reviews/reference-aws decompose --model opus --doc diagram.png
python3 framework/tm.py accept-draft reviews/reference-aws --by "Your name"
```

The AI tasks are `decompose`, `threats`, `mitigations` and `challenge`. Built in are `opus`, `sonnet` and `haiku` through the `claude` command, run with no tools. Add others, including self-hosted ones, in `~/.config/threat-model/models.json`:

```json
{"models": {"local": {"kind": "openai", "model": "my-model", "base_url": "http://localhost:8080/v1", "self_hosted": true}}}
```

If the server needs a key, add `"api_key_file": "~/path/to/key"` or `"api_key_env": "VARIABLE_NAME"`. `"max_tokens"` raises a
server's reply limit.

A review with `"private": true`, or under `reviews/private/`, or given a document from there, goes only to a model marked `self_hosted` whose address is on your own network. A model of kind `command` (a program that reads the prompt and prints the reply) is taken at its word when marked `self_hosted`.

## Choices made

These were open questions. They are set as follows, and can be changed.

1. Working alone, your own acceptance of a High or Critical is enough. It is recorded with your name and the date.
2. A private review goes only to a self-hosted model. If that model cannot read diagrams, decompose by hand.
3. Verified means an artifact: a file of code, configuration or test output. It is asked for High and Critical.

## Sources and limits

The five gates, the roles and the exit criteria are design proposals for this tool, not a published standard.

- [Threat Modeling Manifesto](https://www.threatmodelingmanifesto.org/): the four questions, iteration, anti-patterns.
- [OWASP Threat Modeling Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Threat_Modeling_Cheat_Sheet.html): model, identify, respond, validate.
- [CSA: make cloud threat modeling continuous](https://cloudsecurityalliance.org/articles/it-s-time-to-make-cloud-threat-modeling-continuous): event triggers.
- [NIST SP 800-154, draft](https://csrc.nist.gov/pubs/sp/800/154/ipd): data-centric threat modelling (only the summary page was read).
- [FSE 2026 industry paper](https://conf.researchr.org/details/fse-2026/fse-2026-industry-papers/2/An-Empirical-Evaluation-of-Generative-AI-in-Security-Requirements-Engineering-and-Thr) (abstract only): with specialists reviewing AI output on 20 projects, 18.3% less time, 13.6% more STRIDE coverage, 73% semantic precision.
- [arXiv 2605.10808](https://arxiv.org/abs/2605.10808) (abstract only): language models alone were not reliable at STRIDE classification in a 5G setting.
