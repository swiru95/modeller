# Threat modelling and security design review: the process

This is the target process. Only part of it is built today: see [Where the current tool stands](#where-the-current-tool-stands).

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
3. No Critical is still merely possible: each is settled or accepted. Every possible High is settled, or has a named person and a date.
4. Every confirmed High or Critical has a mitigation with an owner and date, or an acceptance with an expiry.
5. No AI proposal is waiting for triage.
6. Every mitigation for a High or Critical says how it will be checked (a baseline control or a written test).
7. Gate 4 is signed with name, date and the commit of `review.json`.

**When to stop asking:** interview rounds 1 and 2 are required, round 3 is optional. When the time set aside runs out, the remaining questions go to the risk owner as unknowns to accept.

## Where the current tool stands

| Step | Status | Exists | Missing |
|---|---|---|---|
| 1 Objectives | Partly | Objective fields; their questions are asked first | Only the business purpose is required; no record of who confirmed |
| 2 Decompose | Partly | Hand-written `review.json`, schema checks, evidence on document facts, design questions | Diagram and IaC import; gate 2 |
| 3 Find threats | Partly | 54 rules over elements, calls, hops and boundaries; "not assessed" list | AI; any threat a rule does not produce; Azure, M365 and on-premises coverage |
| 4 Rank | Built | Confirmed and could-be risk, attack paths | |
| 5 Interview | Built | Three rounds; answer, waiting, not applicable, clear; changes shown | Who and when on each answer |
| 6 Respond | Partly | Existing and compensating controls, mitigations with risk before and after | The only decision is "dismissed": no accept, owner, date or expiry |
| 7 Verify and watch | Missing | | Evidence levels, baseline, comparison, triggers, sign-off |

Where the tool conflicts with this process:

- **A person's word closes a threat.** There is no difference yet between "someone said so" and "evidence shows it".
- **An unknown can only be answered, not accepted.** The example has 6 of 71 facts known, so it can never formally finish.
- **Threats come only from rules.** `review.json` has no place for a threat proposed by a person or an AI.
- **No memory.** Results are overwritten on each run, so there is nothing to compare against.
- **The `private` flag is not enforced.** This must work before the first AI step exists.

### Build order

1. **Decisions and exit check:** accept (risk owner, expiry), mitigate (owner, date), who and when on every answer, and a command that reports the seven criteria. No AI needed.
2. **Baseline and comparison:** a signed snapshot, a list of changes, and sign-off cancelled when a risk rises.
3. **Proposed threats:** a place for them in `review.json`, scored like the others.
4. **Model gateway and AI decomposition:** enforce `private` (refuse when in doubt), record model and prompt version, validate output.
5. **AI threat proposals and challenge,** then rules for Azure, M365 and on-premises.

## Open decisions

1. When you work alone, is your own acceptance of a High or Critical enough, or must a second person sign?
2. For private reviews, which endpoints count as self-hosted? If that model cannot read diagrams well enough, do you decompose by hand, or may a redacted graph go to a hosted model?
3. What counts as verified: a named person's statement, or only an artifact (IaC, configuration export, posture finding)? From which risk level up?

## Sources and limits

The five gates, the roles and the exit criteria are design proposals for this tool, not a published standard.

- [Threat Modeling Manifesto](https://www.threatmodelingmanifesto.org/): the four questions, iteration, anti-patterns.
- [OWASP Threat Modeling Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Threat_Modeling_Cheat_Sheet.html): model, identify, respond, validate.
- [CSA: make cloud threat modeling continuous](https://cloudsecurityalliance.org/articles/it-s-time-to-make-cloud-threat-modeling-continuous): event triggers.
- [NIST SP 800-154, draft](https://csrc.nist.gov/pubs/sp/800/154/ipd): data-centric threat modelling (only the summary page was read).
- [FSE 2026 industry paper](https://conf.researchr.org/details/fse-2026/fse-2026-industry-papers/2/An-Empirical-Evaluation-of-Generative-AI-in-Security-Requirements-Engineering-and-Thr) (abstract only): with specialists reviewing AI output on 20 projects, 18.3% less time, 13.6% more STRIDE coverage, 73% semantic precision.
- [arXiv 2605.10808](https://arxiv.org/abs/2605.10808) (abstract only): language models alone were not reliable at STRIDE classification in a 5G setting.
