# Describing your application

One document per application, in five sections, with a diagram in three of them:

| Section | Diagram |
|---|---|
| 1. Application and business context | |
| 2. High-level architecture | UML component diagram |
| 3. Infrastructure architecture | Deployment diagram |
| 4. CI/CD architecture | Source to production |
| 5. Technical description | Tables: connections, data stores and queues, services |

[architecture-template](architecture-template/architecture.md) is a blank one to copy. Its prompts are in comments, so
open it as text.

## Filled examples

Five invented systems, each with its document, diagrams (sources in `diagrams/`) and a drafted `review.json`:

| Folder | System | Platform | Answer key |
|---|---|---|---|
| [booking-app](booking-app/architecture.md) | Appointment booking | AWS | |
| [partner-file-intake](partner-file-intake/architecture.md) | Partners upload claim files | Azure, AKS | [expected findings](partner-file-intake/expected-findings.md) |
| [hr-onboarding](hr-onboarding/architecture.md) | New employee onboarding | Microsoft 365, Azure | [expected findings](hr-onboarding/expected-findings.md) |
| [tenant-analytics](tenant-analytics/architecture.md) | Multi-tenant analytics | GCP, Kubernetes | [expected findings](tenant-analytics/expected-findings.md) |
| [plant-telemetry](plant-telemetry/architecture.md) | Factory telemetry and recipes | On-premises OT, AWS | [expected findings](plant-telemetry/expected-findings.md) |

To open one, run **Select Review…** and pick its `review.json`.

The reviews were drafted by a self-hosted model and accepted without anyone checking them, so they hold mistakes and
nothing in them counts as confirmed. An answer key is one reviewer's judgement of what a good review should find and
ask. Use it to see what the tool misses, not as a standard.

## Use it

1. Copy `architecture-template` to your review and fill in what you know. Put your diagrams in its `images` folder.
2. In VS Code run **Create a Review**, then **Run AI step** → `decompose`, and pick `architecture.md`. The pictures it
   links to go with it.
3. Read `draft.json` and accept it with **Replace the drawing**.
4. Answer criticality and attackers in the tool, then check the model and sign.

Tables are read by code, not by the model: each cell has a fixed vocabulary, listed in the template. After the draft,
`draft.json` lists cells it could not place (`unplaced`) and sentences about security that ended up nowhere (`unused`);
both stay visible under "Objectives and limits".

The draft takes the business purpose from your document if `review.json` has none yet. Everything else read from it is a
claim, not proof: the tool asks you to confirm it before it counts as confirmed risk or closes a threat.

Only picture files inside the document's own folder are read, and nothing is fetched from the web.

A filled document is sensitive: it says where a system is weak. Keep it with a private review, and do not commit it to a
public repository.

From the command line:

```bash
python3 framework/tm.py ai <review folder> decompose --model <model> --doc architecture.md
```
