# Describing your application

One document per application, in five sections, with a diagram in three of them:

| Section | Diagram |
|---|---|
| 1. Application and business context | |
| 2. High-level architecture | UML component diagram |
| 3. Infrastructure architecture | Deployment diagram |
| 4. CI/CD architecture | Source to production |
| 5. Technical description | |

| Folder | What it is |
|---|---|
| [architecture-template](architecture-template/architecture.md) | A blank one to copy. Its prompts are in comments, so open it as text |
| [booking-app](booking-app/architecture.md) | A filled one, for an invented system. The diagram sources are in `booking-app/diagrams` |

## Use it

1. Copy `architecture-template` to your review and fill in what you know. Put your diagrams in its `images` folder.
2. In VS Code run **Create a Review**, then **Run AI step** → `decompose`, and pick `architecture.md`. The pictures it
   links to go with it.
3. Read `draft.json` and accept it with **Replace the drawing**.
4. Answer criticality and attackers in the tool, then check the model and sign.

The draft takes the business purpose from your document if `review.json` has none yet. Everything else read from it is a
claim, not proof: the tool asks you to confirm it before it counts as confirmed risk or closes a threat.

Only picture files inside the document's own folder are read, and nothing is fetched from the web.

A filled document is sensitive: it says where a system is weak. Keep it with a private review, and do not commit it to a
public repository.

From the command line:

```bash
python3 framework/tm.py ai <review folder> decompose --model <model> --doc architecture.md
```
