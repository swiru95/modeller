# Design review and threat modelling

Describe an architecture as a graph, and get a holographic map of it in VS Code, the security facts that
are still missing, the threats (PASTA as the process, STRIDE to find them), what already protects it and
what to change. Decisions, sign-offs and change tracking take the review to an end and keep it true, and an
AI model of your choice can draft the system from a diagram and propose what the rules miss. This is an early
personal lab project.

## It does not run from a clone alone

The knowledge base in `data-schema/` (standards, vendor baselines, threat catalogs and the risk score)
is not in the repository, because much of its source material is licensed. The code needs these files:

    data-schema/scripts/risk.py
    data-schema/rag/baselines.jsonl
    data-schema/rag/threats.jsonl
    data-schema/rag/relations.jsonl

[data-schema/README.md](data-schema/README.md) describes what they hold.

## Where to look

| Folder | Content |
|---|---|
| [framework](framework/README.md) | The model, the rules and the command line |
| [extension](extension/README.md) | The VS Code extension |
| `reviews/reference-aws` | The example review |
| [examples](examples/README.md) | A template for describing your own application, and a filled one |
| [docs/threat-modelling-process.md](docs/threat-modelling-process.md) | The process: steps, sign-offs, exit criteria, AI use |

The [wiki](https://github.com/swiru95/modeller/wiki) is the usage guide, with screenshots.

## How far to trust it

The rules, severities, control mappings and risk weights are unreviewed drafts. Treat the results as
prompts for your own judgement, not as an assessment.
