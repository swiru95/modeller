# Controls and data schema

This folder holds the framework's knowledge base: the security controls and the data schema that
describes them. Only this README is in git. The content stays local, because most standards are
licensed and must not be redistributed, and the rest can be downloaded or rebuilt.

## What belongs here

- **Schema:** the JSON schema every document follows.
- **Standards:** security standards and guides converted to JSON.
- **Vendor baselines:** cloud and platform security baselines.
- **Threat catalogs:** threats, weaknesses and attack patterns, with their links to controls.
- **Retrieval records and scripts:** the search-ready files and the code that builds them.

## What the framework needs

`framework/`, and so the VS Code extension, will not run without these files:

    scripts/risk.py
    rag/baselines.jsonl
    rag/threats.jsonl
    rag/relations.jsonl

It uses the Python in `.venv/` here if there is one, with `framework/requirements.txt` installed.
