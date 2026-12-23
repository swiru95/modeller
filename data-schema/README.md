# Controls and data schema

This folder holds the framework's knowledge base: the security controls and the data schema that
describes them. Only this README is in git. The content stays local, because most standards are
licensed and must not be redistributed, and the rest can be downloaded or rebuilt.

## Layout

Names in `<angle brackets>` are placeholders.

```
data-schema/
├── README.md                  in git, with .gitignore; nothing else is
├── requirements.txt
├── schema/
│   └── standard.schema.json   one schema for every document below
├── standards/
│   ├── index.json
│   └── <document_id>.json     one per standard or guide
├── baselines/
│   ├── index.json
│   ├── coverage.json          which service is covered by which source
│   ├── aws/
│   │   ├── aws-fsbp-<service>.json
│   │   └── aws-bp-<service>.json
│   ├── microsoft/
│   │   └── ms-<source>-<service>.json
│   └── kubernetes/
│       └── k8s-<page>.json
├── threats/
│   ├── index.json
│   ├── NOTICE                 copyright notices of the catalog owners
│   ├── <catalog>.json         techniques, weaknesses, attack patterns
│   └── inferred_links.jsonl   control-to-threat links proposed by a model
├── rag/                       search-ready records, one JSON object per line
│   ├── chunks.jsonl           from standards/
│   ├── baselines.jsonl        from baselines/
│   ├── threats.jsonl          from threats/
│   └── relations.jsonl        links between records
├── review/
│   └── link_review.csv        a person's verdicts on the proposed links
├── scripts/                   code that builds everything above
├── source/                    your copies of the original documents
├── vendor/                    downloaded vendor pages and catalogs
└── work/                      intermediate files
```

## Shape of a document

The JSON documents in `standards/`, `baselines/` and `threats/` have this structure. Index and
coverage files do not.

```
document
├── schema_version, document_id, title
├── publisher, authors[], standard_code, version, publication_date
├── document_type, authority (normative | informative), language
├── source { file, sha256, pages, url, retrieved }
├── licence { restricted, note }
├── relations[] { type, target }
└── chunks[]
    ├── chunk_id, type, ref, title, section_path[]
    ├── normativity (requirement | normative | informative)
    ├── text                    copied from the source by code
    ├── components
    │   ├── applicability_notes, customized_approach_objective
    │   ├── testing_procedures[], guidance {}
    │   └── points_of_focus[] { name, text, group }
    ├── pages [first, last], cross_references[], content_sha256
    ├── enrichment { summary, keywords, domains }     model-written, never a quote
    ├── attributes {}           vendor details such as severity
    └── links[] { type, target }
```

## Shape of the search records

```
record (rag/chunks.jsonl, baselines.jsonl, threats.jsonl)
├── id                         <chunk_id>#<facet>
├── text                       a breadcrumb line ending in the title, then the content
└── metadata
    ├── chunk_id, entity_id, document_id, ref, url, version
    ├── facet, part, parts
    ├── knowledge_type         requirement | check | guidance | threat
    ├── links[] { type, target }
    ├── risk { base_severity, severity_source, severity_kind }
    ├── standards only         standard_code, authority, page_start, page_end, keywords, domains
    ├── baselines only         vendor, service, component_types[], resource_type, severity
    └── threats only           tactics[], platforms[]

relation (rag/relations.jsonl)
└── source, type, target, provenance, inferred, target_in_corpus, target_status
```

## What the framework needs

`framework/`, and so the VS Code extension, will not run without these files:

    scripts/risk.py
    rag/baselines.jsonl
    rag/threats.jsonl
    rag/relations.jsonl

It reads AWS controls from records whose `document_id` starts with `aws-fsbp-`. It uses the Python in
`.venv/` here if there is one, with `framework/requirements.txt` installed.
