---
name: cir
description: Use for anything involving CIR (Cyber Issue Record, cirsec.org), the open YAML format for security issues. Triggers on reading, writing, validating, scoring, sharing or exporting CIR records, on CIR-YYYY-CODE-NNNN ids, cir_version, based_on or cir-risk scores, on describing a CVE or pentest finding in a shareable standard format, and on building software that produces or consumes CIR (parsers, validators, scanners, vuln management, CERT aggregation, OSV/VEX bridges).
---

# CIR, Cyber Issue Record

CIR is an open YAML format (draft **v0.5**, Apache-2.0, carried by Hack in the Shell) that describes one security issue once, for public CVEs and internal findings alike. It **references** existing standards (CVE, GHSA, OSV, CVSS 3.1/4.0, CWE, KEV, EPSS, ATT&CK, VEX, TLP 2.0) and never redefines them.

The format is a draft and minor versions can break records. This skill vendors v0.5. If a record or the user mentions another `cir_version`, read https://cirsec.org/changelog and https://cirsec.org/spec.md before going further.

## The model in one table

| Layer | Answers | Typical TLP | Rule of thumb |
| :- | :- | :- | :- |
| `meta` | Identity, lifecycle, TLP ceiling, `based_on` parent | | always present |
| `core` | What is the issue (ids, affected, CWE, CVSS, fixes) | CLEAR | OSV-compatible `affected` |
| `threat_intel` | Who exploits it, how, since when (KEV, EPSS, actors, ATT&CK, IOCs) | CLEAR | everything dated and sourced, entities are references |
| `posture` | How one entity stands against it | AMBER | **enums, booleans, dates, ids only. No free text, no numbers, no names** |
| `context` | What it means for one org (assets, decision, SLA, comms) | RED | free text allowed, never leaves the org |

Sharing = dropping every layer whose `tlp` is above what the audience may receive. Nothing is rewritten.

## Identifiers

`CIR-YYYY-CODE-NNNN`. The first char of `CODE` decides everything:

- `0...` public authority, must be in `references/authorities.yml` (`00` = root, `0MLAB` = mlab). Signed with the authority's OpenPGP key.
- `1...` public mirror, generated, never hand-written. Only `1CVE` exists: `CVE-YYYY-N` maps to `CIR-YYYY-1CVE-N` with no lookup. Served at `https://cirsec.org/cir/CIR-YYYY-1CVE-N.yml`.
- anything else (`[A-Z2-9]...`): internal, org-managed, not globally unique.

To talk about a CVE, point at its mirror. To add an org's view on a CVE, write an **internal record with `meta.based_on: CIR-YYYY-1CVE-N`** holding only `posture` and/or `context`; `core` and `threat_intel` are inherited.

## Which resource to open

| Need | Open |
| :- | :- |
| Exact field, enum, rule | `references/spec.md` (search it, don't read it all) |
| A record with every field | `references/template.yml` |
| Real records | `references/examples/` (public, mirror, internal extending a mirror, pentest finding) |
| Machine validation of structure | `references/cir.schema.json` (JSON Schema 2020-12) |
| Writing software for CIR | `references/implementing.md` |
| Validate / score / export / resolve | `scripts/cir.py` |

If the CIR MCP server is connected (`https://cirsec.org/mcp`, tools `get_record`, `build_record`, `validate_record`, `score_record`, `export_record`, `compute_risk`, `cvss_score`, `classify_id`, `search_spec`), prefer it for live data; otherwise use the script.

## Tasks

### Write a record

1. Pick the id. Public CVE: use or extend the `1CVE` mirror, don't re-describe it. Internal finding: org code + sequence, e.g. `CIR-2026-ACME-0042`. Never invent a `0` code that is not registered.
2. Start from `references/template.yml` and delete what you don't know. Every layer present needs a `tlp`; omit layers you have nothing for.
3. Fill `core` from sources, not memory: CVSS vector **and** score must agree, `affected` needs `ranges` or `versions`, each range needs an `introduced` event (`"0"` = since first version), `git` ranges need `repo`.
4. `threat_intel`: every claim carries `sources: [sN]` pointing to `sources[]`; `signals` (KEV, EPSS) are a snapshot at `threat_intel.updated`. Exploits and PoCs go in `exploitation.exploits`, never in `core.references`.
5. `posture`: map the situation onto the enums. If something doesn't fit, drop it or use `other`, never sneak in text, hostnames or counts. `justification` is required iff `state: not_affected`.
6. `context`: assets, decision, remediation, communication log. `accept` / `transfer` / `monitor` need `review_on` after `decided_on`; `suspected` / `confirmed` exploitation needs `incident_ref`; `verified` remediation needs `verified_on`.
7. Compute scores with the script and paste them; never type a score by hand.
8. Run `python3 scripts/cir.py validate record.yml --parents <dir> [--fetch]` until it says `valid`.

### Score

`python3 scripts/cir.py score record.yml --fetch` prints each input with its reason. Method `cir-risk/0.1`:

- Inputs 0 to 3 each: **severity** (retained CVSS: source issuer > vendor > nvd, then v4.0 > v3.1; >=9: 3, >=7: 2, >=4: 1), **exploitation** (KEV or in the wild: 3, public PoC: 2, none: 0, no `threat_intel`: 2), **exposure** (from `posture`, first match: none / contained 0 / controlled 2 / open 3; no `posture`: 3), **impact** (highest of asset criticality and C/I/A; no `context`: 3).
- Public priority = severity + exploitation, `round(p/6*10, 1)`, stored in `threat_intel.priority`. Levels: 5-6 critical, 4 high, 2-3 medium, 0-1 low.
- Org risk = all four, `round(p/12*10, 1)`, stored in `context.score`. Levels: 10-12 critical, 7-9 high, 4-6 medium, 0-3 low. Overrides in order: exposure `none` → `none`/0; exploitation `confirmed` → critical; KEV + exposure `open` → at least high.
- Missing layers score as the worst case on purpose. Say so when explaining a high score on a half-filled record.

### Share / export

`python3 scripts/cir.py export record.yml --audience AMBER`. Group CERT or ISAC: AMBER (keeps `posture`, drops `context`). Public: CLEAR (also drops `internal` identifiers). The script refuses when `meta.tlp` is above the audience.

### Explain or review a record

Read it layer by layer, check it with `validate`, flag: scores that don't match, `posture` leaking names or free text, TLP below the ceiling, internal ids in a public record, unsourced threat intel claims.

### Build software around CIR

Read `references/implementing.md` first. It covers parsing pitfalls, the validation pipeline, `based_on` resolution, scoring test vectors, TLP export, OSV/VEX/CVE mappings and a conformance checklist. `scripts/cir.py` is a readable reference implementation to port, not a dependency.

## Rules never to break

- Reference, don't redefine: CVE, GHSA, CWE, CVSS, ATT&CK, KEV, EPSS keep their own ids and values.
- Dates `YYYY-MM-DD`, enums lowercase, TLP order `CLEAR < GREEN < AMBER < AMBER+STRICT < RED`, no layer below `meta.tlp`.
- Mirrors: only `meta`, `core`, `threat_intel`, all CLEAR, CVE in `core.identifiers`, severity source never `issuer`, regenerated not edited.
- `posture` has no free text, no numbers, no names. Ever.
- Scores are computed, never typed in. Bump `meta.revision` and `meta.updated` on every change.
- Don't fabricate CVSS vectors, EPSS values, KEV dates, actor attributions or ATT&CK ids. Fetch them or leave the field out.
