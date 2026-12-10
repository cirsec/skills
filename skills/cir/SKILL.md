---
name: cir
description: Use for anything involving CIR (Cyber Issue Record, cirsec.org), the open YAML format for security issues. Triggers on reading, writing, validating, scoring, sharing or exporting CIR records, on CIR-YYYY-CODE-NNNN ids, cir_version, based_on or cir-risk scores, on describing a CVE or pentest finding in a shareable standard format, and on building software that produces or consumes CIR (parsers, validators, scanners, vuln management, CERT aggregation, OSV/VEX bridges).
---

# CIR, Cyber Issue Record

CIR is an open YAML format (version **1.0.0**, Apache-2.0, carried by Hack in the Shell) that describes one security issue once, for public CVEs and internal findings alike. It **references** existing standards (CVE, GHSA, OSV, EUVD, CVSS 2.0 to 4.0, CWE, KEV, EPSS, ATT&CK, VEX, TLP 2.0) and never redefines them.

This skill vendors CIR 1.0.0. The format follows semantic versioning: `cir_version` is the full version (`"1.0.0"`); a `1.x` minor only adds, only a major breaks. Records written for a `0.x` draft are not valid 1.0.0 records: migrate them with the **Breaking** entries of https://cirsec.org/changelog (summary in `references/implementing.md`, section 9). For a `cir_version` above `1.0.x`, read https://cirsec.org/spec.md and report unknown fields as warnings.

## The model in one table

| Layer | Answers | Typical TLP | Rule of thumb |
| :- | :- | :- | :- |
| `meta` | Identity, lifecycle, `tlp`, `based_on` parent | ceiling | always present, `tlp` required |
| `core` | What is the issue (ids, affected, CWE, CVSS, fixes, credits) | CLEAR | OSV-compatible `affected` |
| `threat_intel` | Who exploits it, how, since when (KEV, EPSS, actors, ATT&CK, IOCs) | CLEAR | everything dated and sourced, entities are references |
| `posture` | How one entity stands against it | AMBER | **enums, booleans, dates, ids only. No free text, no numbers, no names, no `x_` key** |
| `context` | What it means for one org (assets, decision, remediation, comms) | RED | free text allowed, never leaves the org |

`meta.tlp` classifies `meta` itself and is the minimum for every layer written in the record. Sharing = dropping every layer above the audience. Nothing is rewritten.

Every object is closed: an undefined key is an error. Own data goes in `x_<org>_<name>` keys, allowed in `meta`, `core`, `threat_intel`, `context`, never in `posture` or at the root.

## Identifiers

`CIR-YYYY-CODE-NNNN`. The first char of `CODE` decides everything:

- `0...` public authority, `0` + 1 to 7 chars, listed in `references/authorities.yml` (`00` = root, `0MLAB` = mlab). Signed with a detached `<id>.yml.asc` (except `00`).
- `1...` public mirror, generated, never hand-written, `revision: 1`, not signed. Only `1CVE` exists: `CVE-YYYY-N` maps to `CIR-YYYY-1CVE-N` with no lookup. Served at `https://cirsec.org/cir/CIR-YYYY-1CVE-N.yml`.
- anything else (`[A-Z2-9]...`): internal, org-managed, not globally unique.

To talk about a CVE, point at its mirror. To add an org's view on a CVE, write an **internal record with `meta.based_on: CIR-YYYY-1CVE-N`** holding only `posture` and/or `context`; `core` and `threat_intel` are inherited whole from the nearest ancestor (8 links at most, no cycle). A public record only extends a public record.

## Which resource to open

| Need | Open |
| :- | :- |
| Exact field, enum, rule (R-xx, X-xx) | `references/spec.md` (search it, don't read it all) |
| A record with every field | `references/template.yml` |
| Real records | `references/examples/` (public, mirror, internal extending the public one, pentest finding) |
| Machine validation of structure | `references/cir.schema.json` (JSON Schema 2020-12) |
| Scoring test vectors | `references/scoring-vectors.json` |
| Writing software for CIR, migrating 0.5 records | `references/implementing.md` |
| Validate / score / export / resolve | `scripts/cir.py` |

If the CIR MCP server is connected (`https://cirsec.org/mcp`, tools `get_record`, `build_record`, `validate_record`, `score_record`, `export_record`, `compute_risk`, `cvss_score`, `classify_id`, `search_spec`), prefer it for live data; otherwise use the script. Check that its answers carry `cir_version: "1.0.0"` and `method: cir-risk/1.0`; if not, trust the script and the vendored spec.

## Tasks

### Write a record

1. Pick the id. Public CVE: use or extend the `1CVE` mirror, don't re-describe it. Internal finding: org code + sequence, e.g. `CIR-2026-ACME-0042`. Never invent a `0` code that is not registered.
2. Start from `references/template.yml` and delete what you don't know: a field you don't use is **absent**, never `""` or `null`. Set `cir_version: "1.0.0"` and `meta.tlp`. Every layer present needs a `tlp` at least `meta.tlp`; omit layers you have nothing for.
3. YAML 1.2: no anchors, aliases, tags, merge keys or duplicate keys; only `true` / `false` are booleans. Quote versions (`"0"`, `"2.10"`).
4. Fill `core` from sources, not memory: CVSS vector **and** base score must agree (metrics beyond the base are ignored), the vector carries the prefix of its type (none for 2.0). `affected` needs non-empty `ranges` or `versions`, each range a non-empty `events` list with an `introduced` before any `fixed` / `last_affected` (`"0"` = since first version), `git` ranges need `repo`, `ecosystem` ranges need `product.purl` (no version in it). `summary` is one line.
5. `threat_intel`: every claim carries `sources: [sN]` pointing to `sources[]`; `signals` (KEV, EPSS) are a snapshot at `threat_intel.updated`. `in_the_wild` is `true` / `false` or absent (unknown). Exploits and PoCs go in `exploitation.exploits`, never in `core.references`. `confidence` is `low`, `medium`, `high`, `confirmed`.
6. `posture`: map the situation onto the enums. If something doesn't fit, drop it or use `other`, never sneak in text, hostnames or counts. `justification` is required iff `state: not_affected`. A false positive is `not_affected` + justification, not a decision.
7. `context`: assets, decision, remediation, communication log. `accept` / `transfer` need `decided_by`, `decided_on`, `review_on`; `monitor` needs `review_on`; `suspected` / `confirmed` exploitation needs `incident_ref`; `resolved` / `verified` remediation needs `resolved_on`, `verified` also `verified_on`.
8. Compute scores with the script and paste them; never type a score by hand.
9. Run `python3 scripts/cir.py validate <id>.yml --parents <dir> [--fetch]` until it says `valid`. Name the file `<meta.id>.yml`.

### Score

`python3 scripts/cir.py score record.yml --parents <dir> [--fetch]` prints each input with its reason. Method `cir-risk/1.0`, frozen:

- Inputs 0 to 3 each: **severity** (retained CVSS: source issuer > vendor > nvd = cisa = other, then v4.0 > v3.1 > v3.0 > v2.0, then highest; >=9: 3, >=7: 2, >=4: 1; none: 3), **exploitation** (KEV or in the wild: 3; PoC/functional/weaponized: 2; stated none (`maturity: none`, `in_the_wild: false` or `kev.listed: false`): 0; anything else, layer missing or silent: 2), **exposure** (from `posture`, first match: none / contained 0 / controlled 2 / open 3; no `posture`: 3), **impact** (highest of asset criticality and C/I/A, ignoring `fixed` / `not_affected` assets; nothing: 3).
- Public priority = severity + exploitation, `round(p/6*10, 1)`, stored in `threat_intel.priority`. Levels: 5-6 critical, 4 high, 2-3 medium, 0-1 low (never `none`).
- Org risk = all four, `round(p/12*10, 1)`, stored in `context.score`. Levels: 10-12 critical, 7-9 high, 4-6 medium, 0-3 low. Only the first override that applies: exploitation `confirmed` → critical, value from the points; exposure `none` → `none`/0; KEV + exposure `open` → at least high.
- Missing layers score as the worst case on purpose. Say so when explaining a high score on a half-filled record. A stored score that depends on a parent and no longer matches is stale (warning), not invalid.

### Share / export

`python3 scripts/cir.py export record.yml --audience AMBER`. Group CERT or ISAC: AMBER (keeps `posture`, drops `context`). Public: CLEAR (also drops `internal` identifiers, as GREEN does). The export is refused when the audience is below `meta.tlp` or when no layer would remain. It is the record file filtered (parent layers never added, `id` and `revision` unchanged) and it is not signed.

### Explain or review a record

Read it layer by layer, check it with `validate`, flag: scores that don't match, `posture` leaking names or free text, a layer below `meta.tlp`, internal ids or internal URLs in a public record, unsourced threat intel claims, unknown keys without `x_`.

### Build software around CIR

Read `references/implementing.md` first. It covers parsing, the validation pipeline (schema + R-01 to R-37), `based_on` resolution, scoring and its test vectors, export X-01 to X-06, signatures, OSV/VEX mappings, migration from 0.5 and a conformance checklist. `scripts/cir.py` is a readable reference implementation to port, not a dependency.

## Rules never to break

- Reference, don't redefine: CVE, GHSA, EUVD, CWE, CVSS, ATT&CK, KEV, EPSS keep their own ids and values.
- Dates `YYYY-MM-DD`, enums lowercase, TLP order `CLEAR < GREEN < AMBER < AMBER+STRICT < RED`, no layer below `meta.tlp`.
- Mirrors: only `meta`, `core`, `threat_intel`, all CLEAR, CVE in `core.identifiers`, `revision: 1`, severity source never `issuer`, no `based_on`, regenerated not edited.
- `posture` has no free text, no numbers, no names, no `x_` keys. Ever.
- Scores are computed, never typed in. Bump `meta.revision` and `meta.updated` on every change (except mirrors). An `id` is never reused.
- Don't fabricate CVSS vectors, EPSS values, KEV dates, actor attributions or ATT&CK ids. Fetch them or leave the field out.
