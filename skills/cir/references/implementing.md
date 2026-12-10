# Implementing CIR in software

Guide for building tools that produce or consume CIR 1.0.0 records: parsers, validators, scanners exporting findings, vuln management platforms, CERT aggregators, OSV/VEX bridges. `scripts/cir.py` is a reference implementation of everything below; port it, don't shell out to it in production. The normative text is `spec.md`; this guide points at its sections.

Conformance (`spec.md#conformance`): a **valid record** passes `cir.schema.json` and breaks no error-level rule R-xx; a **conforming validator** checks the schema and every rule it has the data for, reports each finding with its rule id and level, and says which rules it could not check; a **conforming exporter** follows X-01 to X-06.

## 1. Parsing

A record is one YAML 1.2 document, core schema, UTF-8 (`spec.md#serialization`). The same data as JSON is the same record.

- **Reject** (R-01): duplicate keys, anchors, aliases, explicit tags, merge keys (`<<`), a second document.
- **Booleans**: only `true` / `false`. `yes`, `no`, `on`, `off` and `NO` (Norway in `targeting.regions`) are strings. YAML 1.1 parsers (PyYAML's default) get this wrong: remove their bool and timestamp resolvers, as `cir.py`'s `Loader` does, or use a YAML 1.2 parser (serde_yaml in Rust, `yaml` in Node).
- **Dates are strings** `YYYY-MM-DD`. Don't let the parser turn them into date objects.
- **Versions and ids stay strings**: `cir_version: "1.0.0"`, `introduced: "0"`, `fixed: "2.10"`, git hashes like `"1e5"`. Quote them when writing; reject non-string values when reading (`2.10` parsed as float becomes `2.1`).
- **Absent, not empty**: an unused field is left out. `""` and `null` are values, invalid wherever a type, enum or pattern applies.
- **Closed objects**: every object rejects keys the spec doesn't define. `x_[a-z0-9_]+` keys are allowed in every object of `meta`, `core`, `threat_intel` and `context`, forbidden in `posture` and at the root. Keep them when rewriting a record; never use them as scoring input.
- File name: `<meta.id>.yml` (R-02, warning).

### Typed models

- Rust: `serde` structs per layer with `#[serde(deny_unknown_fields)]` everywhere, plus a `#[serde(flatten)] x: BTreeMap<String, Value>` filtered on the `x_` prefix outside `posture`. Enums with `#[serde(rename_all = "snake_case")]`; TLP values need explicit renames, including `"AMBER+STRICT"`. Range events are single-key maps: `enum Event { Introduced(String), Fixed(String), LastAffected(String) }`.
- TypeScript: generate types from `cir.schema.json`, validate with Ajv in 2020-12 mode (`ajv/dist/2020`), then run the rules below.
- Python: `jsonschema>=4` with `Draft202012Validator`, then the rules.

## 2. Identifiers

```
authority  ^CIR-\d{4}-0[A-Z0-9]{1,7}-\d{4,}$         CODE must be in authorities.yml (R-05)
mirror     ^CIR-\d{4}-1[A-Z0-9]{1,7}-\d{4,}$         only 1CVE is defined, others reserved
internal   ^CIR-\d{4}-[A-Z2-9][A-Z0-9]{1,7}-\d{4,}$  org-managed, not globally unique
```

- Public vs internal is **derived** from the first char of CODE. There is no field for it; never add one.
- `NNNN` is compared as a string: `0001` and `00001` are two ids. An `id` is never reused.
- `CVE-YYYY-N <-> CIR-YYYY-1CVE-N` is a pure string mapping; digits are copied as they are. Mirrors only exist for databases with year-and-number ids: GHSA, OSV and vendor ids go in `core.identifiers`.
- Internal ids are not unique across orgs. Key internal records by `(org, id)` in a multi-tenant store; a CERT aggregating postures keys them by `posture.entity` + `based_on`.
- Authority registry: ship `authorities.yml` or fetch it from `github.com/cirsec/spec`, refresh periodically. Each authority except `00` has a `fingerprint` and `public_key`.

### Signatures (`spec.md#signatures`, R-37)

- A public authority record is signed with a detached, ASCII-armored OpenPGP signature over the exact bytes of `<id>.yml`, stored as `<id>.yml.asc`.
- Verify with the registry key of the record's CODE: fingerprint equals `fingerprint`, key not expired at signing time. A record without signature is valid; one whose signature does not verify is rejected.
- `00` and mirror (`1`) records are not signed: they are authentic when fetched over HTTPS from cirsec.org. Exports are never signed.
- `cir.py` does not verify signatures: it reports R-37 as not checked when a `.asc` is present. Use `gpg --verify <id>.yml.asc <id>.yml` after importing the registry key.

## 3. Resolving `based_on`

An internal record usually carries only `posture` / `context` and points to a public parent.

```
resolve(record):
  out = copy(record); child = record.meta.id; parent_id = record.meta.based_on; links = 0
  while parent_id and (core or threat_intel missing in out):
     if parent_id already seen: error R-07 (cycle); stop
     links += 1; if links > 8: error R-07; stop
     parent = store.get(parent_id)
           ?? (1CVE mirror ? GET https://cirsec.org/cir/<id>.yml : null)
     if parent is null: warning R-31, rules needing it are "not checked"; stop
     if child is public and parent_id is internal: error R-32
     for layer in [core, threat_intel]:
        if layer absent in out and present in parent: out[layer] = parent[layer]   # whole layer
     child, parent_id = parent_id, parent.meta.based_on
  return out
```

- Inheritance is per whole layer, from the nearest ancestor that has it. Fields are never merged. `posture` and `context` never inherit.
- An inherited layer keeps its parent's `tlp`; `meta.tlp` only constrains the layers written in the record.
- `meta.based_on` and `meta.superseded_by` differ from `meta.id` (R-07).
- Cache parents and store the parent `meta.updated` you resolved against if you need reproducible scores. Mirrors keep `revision: 1`: their freshness is `meta.updated` and `threat_intel.updated`.
- Send a real `User-Agent` to cirsec.org; some generic client UAs get a 403.

## 4. Validation pipeline

1. **Parse** (R-01) with the rules of section 1.
2. **Schema**: `cir.schema.json` checks fields, types, enums, closed objects and `x_` keys, id patterns, the mirror shape (code `1CVE`, `revision: 1`, all CLEAR, no `posture` / `context` / `based_on`, no `issuer` score, `status` `published` or `rejected`), public-record restrictions (no `internal` identifier, public `based_on`), CVSS vector prefixes, purl / cpe shape, hash lengths, conditional requirements, and `cir_version` `^1\.0\.\d+$`.
3. **Rules R-01 to R-37** (`spec.md#validation-rules`), each reported with its id and level:

| Area | Rules |
| :- | :- |
| meta | R-02 file name (W), R-03 calendar dates, R-04 `updated >= created`, R-05 registered authority, R-06 mirror CVE, R-07 self-reference / cycle / 8 links, R-08 layer `tlp` >= `meta.tlp`, R-09 layer dates <= `meta.updated` (W) |
| core | R-10 well-formed vector, R-11 `score` = base score, R-12 unique (`type`, `id`), R-13 range events, R-14 purl / cpe syntax (W), R-15 `disclosed` <= `meta.updated` (W) |
| threat_intel | R-16 source references exist, R-17 unique source ids, R-18 dates <= `threat_intel.updated`, R-19 KEV / EPSS / `in_the_wild` consistency, R-20 ISO 3166 regions (W), R-21 stored priority, R-22 unknown method (W) |
| posture | R-23 `chained_with` not the issue itself, R-33 `not_deployed` / `prevalence: none` / `component_not_present` agree |
| context | R-24 `review_on > decided_on`, R-25 `opened_on <= resolved_on <= verified_on`, R-26 / R-27 overdue (W, need today's date), R-28 unique asset refs, R-29 dates <= `context.updated`, R-30 stored risk, R-34 / R-35 / R-36 posture vs context (W) |
| links | R-31 unresolved parent (W), R-32 public parent, R-37 signature |

- CVSS: implement 2.0, 3.0 and 3.1 (3.0 rounds up naively, 3.1 uses the float-safe `Roundup`); for 4.0 use a maintained library and feed it the base metrics only. Metrics beyond the base ones are allowed in the vector and ignored for `score`. A 2.0 vector has no `CVSS:` prefix.
- Stored scores (R-21, R-30): recompute on the resolved record. Every input in the record: mismatch is an **error**. An input inherited from a parent: mismatch is a **warning** (stale), because the parent changes on its own. Parent not given: **not checked**. A score under another `method` is R-22, never rejected. After an export a priority may have no `core` to recompute from: not checked, not rejected.
- Report what you could not check (no registry, no parent, no signature tool, no CVSS 4.0 library).

`spec/tests/` in github.com/cirsec/spec has a conformance corpus: `tests/schema/` (`*.bad.yml` must fail the schema, the others pass) and `tests/rules/` (one record per rule, valid against the schema, breaking that rule).

## 5. Scoring, cir-risk/1.0

Frozen method, versioned apart from the format (`spec.md#scoring`). `cir.py`: `buckets()` reads the inputs, `combine()` applies the arithmetic. Inputs computed on the resolved record:

| Input | Source | Points |
| :- | :- | :- |
| severity | retained CVSS: source `issuer > vendor > nvd = cisa = other`, then `cvss_v4.0 > v3.1 > v3.0 > v2.0`, then highest score | >=9.0: 3, >=7.0: 2, >=4.0: 1, else 0; no severity: 3 |
| exploitation | `active`: `in_the_wild: true` or `kev.listed: true` | 3 |
| | `public`: `maturity` poc / functional / weaponized | 2 |
| | `none`: `maturity: none`, or `in_the_wild: false`, or `kev.listed: false` | 0 |
| | unknown: no `threat_intel`, or a layer silent about exploitation | 2 |
| exposure (first match) | `none`: `state` not_affected / fixed, or `reachability: not_deployed` | 0, and override |
| | `contained`: `reachability: isolated`, or a control `blocks` + `full` + `validated` | 0 |
| | `controlled`: `reachability: internal`, or any `blocks` control, or `reduces` + `full` + `validated` | 2 |
| | `open`: otherwise | 3; no `posture`: 3 |
| impact | max of `assets[].criticality` (assets `fixed` / `not_affected` excluded) and `business_impact` C/I/A | critical 3, high 2, medium 1, low / none 0; nothing: 3 |

```
priority.points = severity + exploitation                  # 0..6, stored in threat_intel.priority
priority.value  = round(points / 6 * 10, 1)
level: 5-6 critical, 4 high, 2-3 medium, 0-1 low           # never none

risk.points = severity + exploitation + exposure + impact  # 0..12, stored in context.score
risk.value  = round(points / 12 * 10, 1)
level: 10-12 critical, 7-9 high, 4-6 medium, 0-3 low
overrides, only the first that applies:
  context.exploitation.status confirmed -> level critical, value from the points
  exposure bucket none                  -> level none, value 0
  kev.listed and exposure bucket open   -> level at least high, value from the points
```

Rounding: values never land on a .x5 boundary with these denominators, so half-up vs half-even does not matter. Both stored objects carry `value`, `level` and `method: cir-risk/1.0`.

### Test vectors

`scoring-vectors.json` (copied from `spec/tests/`): each vector gives the retained CVSS score, the bucket of each input, `confirmed` and `kev_listed`, and the expected points, priority and risk with the override applied. `python3 scripts/cir.py vectors` runs them. Worked examples on the records in `examples/`:

| Record | S | E | X | I | Expected |
| :- | :- | :- | :- | :- | :- |
| `CIR-2021-00-0001` | 3 | 3 | 3 (none) | 3 (none) | priority 10.0 critical |
| `CIR-2021-GRP-0003` resolved on `00-0001` | 3 | 3 | 0 contained | 3 | risk 7.5 high |
| `CIR-2026-LAB-0012` | 1 | 2 (unknown) | 3 | 3 | priority 5.0 medium, risk 7.5 high |

## 6. TLP export, X-01 to X-06

```
export(record_file, audience):
  if audience < meta.tlp: refuse, send nothing                       # X-01
  keep cir_version, meta, tags
  keep each layer with layer.tlp <= audience, with its x_ keys        # X-02
  if no layer kept: refuse (meta alone names the issue)               # X-03
  if audience is CLEAR or GREEN: drop core.identifiers of type internal  # X-04
  never add the parent's layers; keep based_on                        # X-05
  same id and revision, no signature                                  # X-06
```

- The recipient resolves `based_on` with its own rights. Don't export a resolved record.
- `posture` exported to a CERT carries `entity` as the pseudonym the CERT assigned, never the org name.
- `context` (RED) never leaves the org through an automated export. Make that the default and require an explicit override.
- A public record must not cite URLs that only resolve inside an organization.

## 7. Interop mappings

### OSV

`core.affected` follows the OSV model, so most of the mapping is direct (not lossless: CIR has dates where OSV has timestamps, and no `limit` event):

| CIR | OSV |
| :- | :- |
| `core.identifiers` (cve, ghsa, osv) | `id` / `aliases` |
| `core.summary` / `details` | `summary` / `details` |
| `core.disclosed` | `published` |
| `core.credits[]` | `credits[]` (`type` uppercased: `FINDER`, `REPORTER`, `ANALYST`, `COORDINATOR`, `REMEDIATION_DEVELOPER`, `OTHER`) |
| `affected[].product.purl` | `affected[].package.purl` (derive `ecosystem` and `name` from the purl type; CIR has no ecosystem field) |
| `ranges[].type` semver / ecosystem / git | `SEMVER` / `ECOSYSTEM` / `GIT` |
| `ranges[].type` custom | no OSV equivalent: export as `versions` if they are listed, else skip |
| `ranges[].events`, `versions` | identical semantics |
| `severity[]` | `severity[]` with `type: CVSS_V2` / `CVSS_V3` / `CVSS_V4`, `score` = the vector string |
| `weaknesses` | `database_specific.cwe_ids` (GHSA convention) |
| `references[].type` advisory/fix/report/article/package/web | `ADVISORY`/`FIX`/`REPORT`/`ARTICLE`/`PACKAGE`/`WEB` |

Importing OSV: a product without purl needs at least `name`; keep the OSV id as an `osv` identifier (or `cve` / `ghsa` for those). An `ECOSYSTEM` range needs the purl.

### VEX (OpenVEX, CSAF VEX, CycloneDX VEX)

`posture.status` is VEX-aligned:

| CIR `state` | VEX status |
| :- | :- |
| `not_affected` + `justification` | `not_affected` + same justification label (OpenVEX, CSAF flags). CycloneDX uses its own labels: map `component_not_present`/`vulnerable_code_not_present` to `code_not_present`, `vulnerable_code_not_in_execute_path` to `code_not_reachable`, `vulnerable_code_cannot_be_controlled_by_adversary` to `protected_by_compiler`/`requires_environment` as appropriate, `inline_mitigations_already_exist` to `protected_by_mitigating_control` |
| `affected` | `affected` |
| `mitigated` | `affected`, with an action statement built from `posture.controls` |
| `fixed` | `fixed` |
| `under_investigation` | `under_investigation` |

`posture` names no product: the products of the VEX statement come from the resolved `core.affected`, the vulnerability id from the resolved `core.identifiers`. `context.assets[].state` and `justification` use the same values, per asset.

### Threat intel feeds

- `ioc_bundles[].format` stix / misp / csv: link, don't inline. Keep inline `iocs` to about 50, raw values (never defanged), `pattern` is a literal substring, not a regex.
- Entities use `refs` (mitre, mlab, misp, malpedia, other) rather than descriptions; resolve names from those namespaces.
- `signals` are stored snapshots: a refresher updates KEV/EPSS and bumps `threat_intel.updated` (and `meta.revision`/`meta.updated`, except on a mirror).

## 8. Producing records from a tool (scanner, pentest report, SAST)

- Public vuln detected (CVE): emit an internal record `based_on: CIR-YYYY-1CVE-N` with `posture` (status, exposure, controls known to the tool) and `context.assets` / `asset_selectors`, `detected_on`, `detected_by: scanner`. Don't copy CVE data into your own `core`.
- Finding without CVE: internal id, `core` with `identifiers: [{type: internal, id: <ticket/finding id>}]`, CWE, CVSS with `source: issuer`, `affected` (git range for code findings, `custom` for vendor versions), `credits`, restrictive TLP (AMBER or RED), `detected_by: pentest` / `bug_bounty` / `audit`.
- Track remediation dates: `opened_on`, `resolved_on` (required once `resolved` / `verified`), `verified_on`, `reopened_on` / `reopen_count`; per asset `fixed_on`.
- Always bump `meta.revision` and `meta.updated` on change, append to `meta.history` (with `revision`).
- Recompute and store scores after every write. Never write an empty string or `null`.

## 9. Versioning and migration from 0.5

- `cir_version` is the full SemVer version. Accept `1.0.x`. For a later `1.y`, validate against the latest schema you know and report unknown fields and enum values as **warnings**, except in `posture` where they stay errors. Reject `0.x` records as such and offer to migrate them.
- The schema of a minor version is at `https://cirsec.org/schema/MAJOR.MINOR/cir.schema.json`.
- Watch https://cirsec.org/changelog.

Migrating a 0.5 record (the **Breaking** entries of the 1.0.0 changelog):

| 0.5 | 1.0.0 |
| :- | :- |
| `cir_version: "0.5"` | `"1.0.0"` |
| custom keys anywhere | `x_<org>_<name>`; none in `posture` or at the root |
| `method: cir-risk/0.1` | recompute, `cir-risk/1.0` (silent `threat_intel` now 2 points, `fixed` / `not_affected` assets excluded from impact, single override with `confirmed` first) |
| `confidence: critical` | `confirmed` |
| `decision.action: false_positive` | `posture.status.state: not_affected` + justification |
| `remediations[].type: none` | another `type` with `status: none` or `wont_fix` |
| `meta.tlp` missing | add it |
| `in_the_wild: unknown` | remove the field |
| `""` / `null` values | remove the field |
| code `0` alone (`CIR-YYYY-0-NNNN`) | not an id any more; public codes are `0` + 1 to 7 chars |
| `threat_intel.priority.level: none` | recompute (cannot happen) |
| `remediation.status` resolved / verified | add `resolved_on` (<= `verified_on`) |
| `decision.action` accept / transfer | add `decided_by` and `decided_on` |
| `ecosystem` range | add `product.purl` (no version in it) |
| other `targeting.sectors` values | `other` |
| `core.remediations[].ranges` | remove |
| mirror with `revision` > 1 | regenerate, `revision: 1` |
| public record `based_on` an internal id | not allowed |

## 10. Conformance checklist

- [ ] Parses YAML 1.2 core schema: dates and versions as strings, only `true`/`false` booleans, rejects duplicate keys, anchors, aliases, tags, merge keys
- [ ] Rejects unknown keys, accepts `x_` keys outside `posture` and the root, keeps them on rewrite
- [ ] Classifies ids and maps CVE <-> 1CVE offline
- [ ] Validates with the JSON Schema **and** R-01 to R-37, reports each finding with its rule id and level, and what was not checked
- [ ] Computes CVSS 2.0 / 3.0 / 3.1 / 4.0 base scores, ignoring non-base metrics
- [ ] Resolves `based_on` (local store, then mirror fetch), nearest ancestor, 8 links, detects cycles
- [ ] Computes cir-risk/1.0 and passes `scoring-vectors.json`; stale inherited scores are warnings
- [ ] Exports by X-01 to X-06: refuses below `meta.tlp` or with no layer left, drops internal ids for CLEAR / GREEN, never adds parent layers, never signs
- [ ] Verifies `<id>.yml.asc` signatures of authority records against the registry
- [ ] Never writes free text, numbers or names into `posture`
- [ ] Never hand-writes or edits a mirror record
