# Implementing CIR in software

Guide for building tools that produce or consume CIR v0.5 records: parsers, validators, scanners exporting findings, vuln management platforms, CERT aggregators, OSV/VEX bridges. `scripts/cir.py` is a reference implementation of everything below; port it, don't shell out to it in production.

## 1. Parsing

CIR is YAML. Parse to a plain tree, then normalize before anything else.

- **Dates**: YAML 1.1 parsers (PyYAML, many others) turn `2026-10-12` into date objects. The JSON Schema expects strings matching `^\d{4}-\d{2}-\d{2}$`. Normalize dates to strings after parsing, and emit them unquoted when writing.
- **Versions and ids as strings**: `cir_version: "0.5"`, `introduced: "0"`, `fixed: "2.10"`, git hashes like `"1e5"` must stay strings. Always quote them when writing; when reading, reject non-string values instead of coercing (`2.10` parsed as float becomes `2.1`).
- **Booleans**: `exploitation.in_the_wild` is an enum `true | false | unknown`, so it may arrive as a YAML boolean or the string `unknown`. Accept both forms for `true`/`false`.
- **Norway problem**: in YAML 1.1, `no`, `yes`, `on`, `off` become booleans. ISO country `NO` in `targeting.regions` must be quoted. Prefer a YAML 1.2 parser (serde_yaml in Rust, `yaml` in Node) and still quote on output.
- **Unknown keys**: `posture` rejects unknown keys (that is what keeps free text out). Other layers: reject or warn, but never silently carry unknown keys into a `posture` export.

### Typed models

- Rust: `serde` structs per layer, `#[serde(deny_unknown_fields)]` at least on `Posture` and its children, enums with `#[serde(rename_all = "snake_case")]` (TLP values are uppercase, use explicit renames, including `"AMBER+STRICT"`). Range events are single-key maps: model them as an enum `Event { Introduced(String), Fixed(String), LastAffected(String) }` with `#[serde(rename_all = "snake_case")]`.
- TypeScript: generate types from `cir.schema.json` (e.g. json-schema-to-typescript), validate with Ajv in 2020-12 mode (`ajv/dist/2020`), then run the semantic checks below.
- Python: `jsonschema>=4` with `Draft202012Validator`, then semantic checks.

## 2. Identifiers

```
authority  ^CIR-\d{4}-0[A-Z0-9]{0,7}-\d{4,}$        CODE must be in authorities.yml
mirror     ^CIR-\d{4}-1[A-Z0-9]{1,7}-\d{4,}$        only 1CVE is defined, others reserved
internal   ^CIR-\d{4}-[A-Z2-9][A-Z0-9]{1,7}-\d{4,}$ org-managed, not globally unique
```

- Public vs internal is **derived** from the first char of CODE. There is no field for it; never add one.
- `CVE-YYYY-N <-> CIR-YYYY-1CVE-N` is a pure string mapping. Implement both directions without network.
- Internal ids are not unique across orgs. Key internal records by `(org, id)` in a multi-tenant store; a CERT aggregating postures keys them by `posture.entity` + `based_on`.
- Authority registry: ship `authorities.yml` with the tool or fetch it from `github.com/cirsec/spec`, refresh periodically. Each authority (except `00`) has an OpenPGP `fingerprint` and `public_key`; v0.5 does not yet define how a signature is attached to a record, so don't invent a signature envelope. Track the spec.

## 3. Resolving `based_on`

An internal record usually carries only `posture` / `context` and points to a public parent.

```
resolve(record):
  parent_id = record.meta.based_on
  if none: return record
  parent = store.get(parent_id)
        ?? (is 1CVE mirror ? GET https://cirsec.org/cir/<id>.yml : null)
  parent = resolve(parent)            # chains are allowed; detect cycles
  for layer in [core, threat_intel]:
     if layer absent in record: record[layer] = parent[layer]
  return record
```

- Inheritance is per whole layer: a record that has its own `core` does not merge with the parent's `core`.
- Only `core` and `threat_intel` inherit. `posture` and `context` never do.
- Cache parents. Mirrors change when upstream changes (`revision` bumps), so store the parent `revision` you resolved against if you need reproducible scores.
- When fetching from cirsec.org, send a real `User-Agent`; some generic client UAs get a 403.
- If the parent is unavailable, scoring must fall back to worst cases and the tool must say so.

## 4. Validation pipeline

Run in this order and report all errors, not just the first:

1. **Schema**: `cir.schema.json` covers fields, types, enums, patterns, conditional requirements, mirror and public-record constraints.
2. **meta**: id pattern, authority code registered, mirror code defined, `updated >= created`, `based_on` valid and `!= id`, every present layer has `tlp`, no layer `tlp` below `meta.tlp`.
3. **Mirror rules**: no `posture`/`context`, layers CLEAR, `core.identifiers` contains the mapped-back CVE, no `issuer` severity source.
4. **core**: cve/ghsa patterns, no `internal` identifier in public records, `affected[]` has `ranges` or `versions`, each range has an `introduced`, `git` ranges have `repo`, **CVSS score equals the score computed from the vector** (implement CVSS 3.1; for 4.0 use a maintained library, the lookup tables are large).
5. **threat_intel**: `sources[].id` unique, every `sources` reference exists, `exploitation.first_seen` and `timeline[].date` `<= updated`, MITRE ref patterns (`G`/`S`/`C` + 4 digits, `T\d{4}(\.\d{3})?`, `TA\d{4}`).
6. **posture**: `justification` iff `not_affected`, `chained_with` entries are CIR or CVE ids, unknown keys rejected.
7. **context**: `review_on` for accept/transfer/monitor and after `decided_on`; `incident_ref` for suspected/confirmed; `verified_on` for verified.
8. **Scores**: recompute on the *resolved* record; any stored score with `method: cir-risk/0.1` that differs is an error. Scores under another method name are the org's own and are not checked.

## 5. Scoring, cir-risk/0.1

Deterministic and additive. See `scripts/cir.py: score()` for the exact code. Inputs computed on the resolved record:

| Input | Source | Points |
| :- | :- | :- |
| severity | retained CVSS: sort by source `issuer > vendor > nvd`, then `cvss_v4.0 > cvss_v3.1`, take first | >=9.0: 3, >=7.0: 2, >=4.0: 1, else 0; none: 3 |
| exploitation | `in_the_wild: true` or `kev.listed: true` | 3 |
| | `maturity` in poc/functional/weaponized | 2 |
| | otherwise | 0; no `threat_intel` layer: 2 |
| exposure (first match) | `state` not_affected/fixed or `reachability: not_deployed` | bucket `none` (override) |
| | `reachability: isolated` or a control `blocks` + `full` + `validated` | 0 |
| | `reachability: internal`, or any `blocks` control, or `reduces` + `full` + `validated` | 2 |
| | otherwise | 3; no `posture`: 3 |
| impact | max of `assets[].criticality` and `business_impact` C/I/A | critical 3, high 2, medium 1, else 0; nothing: 3 |

```
public_priority.points = severity + exploitation               # 0..6
public_priority.value  = round(points / 6 * 10, 1)
level: 5-6 critical, 4 high, 2-3 medium, 0-1 low

org_risk.points = severity + exploitation + exposure + impact  # 0..12
org_risk.value  = round(points / 12 * 10, 1)
level: 10-12 critical, 7-9 high, 4-6 medium, 0-3 low
overrides, in order:
  exposure bucket none          -> level none, value 0
  context.exploitation confirmed -> level critical (value unchanged)
  kev.listed and bucket open     -> level at least high
```

Rounding: values never land on a .x5 boundary with these denominators, so half-up vs half-even does not matter.

### Test vectors

| Record (in `examples/`) | S | E | X | I | Expected |
| :- | :- | :- | :- | :- | :- |
| `CIR-2021-00-0001` | 3 | 3 | 3 (none) | 3 (none) | priority 10.0 critical |
| `CIR-2021-GRP-0003` resolved on `00-0001` | 3 | 3 | 0 contained | 3 | org 7.5 high |
| `CIR-2026-LAB-0012` | 1 | 2 | 3 | 3 | priority 5.0 medium, org 7.5 high |

Add your own: `state: fixed` must give org `none`/0; `exploitation.status: confirmed` with low points must give `critical`; KEV + open exposure + low impact must give at least `high`.

## 6. TLP export

```
export(record, audience):
  if meta.tlp > audience: refuse (whole record above the audience)
  keep meta, cir_version, tags
  keep each layer with layer.tlp <= audience
  if audience is public (CLEAR): drop core.identifiers of type internal
```

- Export the **unresolved** record when the receiver can resolve `based_on` itself (smaller, no duplication); export the resolved one for offline receivers.
- `posture` exported to a CERT must carry `entity` as the pseudonym the CERT assigned, never the org name.
- `context` (RED) never leaves the org through an automated export. Make that the default and require an explicit override.

## 7. Interop mappings

### OSV

`core.affected` follows the OSV model, so the mapping is direct:

| CIR | OSV |
| :- | :- |
| `core.identifiers` (cve, ghsa, osv) | `id` / `aliases` |
| `core.summary` / `details` | `summary` / `details` |
| `core.disclosed` | `published` |
| `affected[].product.purl` | `affected[].package.purl` (derive `ecosystem` and `name` from the purl type; CIR has no ecosystem field) |
| `ranges[].type` semver / ecosystem / git | `SEMVER` / `ECOSYSTEM` / `GIT` |
| `ranges[].events`, `versions` | identical semantics |
| `severity[]` | `severity[]` with `type: CVSS_V3`/`CVSS_V4`, `score` = the vector string |
| `weaknesses` | `database_specific.cwe_ids` (GHSA convention) |
| `references[].type` advisory/fix/report/article/package/web | `ADVISORY`/`FIX`/`REPORT`/`ARTICLE`/`PACKAGE`/`WEB` |

Importing OSV: product without purl needs at least `name`; keep the OSV id as an `osv` identifier.

### VEX (OpenVEX, CSAF VEX, CycloneDX VEX)

`posture.status` is VEX-aligned:

| CIR `state` | VEX status |
| :- | :- |
| `not_affected` + `justification` | `not_affected` + same justification label (OpenVEX, CSAF flags). CycloneDX uses its own labels: map `component_not_present`/`vulnerable_code_not_present` to `code_not_present`, `vulnerable_code_not_in_execute_path` to `code_not_reachable`, `vulnerable_code_cannot_be_controlled_by_adversary` to `protected_by_compiler`/`requires_environment` as appropriate, `inline_mitigations_already_exist` to `protected_by_mitigating_control` |
| `affected` | `affected` |
| `mitigated` | `affected`, with an action statement built from `posture.controls` |
| `fixed` | `fixed` |
| `under_investigation` | `under_investigation` |

The vulnerability id in the VEX statement is the CVE from the resolved `core.identifiers`.

### Threat intel feeds

- `ioc_bundles[].format` stix / misp / csv: link, don't inline. Keep inline `iocs` to about 50.
- Entities use `refs` (mitre, mlab, misp, malpedia) rather than descriptions; resolve names from those namespaces.
- `signals` are stored snapshots: a refresher updates KEV/EPSS and bumps `threat_intel.updated` (and `meta.revision`/`meta.updated`).

## 8. Producing records from a tool (scanner, pentest report, SAST)

- Public vuln detected (CVE): emit an internal record `based_on: CIR-YYYY-1CVE-N` with `posture` (status, exposure, controls known to the tool) and `context.assets` / `asset_selectors`. Don't copy CVE data into your own `core`.
- Finding without CVE: internal id, `core` with `identifiers: [{type: internal, id: <ticket/finding id>}]`, CWE, CVSS with `source: issuer`, `affected` (git range for code findings), restrictive TLP (AMBER or RED).
- Always bump `meta.revision` and `meta.updated` on change, append to `meta.history`.
- Recompute and store scores after every write.

## 9. Versioning

- Check `cir_version`. Accept the versions you implement, reject or warn on others. While the format is a draft, a minor bump can break (0.5 forbade internal codes starting with `1`).
- Watch https://cirsec.org/changelog; breaking changes are marked with the migration to apply.

## 10. Conformance checklist

- [ ] Parses dates, quoted versions, `"0"` and `unknown` correctly, round-trips without changing values
- [ ] Classifies ids and maps CVE <-> 1CVE offline
- [ ] Validates with the JSON Schema **and** the semantic rules (sections 4.2 to 4.8)
- [ ] Checks CVSS score against vector
- [ ] Resolves `based_on` (local store, then mirror fetch), detects cycles
- [ ] Computes cir-risk/0.1 and passes the test vectors
- [ ] Exports by TLP, drops internal ids for public audiences, never auto-exports `context`
- [ ] Never writes free text, numbers or names into `posture`
- [ ] Never hand-writes or edits a mirror record
