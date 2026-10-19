# CIRSEC Baselines format, condensed

Authoritative source: https://github.com/cirsec/baselines (README, `schema/`, `templates/`, demo standard `categories/demo/buffet`). Annotated examples here: `examples/CB-BUF-HYG-001-demo.yml` (every field) and `examples/CB-DEB-NET-015.yml` (real control).

## Layout

```
baselines.yml                         global: licenses, locales, ID format, engines, frameworks
schema/                               JSON Schemas 2020-12 (+ engines/<engine>.schema.json)
templates/                            control.yml, control-i18n.yml, tailoring.yml
tools/                                validate.py, tailor.py, generate.py, oscal.py, build.py
categories/<category>/_category.yml
categories/<category>/<standard>/_standard.yml
  controls/<ID>.yml                   default locale (en)
  i18n/<locale>/<ID>.yml              text fields only, source_updated for staleness
  scripts/<ID>/                       handwritten fix files, each must be referenced
```

The folder tree is the source of truth. One standard per product (not per version); version differences live in `applicability.versions` and `checks[].versions`.

## Identifiers

`CB-<STANDARD code>-<DOMAIN>-<NNN>`, e.g. `CB-DEB-NET-015`. Domain frozen at creation, never renumbered, never reused. Changing meaning or domain = deprecate + new control (`supersedes` / `superseded_by`).

## Standard (`_standard.yml`)

`id` (slug = folder), `code`, `status` draft|active|deprecated, `version` SemVer, `released`, `applies_to` (products, versions), `profiles` (key, title, `extends` at most one parent), `domains`, `facts` (key, title, `detect` {engine, spec}), `maintainers`, `primary_sources`, `i18n`.

## Control fields

| Group | Fields |
| :- | :- |
| Identity | `id`, `title` (desired state), `finding` {title, description} (report wording), `status` draft→review→active→deprecated, `profiles`, `risk` {severity info..critical, score 0-10}, `assessment` automated\|partial\|manual, `tags` |
| Scope | `applicability` {versions, facts, requires (human-only), conditions}. Omitted = always applies |
| Content | `description`, `rationale`, `impact` ("None known." if none), `notes`, `setting` {location, default_value, recommended_value}, `parameters` |
| Audit | `audit.manual` (required), `audit.logic` all\|any, `audit.checks[]` {id, engine, description, versions, facts, spec} |
| Remediation | `remediation.manual` (required), `effects` {restart none\|service\|session\|reboot, services, disruption none\|low\|high, lockout_risk}, `rollback`, `scripts[]` {id, from_check \| engine + content \| file, facts} |
| Links | `references[]` (primary sources, kind, accessed), `mappings[]` {framework, framework_version, id, relation, note}, `threats[]` {framework, id}, `related_controls[]` requires\|related\|conflicts |
| People | `authors`, `reviewers`, `verified[]` {date, by, versions, environment, notes} |
| Lifecycle | `introduced_in`, `created`, `updated`, `deprecated_in`, `deprecation_reason`, `superseded_by`, `supersedes` |
| Extensions | `x-<tool>` anywhere, ignored by official tooling |

## Engines

| Engine | Capabilities | Spec |
| :- | :- | :- |
| `sysctl` | check, fix | key, operator, value |
| `sshd-config` | check, fix | key (lowercase as `sshd -T`), operator, value. Fix writes a drop-in, `sshd -t`, reload |
| `package` | check, fix | name, state installed\|absent |
| `systemd-unit` | check, fix | unit, state enabled\|disabled\|masked |
| `file-perms` | check, fix | path (glob), owner, group, mode (maximum) |
| `dconf` | check, fix | key, value (GVariant), locked |
| `windows-registry` | check, fix | hive, key, name, type, operator, value |
| `graph-api` | check, fix | resource, api_version, property (dotted), operator, value |
| `exchange-powershell` | check | cmdlet, parameters, property, operator, value |
| `osquery` | check | query, expect rows\|no_rows |
| `file-content` | check | path (glob), pattern (regex per line), expect match\|no_match |
| `postmortem` | check | command, control, coverage auto\|online\|partial, flags |
| `shell`, `powershell` | check, script | script: exit 0 pass, 1 fail, 2 n/a, else error, stdout = evidence |

Operators: `==`, `!=`, `<`, `<=`, `>`, `>=`, `in`, `not_in`, `match` (regex). A fix can only be generated from `==`, `<=`, `>=`. Engines describe semantics, not implementation (a scanner may read sysctl via /proc or osquery).

## Parameters

`{{ name }}` in text and declarative specs, `CB_<NAME>` env vars in handwritten code (the validator rejects `{{ }}` in code). Types: string, integer, number, boolean, enum (needs `allowed`), list. Bounds: `minimum`, `maximum`, `allowed`. Resolution: tailoring override > `profile_defaults` of the profile then each parent nearest first > `default`. A spec value that is exactly one placeholder keeps the parameter type.

## Facts

Declared in the standard with a `detect` check. `applicability.facts` false → control `not_applicable`. `checks[].facts` / `scripts[].facts` scope one check or script (one control, several desktop environments). `requires` is for what tools can't detect (licenses).

## Tailoring (`schema/tailoring.schema.json`)

`standard`, `version`, `profile`, `title`, `owner`, `parameters` {ID: {name: value}}, `exclude` [{control, reason, until}], `include` [IDs], `fixes` {ID: true} (opt-in lockout-risk fixes). Lives in the org's repo.

## Scan result (`schema/result.schema.json`)

`format: cirsec-baselines-result`, `standard`, `version`, `profile`, `tailoring`, `target` {name, product_version, facts}, `scanner` {name, version}, `started`, `finished`, `results[]` {control, status pass\|fail\|not_applicable\|error\|manual\|review\|excluded, parameters, message, checks[] {id, status, evidence {observed, expected, source}, message}}.

## Generated artifacts (per profile, `tools/generate.py`)

`controls/<ID>.sh` (check exit 0/1/2/3/4, `fix` dry run, `fix --apply`), `audit.sh` (result JSON on stdout, report on stderr), `remediate.sh` (dry run unless `--apply`, dependency order, backups, service restarts once), `ansible/` role (per-control tags and enable vars, `--check` supported). Only `active` controls unless `--include-drafts`. A failed check gates its fix; an `error` blocks it.

## Mappings and threats

`relation`: equivalent, stricter, looser, partial, related. Framework registry in `baselines.yml` with `kind`, `id_pattern`, `display_order`, `reference_policy` (`id-only` for CIS and ISO: ids only, never titles or text; `id-title` for NIST, CISA, ANSSI, MITRE). A control mapped only to id-only frameworks gets a warning: also map an open one.

## Versioning

Release = tag `<standard>/v<version>`. Major: deprecation, profile membership change, stricter default. Minor: new control/domain/profile/product version, fix more disruptive. Patch: wording, references, mappings, translations, check/script fixes with same expected state.

## Validation

`python tools/validate.py [--strict]` enforces schemas plus cross-file rules: ids vs file names and declared domains, unique codes and ids, profiles exist and no extends cycle, versions within `applies_to`, engines declared with matching spec schema and capability, mapping frameworks and id patterns, placeholders declared and defaults in bounds, related controls exist, translations not stale, lifecycle coherence, layout, facts declared, remediation effects and script files, verification on every version before `active`.
