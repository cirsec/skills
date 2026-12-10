# CIR Specification

> **Version 1.0.0**, 2026-12-10. Stable: see [Versioning](#versioning) for what may change and [`CHANGELOG.md`](./CHANGELOG.md) for what did.

## Conventions

- Dates use ISO 8601 `YYYY-MM-DD`. They are calendar dates, in UTC when the time zone matters.
- Enumerated values are lowercase.
- A required string is never empty, and a list of identifiers, enum values or tags holds no value twice.
- The key words MUST, MUST NOT, SHOULD and MAY are used as in [RFC 2119](https://www.rfc-editor.org/rfc/rfc2119).
- TLP values follow [TLP 2.0](https://www.first.org/tlp/): `CLEAR`, `GREEN`, `AMBER`, `AMBER+STRICT`, `RED`.

## Conformance

- A **valid record** passes [`cir.schema.json`](./cir.schema.json) and breaks no error-level rule of the [Validation rules](#validation-rules).
- A **conforming validator** checks the schema and every rule it has the data for, reports each finding with its rule id (`R-xx`) and level, and says which rules it could not check.
- A **conforming exporter** follows the [export rules](#export-rules) (`X-xx`).

## Serialization

- A record is one [YAML 1.2](https://yaml.org/spec/1.2.2/) document using the core schema, encoded in UTF-8. The same data written as JSON is the same record.
- A record MUST NOT use duplicate keys, anchors, aliases, explicit tags or merge keys (`<<`).
- Only `true` and `false` are booleans; `yes`, `no`, `on` and `off` are strings. A two-letter code such as `NO` is a string.
- Dates are strings. A parser that turns `2026-10-12` into a date object has to be told not to.
- A field that is not used is **absent**. An empty string or `null` is not "absent": it is a value, and it is invalid wherever a pattern, an enum or a type applies.
- A record file is named after its id: `<meta.id>.yml`.

## Versioning

The specification follows [semantic versioning](https://semver.org): `MAJOR.MINOR.PATCH`. A record carries the full version it was written for in `cir_version`, e.g. `"1.0.0"`.

- **Patch** (`1.0.0` → `1.0.1`): wording and schema fixes. No record changes validity or meaning. A reader treats every `1.0.x` alike.
- **Minor** (`1.0` → `1.1`): additions only. A record valid in `1.a` stays valid in `1.b` (b > a), with the same meaning. A minor version may add an optional field, an enum value or a mirror code, or relax a pattern.
- **Major** (`1` → `2`): anything else. Removing or renaming a field or a value, making a field required, tightening a pattern and changing what a value means all wait for the next major version.

A field can be deprecated in a minor version; it stays valid until the next major version.

A record is validated against the schema of the minor version it declares, published at `https://cirsec.org/schema/MAJOR.MINOR/cir.schema.json`. A tool that does not know that minor version validates against the latest it knows and reports unknown fields and unknown enum values as warnings instead of failing. The exception is `posture`: an unknown field or value there is always an error.

Records written for a `0.x` draft are not valid `1.0.0` records; [`CHANGELOG.md`](./CHANGELOG.md) lists what to change. The scoring method has its own version, see [Scoring](#scoring).

## Extensions

Every object of a record is closed: a key that this specification does not define is an error. This is what makes a typo visible instead of silently ignored.

The one way to add data of your own is a key starting with `x_` (`^x_[a-z0-9_]+$`, by convention `x_<organization>_<name>`), with any value:

- allowed in every object of `meta`, `core`, `threat_intel` and `context`;
- forbidden in `posture`, which takes no field outside this specification, and at the root, where a key would carry no TLP;
- ignored by a reader that does not know it, and kept by a tool that rewrites the record;
- never an input of the [scoring](#scoring);
- classified like the layer it sits in: it leaves with that layer on export. An `x_` key in `meta` is classified by `meta.tlp`.

This specification will never define a field starting with `x_`.

## Root

| Field | Type | Required | Description |
|---|---|---|---|
| `cir_version` | string | yes | Version of the CIR specification the record follows, `"1.0.0"`. See [Versioning](#versioning). |
| `meta` | object | yes | Identity and lifecycle of the record. |
| `core` | object | no | Layer 1. |
| `threat_intel` | object | no | Layer 2. |
| `posture` | object | no | Layer 3. |
| `context` | object | no | Layer 4. |
| `tags` | list of string | no | Free classification tags. |

## `meta`

| Field | Type | Required | Description |
|---|---|---|---|
| `id` | string | yes | Record identifier, see [Identifier rules](#identifier-rules). |
| `revision` | integer >= 1 | yes | Incremented on every update of the record. |
| `title` | string | yes | Short descriptive title. |
| `status` | enum | yes | `draft`, `published`, `rejected`, `withdrawn`, see [Status](#status). |
| `created` | date | yes | Creation date of the record. |
| `updated` | date | yes | Last update date. Must be >= `created`. |
| `tlp` | enum | yes | TLP of `meta` itself and minimum for every layer, see [TLP rules](#tlp-rules). |
| `based_on` | string | no | `id` of a parent CIR this record extends (typically an internal record adding `posture` / `context` to a public one). |
| `superseded_by` | string | no | `id` of the record that replaces this one: a duplicate, or records merged into one. Goes with `status: withdrawn` or `rejected`. |
| `language` | string | no | Language of the free text, as a [BCP 47](https://www.rfc-editor.org/info/bcp47) tag such as `en` or `fr`. A public record is written in English; without `language`, English is assumed. |
| `aliases` | list of string | no | Alternative names, lowercase slugs (`^[a-z0-9]+(-[a-z0-9]+)*$`). |
| `authors` | list of object | no | `name` (required), `contact`, `org`. |
| `history` | list of object | no | `date` (required), `revision` (the revision the entry describes), `author`, `change` (required). |

### Status

| Value | Meaning |
|---|---|
| `draft` | Being written. Nobody should rely on it; an authority never publishes a draft. |
| `published` | The current statement of its issuer. |
| `rejected` | Not a security issue after all, or rejected upstream (mirror of a rejected CVE). The record stays, to say so. |
| `withdrawn` | Published by mistake or taken back by its issuer (duplicate, wrong id). The record stays, to say so. |

An `id` is never reused, whatever the status of its record.

### Identifier rules

```
CIR-YYYY-CODE-NNNN
```

- **Public** record: `^CIR-\d{4}-0[A-Z0-9]{1,7}-\d{4,}$`. `CODE` must be listed in [`authorities.yml`](./authorities.yml). `00` is the root authority.
- **Mirror** record: `^CIR-\d{4}-1[A-Z0-9]{1,7}-\d{4,}$`. Auto-generated from an external database, see [Mirror records](#mirror-records).
- **Internal** record: `^CIR-\d{4}-[A-Z2-9][A-Z0-9]{1,7}-\d{4,}$`. Managed freely by the organization, not globally unique.

- `YYYY` is the year the issue was disclosed, or discovered for an internal record. For a mirror it is the year of the upstream id.
- `NNNN` is a number of at least 4 digits, unique within `CODE`. It is compared as a string: `0001` and `00001` are two ids.

Whether a record is public is **derived from the code**: first character `0` (authority) or `1` (mirror) is public, anything else is internal. There is no separate field for it.

### Mirror records

A mirror code (`1` + 1 to 7 alphanumerics) mirrors an external database: one CIR per upstream entry, generated automatically by the CIR project, never written by hand. Its `id` is derived from the upstream id, so anyone can compute it without a lookup.

| Code | Mirrors | Mapping | Example |
|---|---|---|---|
| `1CVE` | [CVE](https://www.cve.org) | `CVE-YYYY-N` → `CIR-YYYY-1CVE-N` | `CVE-2021-44228` → `CIR-2021-1CVE-44228` |

Mirror codes are defined by this specification only; other `1` codes are reserved.

A mirror code can only target a database whose identifiers are a year and a number, because the CIR id is computed from them and its last part is digits only. This is part of the identifier grammar and will not change in `1.x`. Databases with other identifiers (GHSA, OSV, vendor advisories) have no mirror: their ids go in `core.identifiers` of the record that describes the issue.

A mirror record:

- contains only `meta`, `core` and `threat_intel`, all `CLEAR`, `meta.tlp` included. No `posture`, no `context`, no `based_on`.
- has a `core` whose `identifiers` contain the upstream id (for `1CVE`, a `cve` entry equal to the id mapped back). The digits are copied as they are: `CVE-2021-0001` is `CIR-2021-1CVE-0001`.
- is filled from public sources only (for `1CVE`: CVE record, NVD, CISA KEV, EPSS); CVSS scores carry `source: nvd` or `vendor`, never `issuer`.
- is regenerated from its sources, never merged by hand. It keeps no history: `revision` is always `1`. Its freshness is `meta.updated`, the last change upstream, and `threat_intel.updated`, the day it was generated.
- has `status: published`, or `rejected` when the upstream entry is rejected.
- does not exist while the upstream id is only reserved: the CIR id can be computed, but there is no record yet.

To add knowledge on top of a mirror, write a record with `meta.based_on` pointing to it: an authority record (`0` code) for public analysis, an internal record for `posture` / `context`.

### TLP rules

- `meta.tlp` is required. It classifies `meta` itself (its title, authors and history describe the issue too), the root `tags` and the `x_` keys of `meta`.
- Each layer carries its own `tlp`.
- `meta.tlp` is a minimum: no layer written in the record may be less restrictive than it. An inherited layer (see [`based_on`](#layers-common-rules)) is not written in the record and keeps the `tlp` of its parent.
- Restriction order: `CLEAR` < `GREEN` < `AMBER` < `AMBER+STRICT` < `RED`.

#### Export rules

Exporting a record to an audience, named by the most restrictive TLP it may receive:

| Rule | |
|---|---|
| X-01 | The export is refused, and nothing is sent, when the audience is below `meta.tlp`. |
| X-02 | Every layer whose `tlp` is more restrictive than the audience is dropped, with the `x_` keys it holds. |
| X-03 | The export is refused when no layer would remain: `meta` alone still names the issue. |
| X-04 | An export to `CLEAR` or `GREEN` also drops the `internal` entries of `core.identifiers`. |
| X-05 | An export holds what the record file holds. `based_on` is kept; the layers of the parent are never added. The recipient resolves the parent with its own rights. |
| X-06 | An export is a filtered copy of the same revision: `id` and `revision` do not change, and it is not [signed](#signatures). |

After an export, a stored score may no longer be checkable (`threat_intel.priority` without `core`): a validator reports it as not checked, it does not reject it.

A public record cannot be told apart from its links: it MUST NOT have a `based_on` pointing to an internal id, and it SHOULD NOT cite URLs that only resolve inside an organization.

### Validation

The schema checks the three id patterns, the mirror shape and the public-record restrictions. The rest is in the [Validation rules](#validation-rules): R-01 to R-09 and R-32.

### Authorities registry

Each entry of [`authorities.yml`](./authorities.yml):

| Field | Type | Required | Description |
|---|---|---|---|
| `code` | string | yes | Public `CODE`, `^0[A-Z0-9]{1,7}$`. Unique in the registry. |
| `name` | string | yes | Name of the issuing organization. |
| `contact` | string | no | Contact address. |
| `scope` | string | yes | What the authority publishes. |
| `fingerprint` | string | yes, except `00` | OpenPGP fingerprint of the signing key, 40 uppercase hex chars, no spaces. |
| `public_key` | string | yes, except `00` | ASCII-armored OpenPGP public key. Its fingerprint must equal `fingerprint`. |
| `key_expires` | date | yes if the key expires | Expiration date of the key. Must equal the expiration in `public_key`. Omitted for a key without expiration. |

The key is the one the authority signs its public records with. Rotating a key or extending its expiration goes through a pull request, like adding an authority. The registry has no version of its own: it changes through pull requests, apart from the format.

### Signatures

- A signature is a detached, ASCII-armored OpenPGP signature over the exact bytes of the record file `<id>.yml`, stored next to it as `<id>.yml.asc`.
- It is verified with the registry key of the `CODE` in the record `id`: the signing key fingerprint must equal `fingerprint`, and the key must not be expired at the time of signature.
- A published authority record (`0` code other than `00`) should be signed. A record without a signature is still a valid record; a record whose signature does not verify must be rejected.
- An export is a filtered copy: its bytes differ, so it is never covered by the signature of the original and is not signed.
- Root (`00`) and mirror (`1`) records are not signed. They are authentic when fetched over HTTPS from `cirsec.org`.

## Layers: common rules

- Every layer present in a record must have a `tlp`.
- A layer can be omitted entirely.
- A record with `meta.based_on` inherits the `core` and `threat_intel` layers of its parent when it omits them. This is the normal shape of an internal record adding `posture` and/or `context` to a public one, typically a `1CVE` mirror.
- Inheritance is per layer and whole: `core` is inherited if and only if the record has no `core`, and the same for `threat_intel`. A layer written in the record replaces the parent's; fields are never merged. `posture` and `context` are never inherited.
- A parent may have a parent. A layer is taken from the nearest ancestor that has it, through at most 8 links. A cycle is an error.
- A public record (`0` or `1` code) only extends a public record.
- When the parent cannot be fetched, its layers are unknown: a validator does not guess them, it reports that the rules needing them were not checked.

## `core` (layer 1)

What the issue is. `core` references existing standards and never redefines them. Products and versions follow the [OSV](https://ossf.github.io/osv-schema/) model, so most of a record maps to and from OSV. The mapping is not lossless: CIR has dates where OSV has timestamps, and no `limit` event.

| Field | Type | Required | Description |
|---|---|---|---|
| `tlp` | enum | yes | TLP of the layer. |
| `summary` | string | yes | One-line summary: no line break. |
| `details` | string (markdown) | no | Full description. |
| `disclosed` | date | no | Public disclosure date, or internal report date for internal records. |
| `identifiers` | list of object | no | External identifiers designating this issue. |
| `references` | list of object | no | Typed links. |
| `affected` | list of object | no | Affected products and versions. |
| `weaknesses` | list of string | no | CWE identifiers (`^CWE-\d+$`). |
| `severity` | list of object | no | Severity scores, possibly from several sources. |
| `remediations` | list of object | no | Fixes, mitigations and workarounds. |
| `credits` | list of object | no | Who found, reported or analyzed the issue. |

### `identifiers[]`

| Field | Type | Required | Description |
|---|---|---|---|
| `type` | enum | yes | `cve`, `ghsa`, `osv`, `euvd`, `vendor`, `internal`, `other`. |
| `id` | string | yes | The identifier. `cve` must match `^CVE-\d{4}-\d{4,}$`, `ghsa` must match `^GHSA(-[23456789cfghjmpqrvwx]{4}){3}$`, `euvd` must match `^EUVD-\d{4}-\d+$`. |

`osv` is any id of a database published in the OSV format other than CVE and GHSA, which have their own type: `PYSEC-2021-1`, `RUSTSEC-2021-0001`, `GO-2021-0001`, `MAL-2024-1`.

`internal` identifiers (ticket, pentest report ID...) are forbidden in public records and dropped by any export to `CLEAR` or `GREEN` (X-04).

### `references[]`

| Field | Type | Required | Description |
|---|---|---|---|
| `type` | enum | yes | `advisory`, `fix`, `report`, `article`, `package`, `web`, `other`. |
| `url` | string (URL) | yes | |

Exploits and PoCs are not references: they belong to `threat_intel`.

### `affected[]`

| Field | Type | Required | Description |
|---|---|---|---|
| `product.vendor` | string | no | |
| `product.name` | string | yes | |
| `product.purl` | string | if an `ecosystem` range | [Package URL](https://github.com/package-url/purl-spec). It names the ecosystem whose version order an `ecosystem` range follows. No version in it (`pkg:maven/group/name`, not `...@1.2`): versions go in `ranges` and `versions`. |
| `product.cpe` | string | no | CPE 2.3 formatted string, starting with `cpe:2.3:`. |
| `ranges` | list of object | no | Version ranges. |
| `versions` | list of string | no | Explicit affected versions, when no range applies. |

At least one of `ranges` or `versions` is required, and neither is an empty list.

#### `ranges[]`

| Field | Type | Required | Description |
|---|---|---|---|
| `type` | enum | yes | `semver`, `ecosystem`, `git`, `custom`. |
| `repo` | string (URL) | if `git` | Repository the commits belong to. |
| `events` | list of object | yes | Ordered, non-empty list of single-key objects: `introduced`, `fixed`, `last_affected`. |

Event semantics follow OSV: a version is affected if it is at or after an `introduced` and before the next `fixed` (or at or before the next `last_affected`). `introduced: "0"` means "since the first version". Several `introduced` / `fixed` pairs in one range describe disjoint affected intervals. For `git` ranges, events are commit hashes. A `custom` range holds versions that are neither SemVer nor those of a package ecosystem (`15.2(4)M`, `R80.40`): the events still bound the interval, but their order is the vendor's and this specification does not define it, so a tool must not guess whether a version falls inside.

### `severity[]`

| Field | Type | Required | Description |
|---|---|---|---|
| `type` | enum | yes | `cvss_v2.0`, `cvss_v3.0`, `cvss_v3.1`, `cvss_v4.0`. |
| `vector` | string | yes | Full vector string, including the `CVSS:x.y/` prefix for 3.0, 3.1 and 4.0. A 2.0 vector has no prefix: `AV:N/AC:L/Au:N/C:P/I:P/A:P`. |
| `score` | number 0.0 to 10.0 | yes | Base score, see below. |
| `source` | enum | yes | `nvd`; `vendor`, the vendor of the product or the CNA that assigned the CVE; `cisa`, the CISA score of the CVE record (ADP); `issuer`, the issuer of this record; `other`. |

`score` is the **base score**: the one computed from the base metrics of `vector` alone. Temporal, threat, environmental and supplemental metrics may be present in the vector; they are ignored. For 4.0 this is the CVSS-B score.

### `remediations[]`

| Field | Type | Required | Description |
|---|---|---|---|
| `type` | enum | yes | `upgrade`, `patch`, `config`, `workaround`. |
| `description` | string | yes | |
| `status` | enum | yes | `available`, `planned`, `none` (nothing exists yet), `wont_fix` (the vendor will not fix it). |
| `date` | date | no | Date the remediation became available. |
| `reference` | string (URL) | no | |

### `credits[]`

The people and organizations behind the finding. `meta.authors` are the authors of the record, which is not the same thing.

| Field | Type | Required | Description |
|---|---|---|---|
| `name` | string | yes | Person or organization. |
| `type` | enum | no | `finder`, `reporter`, `analyst`, `coordinator`, `remediation_developer`, `other`. |

### `core` validation

The schema checks the identifier patterns, the shape of `purl` and `cpe`, the vector prefix of each CVSS version, `ranges` or `versions`, the `introduced` event, the `repo` of `git` ranges and the `purl` of `ecosystem` ranges. The rest is in the [Validation rules](#validation-rules): R-10 to R-15.

## `threat_intel` (layer 2)

Who exploits the issue, how, and since when. Two principles: **everything is dated and sourced**, and **entities (actors, malware, campaigns) are references, not descriptions**.

| Field | Type | Required | Description |
|---|---|---|---|
| `tlp` | enum | yes | TLP of the layer. |
| `updated` | date | yes | Freshness of the layer. Also the snapshot date of every value in `signals`. |
| `exploitation` | object | no | Exploit availability and in-the-wild activity. |
| `priority` | object | no | Public priority, computed: `value`, `level` (`low`, `medium`, `high`, `critical`) and `method`, all required. See [Scoring](#scoring). |
| `signals` | object | no | Snapshots of external feeds. |
| `actors` | list of entity | no | Threat actors. |
| `malware` | list of entity | no | Malware families. Adds `family_type`. |
| `campaigns` | list of entity | no | Campaigns. |
| `attack` | list of object | no | MITRE ATT&CK technique/tactic pairs. |
| `targeting` | object | no | Targeted sectors and regions. |
| `iocs` | list of object | no | Inline indicators (small volume). |
| `ioc_bundles` | list of object | no | External indicator bundles (large volume). |
| `detections` | list of object | no | Public detection rules. |
| `timeline` | list of object | no | Dated events. |
| `sources` | list of object | no | Sources referenced by the other fields. |

### Confidence

Every assertion that carries a `confidence` uses: `low`, `medium`, `high`, `confirmed`.

### `exploitation`

| Field | Type | Required | Description |
|---|---|---|---|
| `maturity` | enum | no | `none`, `poc`, `functional`, `weaponized`. |
| `in_the_wild` | boolean | no | `true`: exploitation was observed. `false`: the issuer states it was not. Absent: unknown. |
| `first_seen` | date | no | First observed exploitation. |
| `exploits[]` | list of object | no | `type` (`poc`, `module`, `template`, `kit`, `writeup`), `source` (`github`, `exploitdb`, `metasploit`, `nuclei`, `other`), `url` (required), `date`. |

### `signals`

Values from external feeds are **stored, not resolved live**, so a record stays usable offline. They are a snapshot taken at `threat_intel.updated`: refreshing any signal means bumping `threat_intel.updated`.

| Field | Type | Required | Description |
|---|---|---|---|
| `kev.listed` | boolean | no | Listed in CISA KEV. |
| `kev.date_added` | date | no | KEV `dateAdded`. Only when `listed` is `true`. |
| `kev.ransomware_use` | enum | no | KEV `knownRansomwareCampaignUse`: `known`, `unknown`. |
| `epss.score` | number 0 to 1 | no | EPSS probability. Goes with `percentile`. |
| `epss.percentile` | number 0 to 1 | no | EPSS percentile. Goes with `score`. |

### Entities (`actors[]`, `malware[]`, `campaigns[]`)

| Field | Type | Required | Description |
|---|---|---|---|
| `refs` | list of object | no | Identifiers of the same entity in several namespaces: `type` (`mitre`, `mlab`, `misp`, `malpedia`, `other`) and `id`. |
| `name` | string | yes | Display name. |
| `confidence` | enum | no | Confidence that this entity is linked to the issue. |
| `first_seen` | date | no | First observed link. |
| `sources` | list of string | no | `id`s from `sources[]`. |
| `family_type` | enum | no | `malware[]` only: `ransomware`, `botnet`, `miner`, `rat`, `loader`, `webshell`, `other`. |

A `mitre` ref for an actor must match `^G\d{4}$`, for malware `^S\d{4}$`, for a campaign `^C\d{4}$`.

A namespace is named in `refs[].type`, as a ticketing tool is in `tickets[].system`, when it is public, documented, and gives stable identifiers. Anything else is `other`.

### `attack[]`

| Field | Type | Required | Description |
|---|---|---|---|
| `technique` | string | yes | `^T\d{4}(\.\d{3})?$`, from the ATT&CK Enterprise matrix as it stands at `threat_intel.updated`. |
| `tactic` | string | yes | `^TA\d{4}$` |

### `targeting`

| Field | Type | Required | Description |
|---|---|---|---|
| `sectors` | list of enum | no | `all`, or any of `finance`, `health`, `energy`, `government`, `telecom`, `education`, `manufacturing`, `retail`, `transport`, `defense`, `technology`, `other`. |
| `regions` | list of string | no | ISO 3166-1 alpha-2 codes. |

### `iocs[]` and `ioc_bundles[]`

Inline `iocs` are meant for a handful of key indicators (about 50 at most). Large sets go to `ioc_bundles`.

Values are raw, never defanged: `http://evil.example`, not `hxxp://evil[.]example`. Displaying them safely is the tool's job. A `pattern` is a literal substring to look for, such as `${jndi:`; it is not a regular expression, and detection rules go in `detections[]`.

| Field | Type | Required | Description |
|---|---|---|---|
| `iocs[].type` | enum | yes | `ip`, `domain`, `url`, `sha256`, `sha1`, `md5`, `pattern`, `other`. |
| `iocs[].value` | string | yes | For `sha256`, `sha1` and `md5`: 64, 40 and 32 hexadecimal characters. |
| `iocs[].first_seen` / `last_seen` | date | no | |
| `iocs[].confidence` | enum | no | |
| `iocs[].sources` | list of string | no | |
| `ioc_bundles[].format` | enum | yes | `stix`, `misp`, `csv`. |
| `ioc_bundles[].url` | string (URL) | yes | |

### `detections[]`

Public detection rules only. What an organization actually deploys never goes here (see `posture`).

| Field | Type | Required | Description |
|---|---|---|---|
| `format` | enum | yes | `sigma`, `yara`, `suricata`, `snort`, `nuclei`, `kql`, `spl`. |
| `name` | string | no | |
| `url` | string (URL) | yes | |

### `timeline[]` and `sources[]`

| Field | Type | Required | Description |
|---|---|---|---|
| `timeline[].date` | date | yes | |
| `timeline[].event` | string | yes | |
| `timeline[].sources` | list of string | no | |
| `sources[].id` | string | yes | Local to the record, unique, e.g. `s1`. |
| `sources[].name` | string | yes | |
| `sources[].url` | string (URL) | no | |
| `sources[].date` | date | no | |
| `sources[].reliability` | enum | no | Admiralty source reliability: `A` to `F`. |

### `threat_intel` validation

The schema checks the MITRE and ATT&CK patterns, the sectors and the length of hash indicators. The rest is in the [Validation rules](#validation-rules): R-16 to R-22.

## `posture` (layer 3)

The state of **one entity** facing the issue, expressed **in generic terms only**. This layer is designed to be shared with a group or sector CERT, which can aggregate it across entities without learning anything about their assets.

**Hard rule: `posture` contains no free text, no numbers and no names.** Every value is an enum, a boolean, a date, or an identifier matching a pattern. If a need doesn't fit the enums, the enum is extended in the specification, not worked around in the record.

| Field | Type | Required | Description |
|---|---|---|---|
| `tlp` | enum | yes | TLP of the layer. `AMBER` recommended. |
| `updated` | date | yes | Date of this posture assessment. |
| `entity` | string | no | Pseudonymous ID assigned by the receiving CERT (`^[A-Z0-9][A-Z0-9-]{0,31}$`). Never the entity name. |
| `status` | object | yes | VEX-aligned status. |
| `prerequisites` | object | no | What exploitation actually requires at this entity. |
| `exposure` | object | no | Reachability and prevalence. |
| `controls` | list of object | no | Controls in place against this issue. |
| `detection` | object | no | Detection capability. |
| `impact` | object | no | What exploitation enables at this entity. |
| `remediation` | object | no | Feasibility and constraints of remediation. |

`posture` has no score field: its contribution to scoring (the exposure bucket) is derived, see [Scoring](#scoring).

### `status`

Aligned with [VEX](https://www.cisa.gov/sites/default/files/2023-04/minimum-requirements-for-vex-508c.pdf): same states and same justifications. A VEX statement is about a product and `posture` names none, so building one takes the products of `core.affected`.

| Field | Type | Required | Description |
|---|---|---|---|
| `state` | enum | yes | `not_affected`, `affected`, `mitigated`, `fixed`, `under_investigation`. |
| `justification` | enum | if `not_affected` | `component_not_present`, `vulnerable_code_not_present`, `vulnerable_code_not_in_execute_path`, `vulnerable_code_cannot_be_controlled_by_adversary`, `inline_mitigations_already_exist`. |

`mitigated` has no direct VEX equivalent: it maps to `affected`, with the controls as action statement.

### `prerequisites`

What exploitation actually requires at this entity. It differs from CVSS, which describes the issue in the abstract (e.g. a network vulnerability only exploitable with a non-default feature enabled).

| Field | Type | Description |
|---|---|---|
| `attack_vector` | enum | `network`, `adjacent`, `local`, `physical`. |
| `privileges` | enum | `none`, `low`, `high`. |
| `user_interaction` | boolean | |
| `configuration` | enum | `default`, `non_default`. |
| `conditions` | list of enum | `feature_enabled`, `specific_os`, `specific_version`, `network_position`, `valid_account`, `other`. |

### `exposure`

| Field | Type | Description |
|---|---|---|
| `reachability` | enum | `internet`, `partner`, `internal`, `isolated`, `not_deployed`. |
| `prevalence` | enum | `none`, `rare`, `common`, `widespread`. Qualitative bucket, never a count. |

`not_deployed` and `prevalence: none` say the product is not there. They go with `status.state: not_affected` and `justification: component_not_present`, and with nothing else: each of the three implies the others that are written (R-33).

### `controls[]`

| Field | Type | Required | Description |
|---|---|---|---|
| `control` | enum | yes | `segmentation`, `waf`, `ips`, `edr`, `mfa`, `egress_filtering`, `hardening`, `app_allowlisting`, `virtual_patching`, `other`. |
| `effect` | enum | yes | `blocks`, `reduces`, `detects`. |
| `coverage` | enum | yes | `partial`, `full`. |
| `validated` | boolean | yes | `true` if tested (purple team, pentest, simulation), `false` if assumed. |

### `detection`

| Field | Type | Description |
|---|---|---|
| `capability` | enum | `none`, `partial`, `full`. |
| `layers` | list of enum | `network`, `endpoint`, `logs`, `waf`, `application`. |
| `validated` | boolean | `true` if detection was tested. |

### `impact`

| Field | Type | Description |
|---|---|---|
| `enables` | list of enum | `code_execution`, `data_access`, `privilege_escalation`, `lateral_movement`, `persistence`, `denial_of_service`. |
| `blast_radius` | enum | `component`, `host`, `segment`, `domain`, `organization`, `supply_chain`. |
| `chained_with` | list of string | CIR IDs or CVE IDs this issue chains with. |

### `remediation`

| Field | Type | Description |
|---|---|---|
| `feasibility` | enum | `easy`, `moderate`, `hard`, `blocked`. |
| `constraints` | list of enum | `legacy`, `vendor_dependency`, `downtime_required`, `certification`, `third_party_managed`. |

### `posture` validation

The schema checks everything that keeps free text out: no field outside this specification, no `x_` key, every value an enum, a boolean, a date or a pattern, and `status.justification` present if and only if `status.state` is `not_affected`. The rest is in the [Validation rules](#validation-rules): R-23 and R-33.

## `context` (layer 4)

What the issue means for **one organization**: affected assets, business impact, decisions, remediation and communication. This layer never leaves the organization (`RED` by default). Unlike `posture`, free text and names are allowed, but structured fields come first.

| Field | Type | Required | Description |
|---|---|---|---|
| `tlp` | enum | yes | TLP of the layer. `RED` recommended. |
| `updated` | date | yes | Last update of this layer. |
| `org` | string | no | Organization or business unit. |
| `detected_on` | date | no | Day the organization learned it is concerned. |
| `detected_by` | enum | no | How it learned: `scanner`, `pentest`, `bug_bounty`, `audit`, `vendor`, `cert`, `incident`, `other`. |
| `assets` | list of object | no | Key assets, inline. |
| `asset_selectors` | list of object | no | Queries against the source of truth, for large volumes. |
| `exploitation` | object | no | Whether the issue was exploited in this organization. |
| `business_impact` | object | no | Business and regulatory impact. |
| `decision` | object | no | Treatment decision. |
| `remediation` | object | no | Remediation tracking. |
| `communication` | list of object | no | Who was informed, when, how. |
| `score` | object | no | Organizational risk, computed. See [Scoring](#scoring). |
| `notes` | list of object | no | Free-text notes. |

### `assets[]`

| Field | Type | Required | Description |
|---|---|---|---|
| `ref` | string | yes | Asset ID in the CMDB or inventory. |
| `name` | string | no | |
| `type` | enum | no | `server`, `workstation`, `application`, `database`, `network_device`, `cloud_resource`, `container`, `saas`, `ot`, `other`. |
| `environment` | enum | no | `prod`, `preprod`, `dev`, `test`. |
| `exposure` | enum | no | `internet`, `partner`, `internal`, `isolated`. |
| `criticality` | enum | no | `low`, `medium`, `high`, `critical`. |
| `data_classification` | enum | no | `public`, `internal`, `confidential`, `secret`. |
| `owner` | string | no | |
| `state` | enum | no | `affected`, `mitigated`, `fixed`, `not_affected`, `under_investigation`: the values of `posture.status.state`. |
| `justification` | enum | no | Why this asset is `not_affected`: the values of `posture.status.justification`. Only with `state: not_affected`. |
| `fixed_on` | date | no | Day this asset was fixed. |

### `asset_selectors[]`

| Field | Type | Required | Description |
|---|---|---|---|
| `source` | enum | yes | `cmdb`, `edr`, `scanner`, `cloud`, `other`. |
| `query` | string | yes | Query in the source's own syntax. |
| `matched` | integer | no | Number of assets matched at `context.updated`. |

### `exploitation`

| Field | Type | Required | Description |
|---|---|---|---|
| `status` | enum | yes | `none`, `suspected`, `confirmed`. |
| `incident_ref` | string | if `suspected` or `confirmed` | Incident ticket. CIR references incidents, it does not describe them. |

### `business_impact`

| Field | Type | Description |
|---|---|---|
| `confidentiality` / `integrity` / `availability` | enum | `none`, `low`, `medium`, `high`, `critical`. |
| `services` | list of string | Impacted business processes. |
| `data_at_risk` | list of enum | `personal`, `financial`, `health`, `credentials`, `ip`, `other`. |
| `regulatory` | list of enum | `gdpr`, `nis2`, `dora`, `cra`, `pci_dss`, `hds`, `hipaa`, `sox`, `iso27001`, `other`. |

### `decision`

| Field | Type | Required | Description |
|---|---|---|---|
| `action` | enum | yes | `fix`, `mitigate`, `accept`, `transfer`, `monitor`. |
| `justification` | string | no | |
| `decided_by` | string | if `accept` or `transfer` | A risk that stays is accepted by someone, on a date. |
| `decided_on` | date | if `accept` or `transfer` | |
| `review_on` | date | if `accept`, `transfer` or `monitor` | A risk that is not fixed must be reviewed. Must be > `decided_on`. |
| `approved_by` | string | no | |

`decision` holds the current decision only. The earlier ones are in the earlier revisions of the record, which the organization keeps.

A false positive is not a decision: it is `posture.status.state: not_affected` with its justification.

### `remediation`

| Field | Type | Required | Description |
|---|---|---|---|
| `owner` | string | no | Responsible team. |
| `assignee` | string | no | |
| `sla` | string | no | Internal SLA class, e.g. `P1-7d`. |
| `opened_on` | date | no | Day the remediation was opened. With `resolved_on`, it gives the time to fix. |
| `due` | date | no | Stored explicitly. Computing it from a policy is the tooling's job, not the format's. |
| `status` | enum | yes | `open`, `in_progress`, `resolved`, `verified`, `reopened`. |
| `tickets[]` | list of object | no | `system` (`jira`, `plane`, `servicenow`, `gitlab`, `github`, `other`), `id` (required), `url`. |
| `resolved_on` | date | if `resolved` or `verified` | Date the remediation was applied. |
| `verified_on` | date | if `verified` | Must be >= `resolved_on`. |
| `verified_by` | string | no | |
| `verification_method` | enum | no | `rescan`, `pentest`, `manual`, `other`. |
| `reopened_on` | date | no | Day the remediation was last reopened. |
| `reopen_count` | integer >= 0 | no | How many times it was reopened. |

### `communication[]`

The communication log is what makes a CIR a shared reference across teams: who was informed, when and through which channel.

| Field | Type | Required | Description |
|---|---|---|---|
| `audience` | enum | yes | `soc`, `it_ops`, `dev`, `ciso`, `management`, `legal`, `dpo`, `business`, `cert`, `vendor`, `regulator`. |
| `date` | date | yes | |
| `channel` | enum | no | `email`, `ticket`, `meeting`, `chat`, `report`, `other`. |
| `by` | string | no | |

### `score`

| Field | Type | Description |
|---|---|---|
| `value` | number 0 to 10 | Organizational risk. |
| `level` | enum | `none`, `low`, `medium`, `high`, `critical`. |
| `method` | string | `cir-risk/1.0`, or an organization-specific method name. |

The three fields are required together.

### `notes[]`

| Field | Type | Required |
|---|---|---|
| `date` | date | yes |
| `author` | string | no |
| `text` | string | yes |

### `context` validation

The schema checks the conditional requirements: `decision.review_on` when `action` is `accept`, `transfer` or `monitor`; `decision.decided_on` and `decided_by` when `action` is `accept` or `transfer`; `exploitation.incident_ref` when `status` is `suspected` or `confirmed`; `remediation.resolved_on` when `status` is `resolved` or `verified`; `remediation.verified_on` when `status` is `verified`. The rest is in the [Validation rules](#validation-rules): R-24 to R-31 and R-34 to R-36.

## Scoring

Method: **`cir-risk/1.0`**.

The method has its own version, `cir-risk/MAJOR.MINOR`, apart from the format: a change that can alter a result is a new method version. `cir-risk/1.0` is frozen and is the only method this specification defines. Its test vectors are in [`tests/scoring-vectors.json`](./tests/scoring-vectors.json).

Principles:

- **Deterministic**: scores are computed from the record fields only, never typed in.
- **Explainable**: additive points that a human can recompute in a meeting.
- **Versioned**: a stored score names its `method`; validators recompute it and reject mismatches. A validator only checks the methods it knows: a score stored under another method is reported as not checked, never rejected.
- **Comparable**: the method is fixed, so a `high` means the same thing in every organization. An organization may store its own score under another `method` name, but `cir-risk` remains the comparable reference.

```
 core          threat_intel        posture            context
   |                |                 |                  |
 SEVERITY       EXPLOITATION       EXPOSURE            IMPACT
   0-3              0-3               0-3                0-3
   +-------+--------+                 |                  |
           |                          |                  |
   PUBLIC PRIORITY (0-6)              |                  |
           +--------------+-----------+------------------+
                          |
                   ORG RISK (0-12) + overrides
```

Inherited layers (`meta.based_on`) count as present.

A stored score is a snapshot, dated by the `updated` of its layer, like `signals`. A validator recomputes it:

- every input is in the record: a mismatch is an **error**;
- an input comes from a parent given to the validator: a mismatch is a **warning**, the score is stale. A parent changes on its own (a mirror gets a KEV entry), and that must not make a record nobody touched invalid;
- the parent is not given: the score is not checked, which is reported as a warning.

### Inputs

**Severity** (from `core.severity`). The retained score is chosen by source (`issuer` > `vendor` > `nvd`, with `cisa` and `other` ranked like `nvd`), then by version (`cvss_v4.0` > `cvss_v3.1` > `cvss_v3.0` > `cvss_v2.0`), then the highest score.

| Retained CVSS score | Points |
|---|---|
| >= 9.0 | 3 |
| >= 7.0 | 2 |
| >= 4.0 | 1 |
| < 4.0 | 0 |
| no severity | 3 (worst case) |

**Exploitation** (from `threat_intel`).

| Bucket | Condition | Points |
|---|---|---|
| `active` | `exploitation.in_the_wild` is `true` or `signals.kev.listed` is `true` | 3 |
| `public` | `exploitation.maturity` is `poc`, `functional` or `weaponized` | 2 |
| `none` | the layer says so: `exploitation.maturity` is `none`, or `exploitation.in_the_wild` is `false`, or `signals.kev.listed` is `false` | 0 |
| unknown | otherwise: no `threat_intel` layer, or a layer that says nothing about exploitation | 2 (treated as `public`) |

The first matching bucket applies. `none` has to be stated: a layer that is silent about exploitation is unknown, exactly like a missing layer, so adding an empty layer never lowers a score.

An unknown exploitation is treated as `public`, not `active`: internal issues rarely have threat intelligence, and an internal finding (e.g. pentest) implies a working proof of concept.

**Exposure** (from `posture`). The first matching bucket applies.

| Bucket | Condition | Points |
|---|---|---|
| `none` | `status.state` is `not_affected` or `fixed`, or `exposure.reachability` is `not_deployed` | override, see below |
| `contained` | `exposure.reachability` is `isolated`, or a control has `effect: blocks`, `coverage: full`, `validated: true` | 0 |
| `controlled` | `exposure.reachability` is `internal`, or a control has `effect: blocks` (partial or not validated), or a control has `effect: reduces`, `coverage: full`, `validated: true` | 2 |
| `open` | otherwise | 3 |
| unknown | no `posture` layer | 3 (worst case) |

**Impact** (from `context`). The highest value among `assets[].criticality`, `business_impact.confidentiality`, `business_impact.integrity` and `business_impact.availability`. An asset whose `state` is `fixed` or `not_affected` is not counted.

| Highest value | Points |
|---|---|
| `critical` | 3 |
| `high` | 2 |
| `medium` | 1 |
| `low`, `none` | 0 |
| unknown | 3 (worst case) |

Unknown severity, exposure and impact default to the worst case: an unknown risk is treated as a dangerous one, which also pushes organizations to fill their layers.

### Public priority

Computable without any organizational data. Stored in `threat_intel.priority`.

```
points = severity + exploitation        (0 to 6)
value  = round(points / 6 * 10, 1)
```

| Points | Level |
|---|---|
| 5 to 6 | `critical` |
| 4 | `high` |
| 2 to 3 | `medium` |
| 0 to 1 | `low` |

### Organizational risk

Stored in `context.score`.

```
points = severity + exploitation + exposure + impact     (0 to 12)
value  = round(points / 12 * 10, 1)
```

| Points | Level |
|---|---|
| 10 to 12 | `critical` |
| 7 to 9 | `high` |
| 4 to 6 | `medium` |
| 0 to 3 | `low` |

Overrides. The first one that applies is the only one applied:

1. `context.exploitation.status` is `confirmed` → level `critical`, value computed from the points. The issue is an incident, whatever the posture says.
2. Exposure bucket `none` → level `none`, value `0`.
3. `signals.kev.listed` is `true` and exposure bucket is `open` → level at least `high`, value computed from the points.

### Worked examples

| Record | Severity | Exploitation | Exposure | Impact | Result |
|---|---|---|---|---|---|
| `CIR-2021-00-0001` | 3 (CVSS 10.0) | 3 (KEV, in the wild) | n/a | n/a | Public priority 6 → **10.0 critical** |
| `CIR-2021-GRP-0003` | 3 (inherited) | 3 (inherited) | 0 (egress filtering blocks, full, validated) | 3 (critical asset) | 9 → **7.5 high** |
| `CIR-2026-LAB-0012` | 1 (CVSS 6.5) | 2 (unknown) | 3 (no posture) | 3 (no context) | 9 → **7.5 high** until the organization fills its layers |

## Validation rules

The rules a schema cannot check. They are normative: with the schema, they are what "valid" means (see [Conformance](#conformance)). Each rule has a stable id, never reused, and a level: **E**, error, the record is invalid; **W**, warning, the record is valid and something deserves a look. "Needs" is what a validator must have besides the record; without it the rule is reported as not checked.

| Rule | Level | Statement | Needs |
|---|---|---|---|
| R-01 | E | The file follows [Serialization](#serialization): one YAML 1.2 document, no duplicate key, anchor, alias, explicit tag or merge key. | the file text |
| R-02 | W | The file is named `<meta.id>.yml`. | the file name |
| R-03 | E | Every date is a real calendar date. | |
| R-04 | E | `meta.updated` >= `meta.created`. | |
| R-05 | E | The `CODE` of an authority id (`0`) is in the registry. | `authorities.yml` |
| R-06 | E | A `1CVE` mirror has a `cve` identifier equal to its id mapped back. | |
| R-07 | E | `meta.based_on` and `meta.superseded_by` differ from `meta.id`; the chain of parents has no cycle and at most 8 links. | the parents |
| R-08 | E | No layer written in the record has a `tlp` less restrictive than `meta.tlp`. | |
| R-09 | W | The `updated` of each layer and the dates of `meta.history` are <= `meta.updated`. | |
| R-10 | E | `severity[].vector` is a well-formed vector of its `type`. | |
| R-11 | E | `severity[].score` equals the base score computed from `vector`. | |
| R-12 | E | A (`type`, `id`) pair appears once in `core.identifiers`. | |
| R-13 | E | The events of a range are consistent: no `fixed` or `last_affected` without an `introduced` before it, no two `introduced` in a row. | |
| R-14 | W | `product.purl` and `product.cpe` are syntactically valid. | |
| R-15 | W | `core.disclosed` <= `meta.updated`. | |
| R-16 | E | Every entry of a `sources` list is the `id` of an entry of `threat_intel.sources`. | |
| R-17 | E | `threat_intel.sources[].id` values are unique. | |
| R-18 | E | `exploitation.first_seen`, `timeline[].date`, `signals.kev.date_added` and the `first_seen` / `last_seen` of entities and IOCs are <= `threat_intel.updated`; an IOC `first_seen` is <= its `last_seen`. | |
| R-19 | E | `signals.kev.date_added` only with `kev.listed: true`; `epss.score` and `epss.percentile` together; no `exploitation.in_the_wild: false` with `kev.listed: true`. | |
| R-20 | W | `targeting.regions` are assigned ISO 3166-1 alpha-2 codes. | the ISO list |
| R-21 | E / W | `threat_intel.priority` equals the recomputed public priority, for a known method. Error when `core` is in the record, warning (stale) when it is inherited. | the parent, if inherited |
| R-22 | W | A stored score names a method the validator does not know: not checked. | |
| R-23 | E | `posture.impact.chained_with` holds neither `meta.id` nor a CVE of `core.identifiers`. | |
| R-24 | E | `decision.review_on` > `decision.decided_on`. | |
| R-25 | E | `remediation.opened_on` <= `resolved_on` <= `verified_on`, for those that are written. | |
| R-26 | W | `remediation.due` is past while `remediation.status` is `open`, `in_progress` or `reopened`. | today's date |
| R-27 | W | `decision.review_on` is past. | today's date |
| R-28 | E | `context.assets[].ref` values are unique. | |
| R-29 | E | The dates of `communication[]` and `notes[]`, `detected_on`, `decision.decided_on`, `assets[].fixed_on` and the dates of `remediation` other than `due` are <= `context.updated`. | |
| R-30 | E / W | `context.score` equals the recomputed organizational risk, for a known method. Error when every input is in the record, warning (stale) when one is inherited. | the parent, if inherited |
| R-31 | W | `meta.based_on` is not resolved: the rules that need the parent were not checked. | |
| R-32 | E | The parent of a public record is a public record. | |
| R-33 | E | `posture.exposure.reachability: not_deployed`, `posture.exposure.prevalence: none`, and `posture.status` being `not_affected` with `component_not_present` imply one another: when one holds, none of the other fields written in the record contradicts it. | |
| R-34 | W | `posture.status.state` is `fixed` while `context.remediation.status` is `open`, `in_progress` or `reopened`. | |
| R-35 | W | `posture.status.state` is `not_affected` while an asset has `state: affected`. | |
| R-36 | W | `context.decision.action` is `fix` and there is no `context.remediation`. | |
| R-37 | E | When `<id>.yml.asc` is given, it verifies against the registry key of the `CODE`, see [Signatures](#signatures). | `authorities.yml`, the signature |

[`tests/rules/`](./tests/rules/) holds one record per rule it covers: valid against the schema, breaking that one rule.
