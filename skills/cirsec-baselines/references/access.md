# Accessing CIRSEC Baselines data

## MCP server

`https://baselines.cirsec.org/mcp`, Streamable HTTP, read-only, no auth. Server card: `https://baselines.cirsec.org/mcp/server-card`.

| Tool | Use | Main args |
| :- | :- | :- |
| `list_standards` | Every standard: id, code, profiles, control count, versions, default version | none |
| `get_standard` | One standard: applicability, profiles + extends, domains, facts, parameters, counts | `standard`, `version` |
| `search_controls` | Words + filters, paginated | `query`, `standard`, `version`, `profile`, `domain`, `severity` |
| `get_control` | Full control | `id`, `version` |
| `find_by_framework` | Controls mapped to a framework item | `framework`, `ref`, `standard`, `version` |
| `get_audit_and_fix` | Manual audit, checks, facts, parameters, remediation, effects, rollback, scripts | `id`, `version`, `engine` |
| `validate_tailoring` | Check a tailoring file against schema + standard | `tailoring` (YAML/JSON text or object) |
| `validate_scan_result` | Check a scan result, get failed controls by severity | `result` |
| `diff_releases` | Added / removed / changed controls between versions | `standard`, `from`, `to` |

`version`: `latest` (default: newest final release, else newest pre-release, else `main`), `main`, or `1.2.0`.

Framework keys for `find_by_framework`: `nist-800-53r5`, `cisa-scuba-m365`, `anssi-linux`, `mitre-attack`, `cwe` (restrictive-license frameworks such as CIS are not served).

## HTTP endpoints

Send a real `User-Agent`: some generic client UAs (e.g. Python-urllib default) get a 403.

| What | URL |
| :- | :- |
| Index of standards + every current control (main) | `https://baselines.cirsec.org/b/index.json` |
| One standard (default version) | `https://baselines.cirsec.org/b/<standard>.json` |
| One standard at a release | `https://baselines.cirsec.org/b/<standard>/v<version>.json` |
| One control (page / JSON / YAML) | `https://baselines.cirsec.org/b/<standard>/<ID>` + `.json` / `.yml` |
| One control at a release | `https://baselines.cirsec.org/b/<standard>/v<version>/<ID>.json` |
| Everything as text for LLMs | `https://baselines.cirsec.org/llms.txt`, `https://baselines.cirsec.org/llms-full.txt` (large) |
| Schemas | `https://baselines.cirsec.org/schema/<name>.schema.json` (control, standard, tailoring, result, baselines, category, control-i18n) |
| Release archives | `https://github.com/cirsec/baselines/releases` (tag `<standard>/v<version>`, `.zip` + `.sha256`) |

## Release archive content

`cirsec-baselines-<standard>-<version>.zip`:

- controls (`active` + `deprecated` only), translations, script files, metadata, schemas, licenses
- `bundle.json`: everything in one JSON, with `resolved_parameters` per profile
- `index.json`: lightweight list
- `oscal/`: OSCAL 1.1.2 catalog + one profile per profile
- `generated/<profile>/`: `audit.sh`, `remediate.sh`, `controls/<ID>.sh`, `ansible/`
