# Security assessment with CIRSEC Baselines

How to use the baselines to test a system's configuration and give recommendations. Read-only unless the user explicitly asks for fixes.

## 0. Before anything

- Scope: which target(s), which standard, who owns them. Only assess systems the user is authorized to assess.
- Standard support: check `applies_to` (`get_standard`). Debian 12 and 13 are supported; on another distro (Ubuntu, RHEL...) many checks still give useful signal, but say the results are out of scope of the standard and treat them as indicative.
- Profile: ask for the role if unknown. Debian: `core` (every system), `server`, `server-hardened`, `desktop`, `desktop-hardened`. Dependencies: `baseline`, `hardened`. Hardened profiles extend the base one and use stricter parameter defaults.
- Version: use the latest release unless the user pins one. Write it in the report.

## 1. Collect evidence

### Option A: generated audit (Debian, best)

```sh
python3 scripts/baselines.py release debian            # prints the zip + sha256 URLs
curl -LO <zip>; curl -LO <zip>.sha256; sha256sum -c <zip>.sha256
unzip cirsec-baselines-debian-<v>.zip
cd cirsec-baselines-debian-<v>/generated/<profile>
sudo sh ./audit.sh > result.json                       # JSON on stdout, readable report on stderr
```

- Read-only. Needs **root**: without it, permission-based checks error or fail falsely (e.g. files seen as `nobody:nogroup` in a sandbox).
- Exit 1 if anything fails. Product version comes from `/etc/os-release` or `CB_PRODUCT_VERSION`; unknown version makes version-specific checks `error`.
- Per control: `controls/<ID>.sh check` (exit 0 pass, 1 fail, 2 n/a, 3 error, 4 manual/review).
- With a tailoring file, regenerate first: `python tools/generate.py --standard debian --tailoring t.yml --out gen/` from a repo clone.

If the user runs it themselves, ask them to send back `result.json` (or the stderr report).

### Option B: supply chain (CB-DEP)

The `postmortem` scanner (github.com/mlab-sh/postmortem) evaluates the CB-DEP controls: `postmortem harden --json` in the project. Some controls need `--online` or are partial; the rest are manual (process questions: who vets new dependencies, release age policy...). Ask those as a short questionnaire.

### Option C: manual evidence, evaluated by you

Get the controls in scope (`search_controls` with `standard` + `profile`), then for each check read its `spec` (`get_audit_and_fix`) and gather the evidence with read-only commands. Ask the user to run them and paste the output when you have no shell on the target.

| Engine | Read-only evidence | Evaluate |
| :- | :- | :- |
| `sysctl` | `sysctl -a 2>/dev/null` | running value `operator` `value` |
| `sshd-config` | `sshd -T` (root) | lowercase key as printed by `sshd -T` |
| `package` | `dpkg-query -W -f='${Package} ${Status}\n'` | `installed` / `absent` |
| `systemd-unit` | `systemctl is-enabled <unit>; systemctl is-active <unit>` | `enabled` / `disabled` / `masked` |
| `file-perms` | `stat -c '%U:%G %a %n' <paths>` | owner, group, and `mode` is a maximum: fail if any extra bit |
| `file-content` | `grep -nE '<pattern>' <path>` | `match` / `no_match`, line by line |
| `dconf` | `gsettings get` or `dconf read <key>` (+ `/etc/dconf/db/*.d/locks`) | GVariant value, `locked` |
| `osquery` | `osqueryi --json '<query>'` | `rows` / `no_rows` |
| `shell` / `powershell` | run the check script as given | exit 0 pass, 1 fail, 2 n/a, other error; stdout = evidence |
| `windows-registry` | `reg query <hive>\<key> /v <name>` | typed value `operator` `value` |
| `graph-api` | `GET https://graph.microsoft.com/<api_version><resource>` (read scopes) | dotted `property` `operator` `value` |
| `exchange-powershell` | the read-only cmdlet with its parameters | `property` `operator` `value` |

Rules when evaluating yourself:

- Resolve parameters first (tailoring override > `profile_defaults` along the extends chain > `default`). A spec value that is exactly `{{ p }}` takes the parameter's type.
- Facts: evaluate `applicability.facts` (and `checks[].facts`) with their `detect` spec from the standard. A false fact means `not_applicable`, not `pass`.
- `audit.logic`: `all` (default) or `any`.
- `assessment: manual` → status `manual`, give the human procedure from `audit.manual`. `partial` with every check passing → `review`.
- No evidence → `error`, never `pass`.

## 2. Produce and check the result

Write a `cirsec-baselines-result` JSON (schema `https://baselines.cirsec.org/schema/result.schema.json`) when the user wants a machine-readable output:

```json
{
  "format": "cirsec-baselines-result",
  "standard": "debian", "version": "0.1.1", "profile": "server",
  "target": { "name": "web-01", "product_version": "12", "facts": { "openssh-server": true } },
  "scanner": { "name": "claude-manual-review", "version": "1" },
  "started": "2026-10-19T10:00:00Z",
  "results": [
    { "control": "CB-DEB-NET-015", "status": "fail",
      "checks": [ { "id": "macs", "status": "fail",
        "evidence": { "observed": "umac-64-etm@openssh.com,hmac-sha1,...", "expected": "match ^(hmac-sha2-(256|512)...", "source": "sshd -T" } } ] }
  ]
}
```

Then `validate_scan_result` (MCP) and/or `python3 scripts/baselines.py summarize result.json`.

## 3. Report

Structure:

1. **Scope**: target, standard + version, profile, tailoring, how evidence was collected (root or not), date.
2. **Summary**: counts per status, pass rate on evaluated controls, top risks in one paragraph.
3. **Findings by severity** (critical → info). Per finding:
   - `CB-...` id, `finding.title`, severity
   - observed vs expected (evidence)
   - why it matters (`rationale`, short)
   - fix: `remediation.manual`, the effects (restart of which service, disruption, **lockout risk**), rollback
   - link to the control page
4. **Quick wins**: high severity, `disruption: none|low`, no lockout risk.
5. **Needs a human**: `manual` and `review` controls with their `audit.manual` procedure.
6. **Errors / not evaluated**: what could not be checked and why (not root, missing tool, unsupported version).
7. Attribution line: "Based on CIRSEC Baselines <standard> <version> (CC BY 4.0), https://baselines.cirsec.org".

Optionally map findings to frameworks the user cares about (NIST, ANSSI, ATT&CK) from each control's `mappings` / `threats`.

## 4. Fixing (only on explicit request)

- `sudo sh ./remediate.sh` first: dry run, shows what would change.
- `--apply` applies fixes whose check fails, re-checks after, backs up to `/var/backups/cirsec/<date>/`, restarts each service once at the end.
- Lockout-risk fixes (SSH, PAM, firewall) stay disabled unless opted in via tailoring `fixes:` or `CB_ENABLE_<ID>=1`. Before enabling: keep a second root session open, confirm console access.
- Prefer applying per control (`controls/<ID>.sh fix --apply`) on production, starting with quick wins, and re-run the audit afterwards.
