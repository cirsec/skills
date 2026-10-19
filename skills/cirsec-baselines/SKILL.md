---
name: cirsec-baselines
description: Use for anything involving CIRSEC Baselines (baselines.cirsec.org, github.com/cirsec/baselines), the open CC BY hardening standard. Triggers on hardening or secure configuration questions (Debian, Linux servers, SSH, Microsoft 365, package dependencies), on CB-XXX-DOMAIN-NNN control ids, on security config audits or compliance gap analysis of a system, on mapping controls to NIST 800-53, ANSSI, CISA SCuBA, ATT&CK or CWE, on tailoring files or scan results, and on writing controls or building scanners compatible with the format.
---

# CIRSEC Baselines

Open, free, versioned security configuration baselines (CIS-like, written clean-room from primary sources). Control text is CC BY 4.0, code and generated scripts Apache-2.0. Site: https://baselines.cirsec.org. Repo: https://github.com/cirsec/baselines.

## Mental model

```
category (os, cloud, supply-chain)
└── standard (debian, m365, dependencies)   code DEB, SemVer, release tag debian/v0.1.1
    ├── profiles  core -> server -> server-hardened, desktop -> desktop-hardened  (extends chains)
    ├── facts     machine-detectable conditions (openssh-server installed, desktop-gnome...)
    └── controls  CB-<CODE>-<DOMAIN>-<NNN>, one file each, never renumbered or reused
        ├── title (the rule) / finding.title (what a report shows on failure)
        ├── risk.severity, assessment automated | partial | manual
        ├── applicability (versions, facts, human-only requires)
        ├── parameters {{ name }} with per-profile defaults, overridable by tailoring
        ├── audit.manual + audit.checks[] (declarative engines: sysctl, sshd-config, package, ...)
        ├── remediation.manual + effects (restart, disruption, lockout_risk) + scripts (from_check)
        └── references, mappings (NIST, ANSSI, CISA, CIS ids only), threats (ATT&CK, CWE)
```

Profiles and severities differ per standard: always read them (`list_standards` / `get_standard`) instead of assuming "level 1 / level 2".

## Where to get the data, in this order

1. **MCP server** `https://baselines.cirsec.org/mcp` (read-only, no key). If its tools are connected, use them: `list_standards`, `get_standard`, `search_controls`, `get_control`, `find_by_framework`, `get_audit_and_fix`, `validate_tailoring`, `validate_scan_result`, `diff_releases`. If not connected and the user wants to use it, tell them to add it as a remote MCP connector with that URL.
2. **`scripts/baselines.py`** (stdlib, same data over HTTPS): `standards`, `search`, `control`, `release`, `summarize`.
3. **HTTP** directly: `references/access.md` lists the JSON/YAML endpoints.

Never answer from memory with control ids, values or mappings: the content moves (standards are still pre-release). Versions default to the latest release, else `main` where controls may be drafts; say which one you used.

## Tasks

### "How do I harden X / what should I configure"

`list_standards` → `search_controls` (words, `standard`, `profile`, `severity`) → `get_control` for the ones that matter. Answer with the desired state, why, the impact, how to check, how to fix, and **always** cite `CB-...` id + URL + "CIRSEC Baselines, CC BY 4.0". If no standard covers the product, say so plainly; don't stretch a Debian control onto another OS without flagging it.

### Security assessment of a system (audit, pentest support, compliance check)

Read `references/assessment.md` first. Short version:

1. Confirm scope and that the user is authorized on the target. Default is **read-only**.
2. Pick standard, version and profile (ask for the role: server, desktop, hardened or not).
3. Get evidence, best option first:
   - Debian 12/13 host: the release's generated `audit.sh` for the profile (`baselines.py release debian`), run as root, gives a `cirsec-baselines-result` JSON.
   - Supply chain of a project: the `postmortem` scanner (`postmortem harden --json`) evaluates the CB-DEP controls.
   - Otherwise: collect the read-only evidence listed per engine in `assessment.md` (sshd -T, sysctl, package lists, file modes, config files the user gives you) and evaluate each check `spec` yourself.
4. Validate the result (`validate_scan_result`) and summarize (`baselines.py summarize result.json`).
5. Report findings by severity: `finding.title`, observed vs expected evidence, the control link, the fix with its **effects**, and quick wins first. Flag `lockout_risk` fixes explicitly.
6. Never run `remediate.sh --apply` or change the target without an explicit go. Dry run first, keep an admin session open for SSH/auth fixes.

### Gap analysis against a framework

`find_by_framework` with `nist-800-53r5`, `anssi-linux`, `cisa-scuba-m365`, `mitre-attack`, `cwe` (e.g. `AC-2`, `R71`, `T1562`). Present the `relation` honestly (equivalent / stricter / looser / partial / related). CIS and ISO are `id-only`: only their ids may appear, never their text, and the MCP does not serve them.

### Tailoring (adapt a baseline without forking)

Start from `references/examples/tailoring-template.yml`: profile, parameter overrides within bounds, exclusions with `reason` (and `until` review date), extra `include`s, opt-in `fixes` for lockout-risk controls. Check it with `validate_tailoring` or `python tools/tailor.py`. Then `python tools/generate.py --standard <id> --tailoring <file> --out gen/` regenerates audit/remediation scripts and the Ansible role with those overrides.

### What changed between releases

`diff_releases` (standard, from, to). Major bump = deprecations, profile or stricter-default changes; read those first.

### Writing or reviewing a control (contributing)

Read `references/format.md` and the two annotated examples in `references/examples/`. Non-negotiables: clean room (primary sources only, never a proprietary benchmark open while writing), `references` with `accessed` dates, prefer declarative engines and `from_check` fixes, parameters via `{{ name }}` in text/specs but `CB_<NAME>` env vars in code, `effects` whenever there are scripts, idempotent fixes, `verified` on every version before `active`, `git commit -s` (DCO). Run `python tools/validate.py --strict` and `pytest -q tools/tests`.

### Building a compatible scanner or tool

Read `references/format.md` (engines semantics, facts, parameter resolution, result contract, exit codes). Emit `cirsec-baselines-result` JSON per `audit.checks[].id` with `evidence`, name the standard version, profile and resolved parameters, and use `x-<tool>` fields for anything custom.

## Rules

- Cite every control you rely on: id, URL, "CIRSEC Baselines", CC BY 4.0.
- Read-only by default. Fixes only with explicit consent, after showing `effects` and `rollback`.
- Results from a non-root run or an unsupported OS/version are partial: say it, don't report them as failures of the target.
- Never paste CIS or ISO text. Ids only.
- Don't invent controls, ids, parameter values or mappings. Fetch them.
