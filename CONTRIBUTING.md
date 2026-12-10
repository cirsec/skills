# Contributing

## Add a skill

1. `cp -r template skills/<skill-name>` (kebab-case, the folder name must equal the `name` field).
2. Write the `description` as a precise trigger: it is the only thing the agent sees before deciding to load the skill.
3. Keep `SKILL.md` focused and imperative. Move long reference material to `references/`, executable helpers to `scripts/`, and link them by relative path.
4. Run `python3 scripts/validate.py`.
5. Add the skill to the table in `README.md`.

## Release

1. Bump `version` in `.claude-plugin/plugin.json` (Claude Code users only receive updates when this changes).
2. Commit, then `git tag vX.Y.Z && git push --tags`.
3. CI validates, checks the tag matches the version, and attaches one zip per skill plus an all-in-one zip to the GitHub release.

## Test locally

```
claude plugin validate .
claude plugin marketplace add ./
claude plugin install cirsec-skills@cirsec
```

## Vendored specs

`skills/cir/references/` vendors the CIR spec, schema, template, authorities, examples and scoring test vectors from github.com/cirsec/spec. When a new `cir_version` ships, run `./scripts/sync-cir.sh`, review the diff, then update `skills/cir/SKILL.md` and `skills/cir/scripts/cir.py` (constants `SPEC_VERSION` and `METHOD`, and any changed rule), then run `python3 skills/cir/scripts/cir.py vectors`.

`skills/cirsec-baselines/references/examples/` vendors two templates and two annotated controls from github.com/cirsec/baselines. Refresh with `./scripts/sync-baselines.sh`. Everything else in that skill is read live (MCP server or `scripts/baselines.py`).
