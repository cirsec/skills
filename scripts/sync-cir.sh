#!/usr/bin/env bash
# Refresh the CIR spec files vendored in skills/cir/references from github.com/cirsec/spec (main).
# Run when a new cir_version ships, then review the diff and update SKILL.md / cir.py.
set -euo pipefail
cd "$(dirname "$0")/../skills/cir/references"
UA="cir-skill-sync (+https://github.com/cirsec/skills)"
RAW=https://raw.githubusercontent.com/cirsec/spec/main
get() { curl -fsSL -A "$UA" -o "$2" "$1"; echo "updated $2"; }
get "$RAW/SPEC.md" spec.md
get "$RAW/cir.schema.json" cir.schema.json
get "$RAW/cir.yml" template.yml
get "$RAW/authorities.yml" authorities.yml
get "$RAW/tests/scoring-vectors.json" scoring-vectors.json
for r in CIR-2021-00-0001 CIR-2021-1CVE-44228 CIR-2021-GRP-0003 CIR-2026-LAB-0012; do
  get "$RAW/examples/$r.yml" "examples/$r.yml"
done
grep -m1 'Version' spec.md || true
