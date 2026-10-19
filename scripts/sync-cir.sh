#!/usr/bin/env bash
# Refresh the CIR spec files vendored in skills/cir/references from cirsec.org.
# Run when a new cir_version ships, then review the diff and update SKILL.md / cir.py.
set -euo pipefail
cd "$(dirname "$0")/../skills/cir/references"
UA="cir-skill-sync (+https://github.com/cirsec/skills)"
get() { curl -fsSL -A "$UA" -o "$2" "$1"; echo "updated $2"; }
get https://cirsec.org/spec.md spec.md
get https://cirsec.org/schema/cir.schema.json cir.schema.json
get https://raw.githubusercontent.com/cirsec/spec/main/cir.yml template.yml
get https://raw.githubusercontent.com/cirsec/spec/main/authorities.yml authorities.yml
for r in CIR-2021-00-0001 CIR-2021-GRP-0003 CIR-2026-LAB-0012; do
  get "https://cirsec.org/assets/examples/$r.yml" "examples/$r.yml"
done
get https://cirsec.org/cir/CIR-2021-1CVE-44228.yml examples/CIR-2021-1CVE-44228.yml
grep -m1 'Status' spec.md || true
