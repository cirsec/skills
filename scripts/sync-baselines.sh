#!/usr/bin/env bash
# Refresh the CIRSEC Baselines examples vendored in skills/cirsec-baselines/references/examples.
# The skill reads live data through the MCP server or baselines.py; only templates and two
# annotated controls are vendored. Review the diff after running.
set -euo pipefail
cd "$(dirname "$0")/../skills/cirsec-baselines/references/examples"
RAW=https://raw.githubusercontent.com/cirsec/baselines/main
HDR='# Vendored from github.com/cirsec/baselines (CC BY 4.0). Schema: https://baselines.cirsec.org/schema/control.schema.json'
get() { curl -fsSL -A "cirsec-skills-sync" "$1"; }
get $RAW/templates/control.yml > control-template.yml
get $RAW/templates/tailoring.yml > tailoring-template.yml
{ echo "$HDR"; get $RAW/categories/os/debian/controls/CB-DEB-NET-015.yml | sed 1d; } > CB-DEB-NET-015.yml
{ echo "$HDR"; get $RAW/categories/demo/buffet/controls/CB-BUF-HYG-001.yml | sed 1d; } > CB-BUF-HYG-001-demo.yml
echo "updated $(pwd)"
