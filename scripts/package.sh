#!/usr/bin/env bash
# Zip each skill into dist/<name>.zip (for claude.ai upload / manual install)
# plus dist/cirsec-skills.zip with all of them.
set -euo pipefail
cd "$(dirname "$0")/.."
rm -rf dist && mkdir -p dist
shopt -s nullglob
for d in skills/*/; do
  name=$(basename "$d")
  (cd skills && zip -qr "../dist/${name}.zip" "$name")
  echo "packed dist/${name}.zip"
done
if compgen -G "skills/*/" > /dev/null; then
  (cd skills && zip -qr ../dist/cirsec-skills.zip . -x '.gitkeep')
  echo "packed dist/cirsec-skills.zip"
fi
