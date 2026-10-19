#!/usr/bin/env python3
"""Validate every skills/<name>/SKILL.md against the Agent Skills conventions."""
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
NAME_RE = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$")
errors = []


def err(where, msg):
    errors.append(f"{where}: {msg}")


def frontmatter(path):
    text = path.read_text(encoding="utf-8")
    m = re.match(r"^---\n(.*?)\n---\n", text, re.S)
    if not m:
        return None, text
    fields = {}
    for line in m.group(1).splitlines():
        if ":" in line and not line.startswith((" ", "\t", "#")):
            k, v = line.split(":", 1)
            fields[k.strip()] = v.strip().strip('"').strip("'")
    return fields, text[m.end():]


skills_dir = ROOT / "skills"
skill_dirs = sorted(p for p in skills_dir.iterdir() if p.is_dir()) if skills_dir.exists() else []
for d in skill_dirs:
    sk = d / "SKILL.md"
    where = f"skills/{d.name}"
    if not sk.exists():
        err(where, "missing SKILL.md")
        continue
    fm, body = frontmatter(sk)
    if fm is None:
        err(where, "missing YAML frontmatter")
        continue
    name, desc = fm.get("name", ""), fm.get("description", "")
    if not NAME_RE.match(name) or len(name) > 64:
        err(where, f"invalid name '{name}' (kebab-case, max 64)")
    if name != d.name:
        err(where, f"name '{name}' must match folder name '{d.name}'")
    if not desc:
        err(where, "missing description")
    elif len(desc) > 1024:
        err(where, f"description too long ({len(desc)} > 1024)")
    if "<" in desc or ">" in desc:
        err(where, "description must not contain angle brackets")
    if len(body.strip()) == 0:
        err(where, "empty body")
    if len(body.splitlines()) > 500:
        print(f"warn {where}: body over 500 lines, consider moving detail to references/")

for f in (".claude-plugin/marketplace.json", ".claude-plugin/plugin.json"):
    try:
        json.loads((ROOT / f).read_text(encoding="utf-8"))
    except Exception as e:  # noqa: BLE001
        err(f, f"invalid JSON: {e}")

if errors:
    print("\n".join(f"error {e}" for e in errors))
    sys.exit(1)
print(f"ok: {len(skill_dirs)} skill(s) valid")
