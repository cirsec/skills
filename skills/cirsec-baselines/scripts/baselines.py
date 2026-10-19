#!/usr/bin/env python3
"""baselines.py - read-only client for CIRSEC Baselines (https://baselines.cirsec.org).

Fallback for agents without the MCP server (https://baselines.cirsec.org/mcp).
Standard library only.

Commands:
  standards                               standards, profiles source, versions
  search [words...] [--standard S] [--profile P] [--severity L] [--domain D] [--limit N]
                                          search the current controls index (title, finding, tags, id)
  control <ID> [--version V] [--yaml]     one control in full (JSON by default)
  release <standard> [--version V]        release archive URL (generated audit.sh / remediate.sh / Ansible inside)
  summarize <result.json> [--all]         readable report of a cirsec-baselines-result scan output

Content is CC BY 4.0, code Apache-2.0. Attribution: "CIRSEC Baselines", cite the control id and url.
"""
import argparse
import json
import signal
import sys
import urllib.error
import urllib.request

BASE = "https://baselines.cirsec.org"
UA = "cirsec-baselines-skill/1.0 (+https://github.com/cirsec/skills)"
SEV = ["critical", "high", "medium", "low", "info"]


def get(path, raw=False):
    url = path if path.startswith("http") else f"{BASE}/{path.lstrip('/')}"
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            body = r.read().decode("utf-8")
    except urllib.error.HTTPError as e:
        sys.exit(f"error: GET {url} -> HTTP {e.code}")
    except urllib.error.URLError as e:
        sys.exit(f"error: GET {url} -> {e.reason}")
    return body if raw else json.loads(body)


def standard_of(cid):
    code = cid.split("-")[1]
    for s in get("b/index.json")["standards"]:
        if s["code"] == code:
            return s["id"]
    sys.exit(f"error: no standard with code {code}")


def cmd_standards(a):
    idx = get("b/index.json")
    for s in idx["standards"]:
        rel = ", ".join(r["version"] + (" (pre)" if r.get("prerelease") else "") for r in s.get("releases", [])) or "none (main only)"
        print(f"{s['id']:<14} {s['code']:<6} {s['status']:<8} {s['controls']:>4} controls  default {s.get('default_version')}  releases: {rel}")
        print(f"{'':<14} {s['title']}  {s['url']}")
    print("\nProfiles differ per standard: read them with get_standard (MCP) or the standard JSON:", f"{BASE}/b/<id>.json")


def cmd_search(a):
    idx = get("b/index.json")
    words = [w.lower() for w in a.words]
    hits = []
    for c in idx["controls"]:
        if a.standard and c.get("standard") != a.standard:
            continue
        if a.profile and a.profile not in c.get("profiles", []):
            continue
        if a.severity and c.get("severity") != a.severity:
            continue
        if a.domain and c["id"].split("-")[2] != a.domain.upper():
            continue
        hay = " ".join([c["id"], c.get("title", ""), c.get("finding", ""), " ".join(c.get("tags", []))]).lower()
        if all(w in hay for w in words):
            hits.append(c)
    hits.sort(key=lambda c: (SEV.index(c.get("severity", "info")) if c.get("severity") in SEV else 9, c["id"]))
    for c in hits[: a.limit]:
        print(f"{c['id']:<18} {c.get('severity', ''):<8} {c.get('status', ''):<7} {c['title']}\n{'':<18} {c['url']}")
    print(f"\n{len(hits)} match(es)" + (f", showing {a.limit}" if len(hits) > a.limit else ""))
    print("Note: index.json is the current state of main (drafts included). Use 'control --version' for a release.")


def cmd_control(a):
    std = standard_of(a.id)
    prefix = f"b/{std}/" + (f"v{a.version.lstrip('v')}/" if a.version else "")
    if a.yaml:
        print(get(prefix + f"{a.id}.yml", raw=True))
    else:
        print(json.dumps(get(prefix + f"{a.id}.json"), indent=2, ensure_ascii=False))


def cmd_release(a):
    rels = get(f"https://api.github.com/repos/cirsec/baselines/releases")
    tags = [r for r in rels if r["tag_name"].startswith(f"{a.standard}/v")]
    if a.version:
        tags = [r for r in tags if r["tag_name"] == f"{a.standard}/v{a.version.lstrip('v')}"]
    if not tags:
        sys.exit(f"error: no release for {a.standard}" + (f" {a.version}" if a.version else ""))
    r = tags[0]
    print(f"{r['tag_name']}{' (prerelease)' if r['prerelease'] else ''}  {r['html_url']}")
    for asset in r["assets"]:
        print("  ", asset["browser_download_url"])
    v = r["tag_name"].split("/v", 1)[1]
    print(f"\nInside: cirsec-baselines-{a.standard}-{v}/generated/<profile>/audit.sh | remediate.sh | ansible/")
    print("Verify the .sha256 before running anything.")


def cmd_summarize(a):
    with open(a.file, encoding="utf-8") as f:
        res = json.load(f)
    if res.get("format") != "cirsec-baselines-result":
        sys.exit("error: not a cirsec-baselines-result file")
    meta = {}
    try:
        meta = {c["id"]: c for c in get("b/index.json")["controls"]}
    except SystemExit:
        print("warning: index unreachable, report without titles", file=sys.stderr)
    counts = {}
    for r in res["results"]:
        counts[r["status"]] = counts.get(r["status"], 0) + 1
    t = res.get("target", {})
    print(f"Target {t.get('name')} (product {t.get('product_version', '?')}), standard {res['standard']} {res['version']}, profile {res['profile']}")
    print("Scanner", res["scanner"]["name"], res["scanner"]["version"], "started", res["started"])
    print("Counts:", ", ".join(f"{k} {v}" for k, v in sorted(counts.items())))
    evaluated = counts.get("pass", 0) + counts.get("fail", 0)
    if evaluated:
        print(f"Pass rate on evaluated controls: {100 * counts.get('pass', 0) / evaluated:.0f}%")

    def sev(r):
        s = meta.get(r["control"], {}).get("severity")
        return SEV.index(s) if s in SEV else 9

    for status in (["fail", "error", "review", "manual"] if not a.all else ["fail", "error", "review", "manual", "pass", "not_applicable", "excluded"]):
        rows = sorted([r for r in res["results"] if r["status"] == status], key=lambda r: (sev(r), r["control"]))
        if not rows:
            continue
        print(f"\n## {status} ({len(rows)})")
        for r in rows:
            m = meta.get(r["control"], {})
            print(f"- {r['control']} [{m.get('severity', '?')}] {m.get('finding') or m.get('title') or ''}")
            for c in r.get("checks") or []:
                if c["status"] != "pass":
                    ev = c.get("evidence") or {}
                    line = f"    {c['id']}: {c['status']}"
                    if ev:
                        obs = json.dumps(ev.get("observed"), ensure_ascii=False)
                        obs = obs if len(obs) <= 200 else obs[:200] + "...(truncated)"
                        line += f"  observed={obs} expected={json.dumps(ev.get('expected'), ensure_ascii=False)}"
                    print(line)
            if m.get("url"):
                print(f"    {m['url']}")


def main():
    if hasattr(signal, "SIGPIPE"):
        signal.signal(signal.SIGPIPE, signal.SIG_DFL)
    ap = argparse.ArgumentParser(description="CIRSEC Baselines read-only client")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("standards")
    p = sub.add_parser("search")
    p.add_argument("words", nargs="*")
    p.add_argument("--standard"); p.add_argument("--profile"); p.add_argument("--severity", choices=SEV)
    p.add_argument("--domain"); p.add_argument("--limit", type=int, default=30)
    p = sub.add_parser("control"); p.add_argument("id"); p.add_argument("--version"); p.add_argument("--yaml", action="store_true")
    p = sub.add_parser("release"); p.add_argument("standard"); p.add_argument("--version")
    p = sub.add_parser("summarize"); p.add_argument("file"); p.add_argument("--all", action="store_true")
    a = ap.parse_args()
    {"standards": cmd_standards, "search": cmd_search, "control": cmd_control,
     "release": cmd_release, "summarize": cmd_summarize}[a.cmd](a)


if __name__ == "__main__":
    main()
