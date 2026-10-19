#!/usr/bin/env python3
"""cir.py - reference helper for CIR (Cyber Issue Record) v0.5 records.

Commands:
  id <ID>                         classify a CIR id (authority / mirror / internal)
  cve2cir <CVE-ID> | cir2cve <ID> map between a CVE id and its 1CVE mirror id
  validate <file> [--parents DIR] [--fetch]
                                  schema + semantic rules + stored score check
  score <file> [--parents DIR] [--fetch] [--json]
                                  compute cir-risk/0.1 with a per-input breakdown
  resolve <file> [--parents DIR] [--fetch]
                                  print the record with inherited layers merged in
  export <file> --audience TLP    drop every layer the audience may not receive

Parents (meta.based_on) are looked up as DIR/<id>.yml, then, with --fetch,
1CVE mirrors are downloaded from https://cirsec.org/cir/<id>.yml.

Deps: PyYAML (required), jsonschema (optional, for schema validation),
cvss (optional, to check CVSS 4.0 scores). pip install pyyaml jsonschema cvss
"""
import argparse
import datetime as dt
import json
import math
import re
import sys
import urllib.request
from pathlib import Path

try:
    import yaml
except ImportError:
    sys.exit("PyYAML is required: pip install pyyaml")

HERE = Path(__file__).resolve().parent
REFS = HERE.parent / "references"
METHOD = "cir-risk/0.1"
SPEC_VERSION = "0.5"

TLP_ORDER = ["CLEAR", "GREEN", "AMBER", "AMBER+STRICT", "RED"]
LAYERS = ["core", "threat_intel", "posture", "context"]
MIRROR_CODES = {"1CVE"}

RE_AUTHORITY = re.compile(r"^CIR-(\d{4})-(0[A-Z0-9]{0,7})-(\d{4,})$")
RE_MIRROR = re.compile(r"^CIR-(\d{4})-(1[A-Z0-9]{1,7})-(\d{4,})$")
RE_INTERNAL = re.compile(r"^CIR-(\d{4})-([A-Z2-9][A-Z0-9]{1,7})-(\d{4,})$")
RE_CVE = re.compile(r"^CVE-(\d{4})-(\d{4,})$")
RE_GHSA = re.compile(r"^GHSA(-[23456789cfghjmpqrvwx]{4}){3}$")


# ---------------------------------------------------------------- helpers

def tlp_rank(t):
    return TLP_ORDER.index(t) if t in TLP_ORDER else None


def normalize(o):
    """YAML dates -> ISO strings, so the record matches the JSON Schema."""
    if isinstance(o, dict):
        return {k: normalize(v) for k, v in o.items()}
    if isinstance(o, list):
        return [normalize(v) for v in o]
    if isinstance(o, (dt.date, dt.datetime)):
        return o.isoformat()[:10]
    return o


RE_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def denormalize(o):
    """ISO strings -> dates, so dumped YAML keeps unquoted dates."""
    if isinstance(o, dict):
        return {k: denormalize(v) for k, v in o.items()}
    if isinstance(o, list):
        return [denormalize(v) for v in o]
    if isinstance(o, str) and RE_DATE.match(o):
        try:
            return dt.date.fromisoformat(o)
        except ValueError:
            return o
    return o


def dump(rec):
    yaml.safe_dump(denormalize(rec), sys.stdout, sort_keys=False, allow_unicode=True, width=100)


def load(path):
    with open(path, encoding="utf-8") as f:
        return normalize(yaml.safe_load(f))


def classify(cid):
    for kind, rx in (("authority", RE_AUTHORITY), ("mirror", RE_MIRROR), ("internal", RE_INTERNAL)):
        m = rx.match(cid or "")
        if m:
            return {"id": cid, "kind": kind, "public": kind != "internal",
                    "year": int(m.group(1)), "code": m.group(2), "number": m.group(3)}
    return {"id": cid, "kind": "invalid", "public": None}


def authorities():
    p = REFS / "authorities.yml"
    if not p.exists():
        return None
    data = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    return {str(a["code"]) for a in data.get("authorities", [])}


def cve_to_cir(cve):
    m = RE_CVE.match(cve)
    if not m:
        raise ValueError(f"not a CVE id: {cve}")
    return f"CIR-{m.group(1)}-1CVE-{m.group(2)}"


def cir_to_cve(cid):
    c = classify(cid)
    if c["kind"] != "mirror" or c["code"] != "1CVE":
        raise ValueError(f"not a 1CVE mirror id: {cid}")
    return f"CVE-{c['year']}-{c['number']}"


def find_parent(pid, parents_dir, fetch):
    if parents_dir:
        for ext in (".yml", ".yaml"):
            p = Path(parents_dir) / f"{pid}{ext}"
            if p.exists():
                return load(p)
    if fetch and classify(pid)["kind"] == "mirror":
        url = f"https://cirsec.org/cir/{pid}.yml"
        req = urllib.request.Request(url, headers={"User-Agent": "cir-skill/0.5 (+https://github.com/cirsec/skills)"})
        try:
            with urllib.request.urlopen(req, timeout=20) as r:
                return normalize(yaml.safe_load(r.read().decode("utf-8")))
        except Exception as e:  # noqa: BLE001
            print(f"warning: cannot fetch {url}: {e}", file=sys.stderr)
    return None


def resolve(rec, parents_dir=None, fetch=False, _seen=None):
    """Return a copy of rec with core / threat_intel inherited from based_on."""
    _seen = _seen or set()
    out = dict(rec)
    pid = (rec.get("meta") or {}).get("based_on")
    if not pid or pid in _seen:
        return out, None
    _seen.add(pid)
    parent = find_parent(pid, parents_dir, fetch)
    if parent is None:
        return out, f"parent {pid} not found (use --parents DIR or --fetch)"
    parent, err = resolve(parent, parents_dir, fetch, _seen)
    for layer in ("core", "threat_intel"):
        if layer not in out and layer in parent:
            out[layer] = parent[layer]
    return out, err


# ---------------------------------------------------------------- CVSS 3.1

W31 = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "C": {"H": 0.56, "L": 0.22, "N": 0}, "I": {"H": 0.56, "L": 0.22, "N": 0},
    "A": {"H": 0.56, "L": 0.22, "N": 0},
}


def roundup(x):
    i = int(round(x * 100000))
    return i / 100000.0 if i % 10000 == 0 else (math.floor(i / 10000) + 1) / 10.0


def cvss31_base(vector):
    parts = dict(p.split(":", 1) for p in vector.split("/")[1:])
    s = parts["S"]
    pr = {"N": 0.85, "L": 0.62 if s == "U" else 0.68, "H": 0.27 if s == "U" else 0.5}[parts["PR"]]
    iss = 1 - (1 - W31["C"][parts["C"]]) * (1 - W31["I"][parts["I"]]) * (1 - W31["A"][parts["A"]])
    impact = 6.42 * iss if s == "U" else 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    expl = 8.22 * W31["AV"][parts["AV"]] * W31["AC"][parts["AC"]] * pr * W31["UI"][parts["UI"]]
    if impact <= 0:
        return 0.0
    if s == "U":
        return roundup(min(impact + expl, 10))
    return roundup(min(1.08 * (impact + expl), 10))


def cvss_base(sev):
    """Return (score, None) or (None, reason) when it cannot be computed."""
    vec = sev.get("vector", "")
    try:
        if sev.get("type") == "cvss_v3.1":
            if not vec.startswith("CVSS:3.1/"):
                return None, "vector does not start with CVSS:3.1/"
            return cvss31_base(vec), None
        if sev.get("type") == "cvss_v4.0":
            if not vec.startswith("CVSS:4.0/"):
                return None, "vector does not start with CVSS:4.0/"
            try:
                from cvss import CVSS4  # type: ignore
            except ImportError:
                return None, "install the 'cvss' package to check CVSS 4.0 scores"
            return float(CVSS4(vec).base_score), None
    except Exception as e:  # noqa: BLE001
        return None, f"cannot parse vector: {e}"
    return None, f"unknown severity type {sev.get('type')}"


# ---------------------------------------------------------------- scoring

def level_priority(points):
    return "critical" if points >= 5 else "high" if points == 4 else "medium" if points >= 2 else "low"


def level_org(points):
    return "critical" if points >= 10 else "high" if points >= 7 else "medium" if points >= 4 else "low"


LEVELS = ["none", "low", "medium", "high", "critical"]


def score(rec):
    """Compute cir-risk/0.1 on a resolved record. Returns a dict with breakdown."""
    core, ti = rec.get("core"), rec.get("threat_intel")
    posture, ctx = rec.get("posture"), rec.get("context")
    why = {}

    # Severity: source issuer > vendor > nvd, then cvss_v4.0 > cvss_v3.1
    sevs = (core or {}).get("severity") or []
    if sevs:
        src_rank = {"issuer": 0, "vendor": 1, "nvd": 2}
        ver_rank = {"cvss_v4.0": 0, "cvss_v3.1": 1}
        best = sorted(sevs, key=lambda s: (src_rank.get(s.get("source"), 9), ver_rank.get(s.get("type"), 9)))[0]
        sc = float(best["score"])
        sev = 3 if sc >= 9 else 2 if sc >= 7 else 1 if sc >= 4 else 0
        why["severity"] = f"{best.get('type')} {sc} from {best.get('source')}"
    else:
        sev = 3
        why["severity"] = "no severity: worst case"

    # Exploitation
    if ti is None:
        exp, why["exploitation"] = 2, "no threat_intel: treated as public"
    else:
        e = ti.get("exploitation") or {}
        kev = ((ti.get("signals") or {}).get("kev") or {}).get("listed") is True
        if e.get("in_the_wild") is True or e.get("in_the_wild") == "true" or kev:
            exp, why["exploitation"] = 3, "active (in the wild or KEV)"
        elif e.get("maturity") in ("poc", "functional", "weaponized"):
            exp, why["exploitation"] = 2, f"public ({e.get('maturity')})"
        else:
            exp, why["exploitation"] = 0, "none"

    # Exposure
    bucket = None
    if posture is None:
        expo, bucket, why["exposure"] = 3, "unknown", "no posture: worst case"
    else:
        state = (posture.get("status") or {}).get("state")
        reach = (posture.get("exposure") or {}).get("reachability")
        ctrls = posture.get("controls") or []
        blocks_full_val = any(c.get("effect") == "blocks" and c.get("coverage") == "full" and c.get("validated") is True for c in ctrls)
        blocks_any = any(c.get("effect") == "blocks" for c in ctrls)
        reduces_full_val = any(c.get("effect") == "reduces" and c.get("coverage") == "full" and c.get("validated") is True for c in ctrls)
        if state in ("not_affected", "fixed") or reach == "not_deployed":
            expo, bucket = 0, "none"
        elif reach == "isolated" or blocks_full_val:
            expo, bucket = 0, "contained"
        elif reach == "internal" or blocks_any or reduces_full_val:
            expo, bucket = 2, "controlled"
        else:
            expo, bucket = 3, "open"
        why["exposure"] = bucket

    # Impact
    if ctx is None:
        imp, why["impact"] = 3, "no context: worst case"
    else:
        vals = [a.get("criticality") for a in ctx.get("assets") or []]
        bi = ctx.get("business_impact") or {}
        vals += [bi.get("confidentiality"), bi.get("integrity"), bi.get("availability")]
        vals = [v for v in vals if v in LEVELS]
        if not vals:
            imp, why["impact"] = 3, "no criticality / CIA in context: worst case"
        else:
            top = max(vals, key=LEVELS.index)
            imp = {"critical": 3, "high": 2, "medium": 1}.get(top, 0)
            why["impact"] = f"highest value {top}"

    pp = sev + exp
    priority = {"value": round(pp / 6 * 10, 1), "level": level_priority(pp), "method": METHOD}

    op = sev + exp + expo + imp
    org = {"value": round(op / 12 * 10, 1), "level": level_org(op), "method": METHOD}
    overrides = []
    if bucket == "none":
        org = {"value": 0.0, "level": "none", "method": METHOD}
        overrides.append("exposure none -> level none, value 0")
    if ((ctx or {}).get("exploitation") or {}).get("status") == "confirmed":
        org["level"] = "critical"
        overrides.append("exploitation confirmed -> critical")
    kev = (((ti or {}).get("signals") or {}).get("kev") or {}).get("listed") is True
    if kev and bucket == "open" and LEVELS.index(org["level"]) < LEVELS.index("high"):
        org["level"] = "high"
        overrides.append("KEV + open exposure -> at least high")

    return {
        "inputs": {"severity": sev, "exploitation": exp, "exposure": expo, "impact": imp},
        "explain": why, "exposure_bucket": bucket,
        "public_priority": {**priority, "points": pp},
        "org_risk": {**org, "points": op, "overrides": overrides},
    }


# ---------------------------------------------------------------- validation

def validate(rec, resolved, parent_err):
    errors, warns = [], []
    E, W = errors.append, warns.append

    # 1. JSON Schema
    try:
        import jsonschema  # type: ignore
        if not hasattr(jsonschema, "Draft202012Validator"):
            raise ImportError("jsonschema too old (need >= 4.0 for draft 2020-12)")
        schema = json.loads((REFS / "cir.schema.json").read_text(encoding="utf-8"))
        v = jsonschema.Draft202012Validator(schema)
        for e in sorted(v.iter_errors(rec), key=lambda e: list(e.absolute_path)):
            path = "/".join(str(p) for p in e.absolute_path) or "(root)"
            E(f"schema {path}: {e.message}")
    except ImportError as e:
        W(f"schema checks skipped ({e}): pip install 'jsonschema>=4'")

    if rec.get("cir_version") != SPEC_VERSION:
        W(f"cir_version is {rec.get('cir_version')!r}, this helper implements {SPEC_VERSION!r}")

    meta = rec.get("meta") or {}
    cid = meta.get("id", "")
    c = classify(cid)

    # 2. meta
    if c["kind"] == "invalid":
        E(f"meta.id {cid!r} matches no identifier pattern")
    if c["kind"] == "authority":
        reg = authorities()
        if reg is not None and c["code"] not in reg:
            E(f"authority code {c['code']} is not in authorities.yml")
    if c["kind"] == "mirror" and c["code"] not in MIRROR_CODES:
        E(f"mirror code {c['code']} is not defined by the spec (only {sorted(MIRROR_CODES)})")
    if meta.get("created") and meta.get("updated") and meta["updated"] < meta["created"]:
        E("meta.updated is before meta.created")
    bo = meta.get("based_on")
    if bo is not None:
        if classify(bo)["kind"] == "invalid":
            E(f"meta.based_on {bo!r} is not a valid CIR id")
        if bo == cid:
            E("meta.based_on equals meta.id")
    ceiling = tlp_rank(meta.get("tlp")) if meta.get("tlp") else None
    for layer in LAYERS:
        if layer in rec:
            t = (rec[layer] or {}).get("tlp")
            if t is None:
                E(f"{layer}.tlp is missing")
            elif ceiling is not None and tlp_rank(t) is not None and tlp_rank(t) < ceiling:
                E(f"{layer}.tlp {t} is less restrictive than meta.tlp {meta['tlp']}")

    # 3. mirror rules
    if c["kind"] == "mirror":
        for layer in ("posture", "context"):
            if layer in rec:
                E(f"mirror record must not contain {layer}")
        for layer in ("core", "threat_intel"):
            if layer in rec and (rec[layer] or {}).get("tlp") != "CLEAR":
                E(f"mirror {layer}.tlp must be CLEAR")
        if c["code"] == "1CVE":
            want = cir_to_cve(cid)
            ids = [i.get("id") for i in (rec.get("core") or {}).get("identifiers") or [] if i.get("type") == "cve"]
            if want not in ids:
                E(f"1CVE mirror must list cve {want} in core.identifiers")
        for s in (rec.get("core") or {}).get("severity") or []:
            if s.get("source") == "issuer":
                E("mirror severity source must be nvd or vendor, never issuer")

    # 4. core (own layer only)
    core = rec.get("core")
    if core:
        for i in core.get("identifiers") or []:
            if i.get("type") == "cve" and not RE_CVE.match(i.get("id", "")):
                E(f"bad cve id {i.get('id')}")
            if i.get("type") == "ghsa" and not RE_GHSA.match(i.get("id", "")):
                E(f"bad ghsa id {i.get('id')}")
            if i.get("type") == "internal" and c["public"]:
                E("internal identifier in a public record")
        for n, a in enumerate(core.get("affected") or []):
            if not a.get("ranges") and not a.get("versions"):
                E(f"core.affected[{n}] needs ranges or versions")
            for r in a.get("ranges") or []:
                if not any("introduced" in ev for ev in r.get("events") or []):
                    E(f"core.affected[{n}] range has no introduced event")
                if r.get("type") == "git" and not r.get("repo"):
                    E(f"core.affected[{n}] git range needs repo")
        for n, s in enumerate(core.get("severity") or []):
            got, why = cvss_base(s)
            if got is None:
                W(f"core.severity[{n}]: score not checked ({why})")
            elif abs(got - float(s.get("score", -1))) > 0.05:
                E(f"core.severity[{n}]: score {s.get('score')} does not match vector ({got})")

    # 5. threat_intel (own layer only)
    ti = rec.get("threat_intel")
    if ti:
        ids = [s.get("id") for s in ti.get("sources") or []]
        if len(ids) != len(set(ids)):
            E("threat_intel.sources ids are not unique")
        known = set(ids)

        def refs(obj, where):
            for r in obj.get("sources") or []:
                if r not in known:
                    E(f"{where} references unknown source {r}")
        for key in ("actors", "malware", "campaigns", "iocs", "timeline"):
            for n, o in enumerate(ti.get(key) or []):
                refs(o, f"threat_intel.{key}[{n}]")
        upd = ti.get("updated")
        fs = (ti.get("exploitation") or {}).get("first_seen")
        if upd and fs and fs > upd:
            E("threat_intel.exploitation.first_seen is after threat_intel.updated")
        for n, t in enumerate(ti.get("timeline") or []):
            if upd and t.get("date") and t["date"] > upd:
                E(f"threat_intel.timeline[{n}].date is after threat_intel.updated")
        pats = {"actors": r"^G\d{4}$", "malware": r"^S\d{4}$", "campaigns": r"^C\d{4}$"}
        for key, pat in pats.items():
            for n, o in enumerate(ti.get(key) or []):
                for r in o.get("refs") or []:
                    if r.get("type") == "mitre" and not re.match(pat, r.get("id", "")):
                        E(f"threat_intel.{key}[{n}] mitre ref {r.get('id')} must match {pat}")

    # 6. posture
    po = rec.get("posture")
    if po:
        st = po.get("status") or {}
        if (st.get("state") == "not_affected") != ("justification" in st):
            E("posture.status.justification is required if and only if state is not_affected")
        for x in (po.get("impact") or {}).get("chained_with") or []:
            if classify(x)["kind"] == "invalid" and not RE_CVE.match(x):
                E(f"posture.impact.chained_with {x!r} is not a CIR or CVE id")

    # 7. context
    cx = rec.get("context")
    if cx:
        d = cx.get("decision") or {}
        if d.get("action") in ("accept", "transfer", "monitor"):
            if not d.get("review_on"):
                E(f"context.decision.review_on is required for action {d['action']}")
            elif d.get("decided_on") and d["review_on"] <= d["decided_on"]:
                E("context.decision.review_on must be after decided_on")
        ex = cx.get("exploitation") or {}
        if ex.get("status") in ("suspected", "confirmed") and not ex.get("incident_ref"):
            E("context.exploitation.incident_ref is required when suspected or confirmed")
        rm = cx.get("remediation") or {}
        if rm.get("status") == "verified" and not rm.get("verified_on"):
            E("context.remediation.verified_on is required when status is verified")

    # 8. stored scores must match the computed ones
    if parent_err:
        W(parent_err + ": inherited layers missing, score check uses worst cases")
    s = score(resolved)
    stored = ((rec.get("threat_intel") or {}).get("priority"))
    if stored and stored.get("method") == METHOD:
        pp = s["public_priority"]
        if abs(float(stored.get("value", -1)) - pp["value"]) > 0.05 or stored.get("level") != pp["level"]:
            E(f"threat_intel.priority stored {stored.get('value')} {stored.get('level')} != computed {pp['value']} {pp['level']}")
    stored = ((rec.get("context") or {}).get("score"))
    if stored and stored.get("method") == METHOD:
        og = s["org_risk"]
        if abs(float(stored.get("value", -1)) - og["value"]) > 0.05 or stored.get("level") != og["level"]:
            E(f"context.score stored {stored.get('value')} {stored.get('level')} != computed {og['value']} {og['level']}")

    return errors, warns


# ---------------------------------------------------------------- export

def export(rec, audience):
    a = tlp_rank(audience)
    if a is None:
        raise ValueError(f"unknown TLP {audience}")
    out = {k: v for k, v in rec.items() if k not in LAYERS}
    kept = []
    for layer in LAYERS:
        if layer in rec and tlp_rank((rec[layer] or {}).get("tlp")) is not None and tlp_rank(rec[layer]["tlp"]) <= a:
            out[layer] = rec[layer]
            kept.append(layer)
    if audience == "CLEAR" and "core" in out:
        core = dict(out["core"])
        core["identifiers"] = [i for i in core.get("identifiers") or [] if i.get("type") != "internal"]
        if not core["identifiers"]:
            core.pop("identifiers")
        out["core"] = core
    return out, kept


# ---------------------------------------------------------------- CLI

def main():
    ap = argparse.ArgumentParser(description="CIR v0.5 helper")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("id"); p.add_argument("id")
    p = sub.add_parser("cve2cir"); p.add_argument("cve")
    p = sub.add_parser("cir2cve"); p.add_argument("id")
    for name in ("validate", "score", "resolve"):
        p = sub.add_parser(name); p.add_argument("file")
        p.add_argument("--parents", help="directory holding parent records as <id>.yml")
        p.add_argument("--fetch", action="store_true", help="download 1CVE parents from cirsec.org")
        if name == "score":
            p.add_argument("--json", action="store_true")
    p = sub.add_parser("export"); p.add_argument("file"); p.add_argument("--audience", required=True, choices=TLP_ORDER)
    args = ap.parse_args()

    if args.cmd == "id":
        c = classify(args.id)
        if c["kind"] == "authority":
            reg = authorities()
            c["registered"] = None if reg is None else c["code"] in reg
        if c["kind"] == "mirror":
            c["defined_mirror"] = c["code"] in MIRROR_CODES
        print(json.dumps(c, indent=2)); return 0 if c["kind"] != "invalid" else 1
    if args.cmd == "cve2cir":
        print(cve_to_cir(args.cve)); return 0
    if args.cmd == "cir2cve":
        print(cir_to_cve(args.id)); return 0

    rec = load(args.file)
    if args.cmd == "export":
        mt = (rec.get("meta") or {}).get("tlp")
        if mt and tlp_rank(mt) is not None and tlp_rank(mt) > tlp_rank(args.audience):
            print(f"error: meta.tlp is {mt}, the record cannot go to a TLP:{args.audience} audience", file=sys.stderr)
            return 1
        out, kept = export(rec, args.audience)
        if not kept:
            print(f"error: no layer is shareable at TLP:{args.audience}", file=sys.stderr)
            return 1
        print(f"# exported for TLP:{args.audience}, kept: {', '.join(kept) or 'no layer'}", file=sys.stderr)
        dump(out); return 0

    resolved, perr = resolve(rec, args.parents, args.fetch)
    if args.cmd == "resolve":
        if perr:
            print(f"warning: {perr}", file=sys.stderr)
        dump(resolved); return 0
    if args.cmd == "score":
        s = score(resolved)
        if perr:
            s["warning"] = perr
        if args.json:
            print(json.dumps(s, indent=2)); return 0
        i = s["inputs"]
        if perr:
            print(f"warning: {perr}")
        for k in ("severity", "exploitation", "exposure", "impact"):
            print(f"  {k:<13} {i[k]}  ({s['explain'][k]})")
        pp, og = s["public_priority"], s["org_risk"]
        print(f"public priority  {pp['points']}/6  -> {pp['value']} {pp['level']}")
        print(f"org risk         {og['points']}/12 -> {og['value']} {og['level']}"
              + (f"  [{'; '.join(og['overrides'])}]" if og["overrides"] else ""))
        return 0
    if args.cmd == "validate":
        errors, warns = validate(rec, resolved, perr)
        for w in warns:
            print(f"warn  {w}")
        for e in errors:
            print(f"error {e}")
        print("valid" if not errors else f"invalid: {len(errors)} error(s)")
        return 0 if not errors else 1


if __name__ == "__main__":
    sys.exit(main())
