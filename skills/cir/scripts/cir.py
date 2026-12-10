#!/usr/bin/env python3
"""cir.py - reference helper for CIR (Cyber Issue Record) 1.0.0 records.

Commands:
  id <ID>                         classify a CIR id (authority / mirror / internal)
  cve2cir <CVE-ID> | cir2cve <ID> map between a CVE id and its 1CVE mirror id
  validate <file> [--parents DIR] [--fetch]
                                  schema + rules R-01 to R-37, each finding with its rule id
  score <file> [--parents DIR] [--fetch] [--json]
                                  compute cir-risk/1.0 with a per-input breakdown
  resolve <file> [--parents DIR] [--fetch]
                                  print the record with inherited layers filled in
  export <file> --audience TLP    filtered copy for an audience (rules X-01 to X-06)
  vectors [FILE]                  run the cir-risk/1.0 test vectors (references/scoring-vectors.json)

Parents (meta.based_on) are looked up as DIR/<id>.yml, then, with --fetch,
1CVE mirrors are downloaded from https://cirsec.org/cir/<id>.yml.

Deps: PyYAML (required), jsonschema>=4 (optional, for the schema),
cvss (optional, for CVSS 4.0 scores). pip install pyyaml jsonschema cvss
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
METHOD = "cir-risk/1.0"
SPEC_VERSION = "1.0.0"
MAX_LINKS = 8

TLP_ORDER = ["CLEAR", "GREEN", "AMBER", "AMBER+STRICT", "RED"]
LAYERS = ["core", "threat_intel", "posture", "context"]
MIRROR_CODES = {"1CVE"}

RE_AUTHORITY = re.compile(r"^CIR-(\d{4})-(0[A-Z0-9]{1,7})-(\d{4,})$")
RE_MIRROR = re.compile(r"^CIR-(\d{4})-(1[A-Z0-9]{1,7})-(\d{4,})$")
RE_INTERNAL = re.compile(r"^CIR-(\d{4})-([A-Z2-9][A-Z0-9]{1,7})-(\d{4,})$")
RE_CVE = re.compile(r"^CVE-(\d{4})-(\d{4,})$")

DATE_KEYS = {"created", "updated", "date", "disclosed", "first_seen", "last_seen", "date_added",
             "detected_on", "fixed_on", "decided_on", "review_on", "due", "opened_on",
             "resolved_on", "verified_on", "reopened_on"}
ISO_3166 = set("""AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN
BO BQ BR BS BT BV BW BY BZ CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO
DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY
HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP KE KG KH KI KM KN KP KR KW KY KZ LA LB
LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ NA
NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW SA
SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT
TV TW TZ UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS YE YT ZA ZM ZW""".split())


# ---------------------------------------------------------------- loading (R-01)

class Loader(yaml.SafeLoader):
    """YAML 1.2 core schema (SPEC.md#serialization): dates stay strings, only true/false
    are booleans, a duplicate key is an error."""

    def construct_mapping(self, node, deep=False):
        keys = [self.construct_object(k, deep=True) for k, _ in node.value]
        dup = sorted({str(k) for k in keys if keys.count(k) > 1})
        if dup:
            raise yaml.YAMLError(f"duplicate key {', '.join(dup)}")
        return super().construct_mapping(node, deep)


Loader.yaml_implicit_resolvers = {
    c: [r for r in rs if r[0] not in ("tag:yaml.org,2002:timestamp", "tag:yaml.org,2002:bool", "tag:yaml.org,2002:merge")]
    for c, rs in Loader.yaml_implicit_resolvers.items()}
Loader.add_implicit_resolver("tag:yaml.org,2002:bool",
                             re.compile(r"^(true|True|TRUE|false|False|FALSE)$"), list("tTfF"))


def parse(text):
    """Parse one record. Raises yaml.YAMLError on anything R-01 forbids."""
    for tok in yaml.scan(text, Loader):
        if isinstance(tok, (yaml.AnchorToken, yaml.AliasToken, yaml.TagToken)):
            raise yaml.YAMLError(f"anchors, aliases and tags are not allowed (line {tok.start_mark.line + 1})")
    doc = yaml.load(text, Loader)  # raises on a second document
    if any(k == "<<" for k in walk_keys(doc)):
        raise yaml.YAMLError("merge keys (<<) are not allowed")
    return doc


def walk_keys(o):
    if isinstance(o, dict):
        for k, v in o.items():
            yield k
            yield from walk_keys(v)
    elif isinstance(o, list):
        for v in o:
            yield from walk_keys(v)


def load(path):
    return parse(Path(path).read_text(encoding="utf-8"))


def dump(rec):
    yaml.safe_dump(rec, sys.stdout, sort_keys=False, allow_unicode=True, width=100)


# ---------------------------------------------------------------- identifiers

def tlp_rank(t):
    return TLP_ORDER.index(t) if t in TLP_ORDER else None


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
    data = parse(p.read_text(encoding="utf-8")) or {}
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


# ---------------------------------------------------------------- based_on

def find_parent(pid, parents_dir, fetch):
    if parents_dir:
        p = Path(parents_dir) / f"{pid}.yml"
        if p.exists():
            return load(p)
    if fetch and classify(pid)["kind"] == "mirror":
        url = f"https://cirsec.org/cir/{pid}.yml"
        req = urllib.request.Request(url, headers={"User-Agent": "cir-skill/1.0 (+https://github.com/cirsec/skills)"})
        try:
            with urllib.request.urlopen(req, timeout=20) as r:
                return parse(r.read().decode("utf-8"))
        except Exception as e:  # noqa: BLE001
            print(f"warning: cannot fetch {url}: {e}", file=sys.stderr)
    return None


def resolve(rec, parents_dir=None, fetch=False):
    """Fill core / threat_intel from the nearest ancestor that has them (SPEC.md#layers-common-rules).

    Returns (resolved, info): info["inherited"] lists the layers taken from a parent,
    info["unresolved"] the parent id that could not be read, info["errors"] R-07 / R-32 findings."""
    out = dict(rec)
    info = {"inherited": [], "unresolved": None, "errors": []}
    meta = rec.get("meta") or {}
    seen, child, pid = {meta.get("id")}, meta.get("id"), meta.get("based_on")
    links = 0
    while pid and any(layer not in out for layer in ("core", "threat_intel")):
        if pid in seen:
            info["errors"].append(("R-07", f"based_on chain has a cycle at {pid}"))
            break
        links += 1
        if links > MAX_LINKS:
            info["errors"].append(("R-07", f"based_on chain has more than {MAX_LINKS} links"))
            break
        seen.add(pid)
        parent = find_parent(pid, parents_dir, fetch)
        if parent is None:
            info["unresolved"] = pid
            break
        if classify(child)["public"] and not classify(pid)["public"]:
            info["errors"].append(("R-32", f"public record {child} extends internal {pid}"))
        for layer in ("core", "threat_intel"):
            if layer not in out and layer in parent:
                out[layer] = parent[layer]
                info["inherited"].append(layer)
        child, pid = pid, (parent.get("meta") or {}).get("based_on")
    return out, info


# ---------------------------------------------------------------- CVSS base scores

BASE = {
    "2.0": ["AV", "AC", "Au", "C", "I", "A"],
    "3": ["AV", "AC", "PR", "UI", "S", "C", "I", "A"],
    "4.0": ["AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA"],
}
VALUES = {
    "2.0": {"AV": "LAN", "AC": "HML", "Au": "MSN", "C": "NPC", "I": "NPC", "A": "NPC"},
    "3": {"AV": "NALP", "AC": "LH", "PR": "NLH", "UI": "NR", "S": "UC", "C": "HLN", "I": "HLN", "A": "HLN"},
    "4.0": {"AV": "NALP", "AC": "LH", "AT": "NP", "PR": "NLH", "UI": "NPA", "VC": "HLN", "VI": "HLN",
            "VA": "HLN", "SC": "HLN", "SI": "HLN", "SA": "HLN"},
}
PREFIX = {"cvss_v2.0": "", "cvss_v3.0": "CVSS:3.0/", "cvss_v3.1": "CVSS:3.1/", "cvss_v4.0": "CVSS:4.0/"}


def base_metrics(stype, vector):
    """Parse the base metrics of a vector (R-10). Other metrics are allowed and ignored."""
    prefix = PREFIX.get(stype)
    if prefix is None:
        raise ValueError(f"unknown severity type {stype}")
    if not vector.startswith(prefix) or (not prefix and vector.startswith("CVSS:")):
        raise ValueError(f"vector must start with {prefix or 'a 2.0 metric (no CVSS: prefix)'}")
    ver = {"cvss_v2.0": "2.0", "cvss_v4.0": "4.0"}.get(stype, "3")
    parts = vector[len(prefix):].split("/")
    m = {}
    for p in parts:
        k, sep, v = p.partition(":")
        if not sep or not v or k in m:
            raise ValueError(f"malformed or repeated metric {p!r}")
        m[k] = v
    for k in BASE[ver]:
        if k not in m:
            raise ValueError(f"missing base metric {k}")
        if len(m[k]) != 1 or m[k] not in VALUES[ver][k]:
            raise ValueError(f"bad value {k}:{m[k]}")
    return ver, {k: m[k] for k in BASE[ver]}


def roundup31(x):
    i = int(round(x * 100000))
    return i / 100000.0 if i % 10000 == 0 else (math.floor(i / 10000) + 1) / 10.0


def cvss3_base(m, minor):
    w = {"AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}, "AC": {"L": 0.77, "H": 0.44},
         "UI": {"N": 0.85, "R": 0.62}, "CIA": {"H": 0.56, "L": 0.22, "N": 0}}
    changed = m["S"] == "C"
    pr = {"N": 0.85, "L": 0.68 if changed else 0.62, "H": 0.5 if changed else 0.27}[m["PR"]]
    iss = 1 - (1 - w["CIA"][m["C"]]) * (1 - w["CIA"][m["I"]]) * (1 - w["CIA"][m["A"]])
    impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if changed else 6.42 * iss
    expl = 8.22 * w["AV"][m["AV"]] * w["AC"][m["AC"]] * pr * w["UI"][m["UI"]]
    if impact <= 0:
        return 0.0
    up = roundup31 if minor == "1" else (lambda x: math.ceil(round(x * 10, 6)) / 10)
    return up(min((1.08 if changed else 1) * (impact + expl), 10))


def cvss2_base(m):
    av = {"L": 0.395, "A": 0.646, "N": 1.0}[m["AV"]]
    ac = {"H": 0.35, "M": 0.61, "L": 0.71}[m["AC"]]
    au = {"M": 0.45, "S": 0.56, "N": 0.704}[m["Au"]]
    cia = {"N": 0.0, "P": 0.275, "C": 0.660}
    impact = 10.41 * (1 - (1 - cia[m["C"]]) * (1 - cia[m["I"]]) * (1 - cia[m["A"]]))
    expl = 20 * av * ac * au
    f = 0 if impact == 0 else 1.176
    return math.floor(((0.6 * impact) + (0.4 * expl) - 1.5) * f * 10 + 0.5 + 1e-9) / 10


def cvss_base(sev):
    """Return (score, None), or raise ValueError (R-10), or (None, reason) when not computable."""
    ver, m = base_metrics(sev.get("type"), sev.get("vector", ""))
    if ver == "2.0":
        return cvss2_base(m), None
    if ver == "3":
        return cvss3_base(m, sev["type"][-1]), None
    try:
        from cvss import CVSS4  # type: ignore
    except ImportError:
        return None, "install the 'cvss' package to check CVSS 4.0 scores"
    return float(CVSS4("CVSS:4.0/" + "/".join(f"{k}:{v}" for k, v in m.items())).base_score), None


# ---------------------------------------------------------------- scoring, cir-risk/1.0

LEVELS = ["none", "low", "medium", "high", "critical"]
EXPLOITATION_POINTS = {"active": 3, "public": 2, "none": 0, "unknown": 2}
EXPOSURE_POINTS = {"none": 0, "contained": 0, "controlled": 2, "open": 3, "unknown": 3}
IMPACT_POINTS = {"critical": 3, "high": 2, "medium": 1, "low": 0, "none": 0, "unknown": 3}


def severity_points(cvss):
    if cvss is None:
        return 3
    return 3 if cvss >= 9 else 2 if cvss >= 7 else 1 if cvss >= 4 else 0


def combine(cvss, exploitation, exposure, impact, confirmed, kev_listed):
    """SPEC.md#scoring from the buckets. This is what scoring-vectors.json tests."""
    pts = {"severity": severity_points(cvss), "exploitation": EXPLOITATION_POINTS[exploitation],
           "exposure": EXPOSURE_POINTS[exposure], "impact": IMPACT_POINTS[impact]}
    pp = pts["severity"] + pts["exploitation"]
    priority = {"points": pp, "value": round(pp / 6 * 10, 1),
                "level": "critical" if pp >= 5 else "high" if pp == 4 else "medium" if pp >= 2 else "low"}
    op = sum(pts.values())
    level = "critical" if op >= 10 else "high" if op >= 7 else "medium" if op >= 4 else "low"
    risk = {"points": op, "value": round(op / 12 * 10, 1), "level": level, "override": None}
    if confirmed:  # only the first override that applies
        risk.update(level="critical", override="confirmed")
    elif exposure == "none":
        risk.update(level="none", value=0.0, override="exposure_none")
    elif kev_listed and exposure == "open" and LEVELS.index(level) < LEVELS.index("high"):
        risk.update(level="high", override="kev_open")
    return {"points": pts, "priority": priority, "risk": risk}


def buckets(rec):
    """Read the inputs of the method from a resolved record, with the reason of each."""
    core, ti = rec.get("core"), rec.get("threat_intel")
    posture, ctx = rec.get("posture"), rec.get("context")
    why = {}

    sevs = (core or {}).get("severity") or []
    cvss = None
    if sevs:
        src = {"issuer": 0, "vendor": 1}
        ver = {"cvss_v4.0": 0, "cvss_v3.1": 1, "cvss_v3.0": 2, "cvss_v2.0": 3}
        best = min(sevs, key=lambda s: (src.get(s.get("source"), 2), ver.get(s.get("type"), 9), -float(s.get("score", 0))))
        cvss = float(best["score"])
        why["severity"] = f"{best.get('type')} {cvss} from {best.get('source')}"
    else:
        why["severity"] = "no severity: worst case"

    if ti is None:
        exp, why["exploitation"] = "unknown", "no threat_intel: unknown, treated as public"
    else:
        e = ti.get("exploitation") or {}
        kev = ((ti.get("signals") or {}).get("kev") or {}).get("listed")
        if e.get("in_the_wild") is True or kev is True:
            exp, why["exploitation"] = "active", "in the wild or KEV"
        elif e.get("maturity") in ("poc", "functional", "weaponized"):
            exp, why["exploitation"] = "public", f"maturity {e['maturity']}"
        elif e.get("maturity") == "none" or e.get("in_the_wild") is False or kev is False:
            exp, why["exploitation"] = "none", "stated none"
        else:
            exp, why["exploitation"] = "unknown", "threat_intel says nothing about exploitation: treated as public"

    if posture is None:
        expo, why["exposure"] = "unknown", "no posture: worst case"
    else:
        state = (posture.get("status") or {}).get("state")
        reach = (posture.get("exposure") or {}).get("reachability")
        ctrls = posture.get("controls") or []

        def has(effect, full_validated):
            return any(c.get("effect") == effect and (not full_validated or
                       (c.get("coverage") == "full" and c.get("validated") is True)) for c in ctrls)
        if state in ("not_affected", "fixed") or reach == "not_deployed":
            expo = "none"
        elif reach == "isolated" or has("blocks", True):
            expo = "contained"
        elif reach == "internal" or has("blocks", False) or has("reduces", True):
            expo = "controlled"
        else:
            expo = "open"
        why["exposure"] = expo

    if ctx is None:
        imp, why["impact"] = "unknown", "no context: worst case"
    else:
        vals = [a.get("criticality") for a in ctx.get("assets") or [] if a.get("state") not in ("fixed", "not_affected")]
        bi = ctx.get("business_impact") or {}
        vals += [bi.get("confidentiality"), bi.get("integrity"), bi.get("availability")]
        vals = [v for v in vals if v in LEVELS]
        if vals:
            imp = max(vals, key=LEVELS.index)
            why["impact"] = f"highest value {imp}"
        else:
            imp, why["impact"] = "unknown", "no criticality or C/I/A counted in context: worst case"

    confirmed = ((ctx or {}).get("exploitation") or {}).get("status") == "confirmed"
    kev_listed = (((ti or {}).get("signals") or {}).get("kev") or {}).get("listed") is True
    return {"cvss": cvss, "exploitation": exp, "exposure": expo, "impact": imp,
            "confirmed": confirmed, "kev_listed": kev_listed}, why


def score(rec):
    inp, why = buckets(rec)
    out = combine(**inp)
    return {"method": METHOD, "in": inp, "explain": why, **out}


def same_score(stored, got):
    v = stored.get("value")
    return isinstance(v, (int, float)) and abs(v - got["value"]) < 0.05 and stored.get("level") == got["level"]


# ---------------------------------------------------------------- validation

def walk(o, path=""):
    """Yield (path, key, value) for every key of every object."""
    if isinstance(o, dict):
        for k, v in o.items():
            p = f"{path}.{k}" if path else str(k)
            yield p, k, v
            yield from walk(v, p)
    elif isinstance(o, list):
        for i, v in enumerate(o):
            yield from walk(v, f"{path}[{i}]")


def is_date(v):
    try:
        dt.date.fromisoformat(v)
        return isinstance(v, str) and len(v) == 10
    except (TypeError, ValueError):
        return False


def validate(rec, resolved, info, filename=None, today=None):
    """Return (errors, warnings, not_checked), each a list of (rule, message)."""
    errors, warns, skipped = [], [], []

    def E(rule, msg): errors.append((rule, msg))
    def W(rule, msg): warns.append((rule, msg))
    def N(rule, msg): skipped.append((rule, msg))
    today = today or dt.date.today().isoformat()

    # Schema
    try:
        import jsonschema  # type: ignore
        if not hasattr(jsonschema, "Draft202012Validator"):
            raise ImportError("jsonschema too old, need >= 4.0")
        schema = json.loads((REFS / "cir.schema.json").read_text(encoding="utf-8"))
        for e in sorted(jsonschema.Draft202012Validator(schema).iter_errors(rec), key=lambda e: list(e.absolute_path)):
            E("schema", f"{'/'.join(str(p) for p in e.absolute_path) or '(root)'}: {e.message[:200]}")
    except ImportError as e:
        N("schema", f"{e}: pip install 'jsonschema>=4'")

    if not isinstance(rec, dict):
        return errors, warns, skipped
    meta = rec.get("meta") or {}
    cid = meta.get("id", "")
    c = classify(cid)
    core, ti, po, cx = (rec.get(k) for k in LAYERS)
    rcore = resolved.get("core")

    # R-02
    if filename and Path(filename).name != f"{cid}.yml":
        W("R-02", f"file is named {Path(filename).name}, expected {cid}.yml")
    # R-03
    for path, k, v in walk(rec):
        if k in DATE_KEYS and isinstance(v, str) and re.match(r"^\d{4}-\d{2}-\d{2}$", v) and not is_date(v):
            E("R-03", f"{path}: {v} is not a calendar date")
    d = lambda v: v if is_date(v) else None  # noqa: E731  compare only real dates
    # R-04
    if d(meta.get("created")) and d(meta.get("updated")) and meta["updated"] < meta["created"]:
        E("R-04", "meta.updated is before meta.created")
    # R-05
    if c["kind"] == "authority":
        reg = authorities()
        if reg is None:
            N("R-05", "authorities.yml not found")
        elif c["code"] not in reg:
            E("R-05", f"authority code {c['code']} is not in authorities.yml")
    # R-06
    if c["kind"] == "mirror" and c["code"] == "1CVE":
        want = cir_to_cve(cid)
        if want not in [i.get("id") for i in (core or {}).get("identifiers") or [] if i.get("type") == "cve"]:
            E("R-06", f"1CVE mirror must have the cve identifier {want}")
    # R-07
    for k in ("based_on", "superseded_by"):
        if meta.get(k) and meta[k] == cid:
            E("R-07", f"meta.{k} is the record itself")
    for rule, msg in info["errors"]:
        E(rule, msg)
    # R-08
    ceiling = tlp_rank(meta.get("tlp"))
    for layer in LAYERS:
        t = tlp_rank((rec.get(layer) or {}).get("tlp")) if isinstance(rec.get(layer), dict) else None
        if ceiling is not None and t is not None and t < ceiling:
            E("R-08", f"{layer}.tlp {rec[layer]['tlp']} is less restrictive than meta.tlp {meta['tlp']}")
    # R-09
    mu = d(meta.get("updated"))
    if mu:
        for layer in LAYERS:
            u = d((rec.get(layer) or {}).get("updated")) if isinstance(rec.get(layer), dict) else None
            if u and u > mu:
                W("R-09", f"{layer}.updated {u} is after meta.updated {mu}")
        for n, h in enumerate(meta.get("history") or []):
            if d(h.get("date")) and h["date"] > mu:
                W("R-09", f"meta.history[{n}].date is after meta.updated")

    # core
    if isinstance(core, dict):
        for n, s in enumerate(core.get("severity") or []):
            try:
                got, why = cvss_base(s)
            except (ValueError, KeyError) as e:
                E("R-10", f"core.severity[{n}]: {e}")
                continue
            if got is None:
                N("R-11", f"core.severity[{n}]: {why}")
            elif abs(got - float(s.get("score", -1))) > 0.05:
                E("R-11", f"core.severity[{n}]: score {s.get('score')} is not the base score {got}")
        pairs = [(i.get("type"), i.get("id")) for i in core.get("identifiers") or []]
        for p in sorted({p for p in pairs if pairs.count(p) > 1}, key=str):
            E("R-12", f"identifier {p[0]} {p[1]} appears more than once")
        for n, a in enumerate(core.get("affected") or []):
            for r_, rg in enumerate(a.get("ranges") or []):
                prev, seen_intro = None, False
                for ev in rg.get("events") or []:
                    k = next(iter(ev), None)
                    if k == "introduced":
                        if prev == "introduced":
                            E("R-13", f"core.affected[{n}].ranges[{r_}]: two introduced in a row")
                        seen_intro = True
                    elif k in ("fixed", "last_affected") and not seen_intro:
                        E("R-13", f"core.affected[{n}].ranges[{r_}]: {k} without an introduced before it")
                    prev = k
            prod = a.get("product") or {}
            purl, cpe = prod.get("purl"), prod.get("cpe")
            if purl and not re.match(r"^pkg:[a-z][a-z0-9.+-]*/[^@?#]+$", purl):
                W("R-14", f"core.affected[{n}].product.purl {purl!r} is not a valid version-less purl")
            if cpe and len(re.split(r"(?<!\\):", cpe)) != 13:
                W("R-14", f"core.affected[{n}].product.cpe {cpe!r} does not have the 13 CPE 2.3 components")
        if mu and d(core.get("disclosed")) and core["disclosed"] > mu:
            W("R-15", "core.disclosed is after meta.updated")

    # threat_intel
    if isinstance(ti, dict):
        ids = [s.get("id") for s in ti.get("sources") or []]
        known = set(ids)
        for path, k, v in walk(ti, "threat_intel"):
            if k == "sources" and path != "threat_intel.sources" and isinstance(v, list):
                for r in v:
                    if r not in known:
                        E("R-16", f"{path} cites unknown source {r}")
        for x in sorted({i for i in ids if ids.count(i) > 1}, key=str):
            E("R-17", f"threat_intel.sources id {x} is not unique")
        tu = d(ti.get("updated"))
        ex = ti.get("exploitation") or {}
        kev = (ti.get("signals") or {}).get("kev") or {}
        if tu:
            dated = [("exploitation.first_seen", ex.get("first_seen")), ("signals.kev.date_added", kev.get("date_added"))]
            dated += [(f"timeline[{n}].date", t.get("date")) for n, t in enumerate(ti.get("timeline") or [])]
            for key in ("actors", "malware", "campaigns", "iocs"):
                for n, o in enumerate(ti.get(key) or []):
                    dated += [(f"{key}[{n}].{f}", o.get(f)) for f in ("first_seen", "last_seen")]
            for where, v in dated:
                if d(v) and v > tu:
                    E("R-18", f"threat_intel.{where} is after threat_intel.updated")
        for n, i in enumerate(ti.get("iocs") or []):
            if d(i.get("first_seen")) and d(i.get("last_seen")) and i["first_seen"] > i["last_seen"]:
                E("R-18", f"threat_intel.iocs[{n}].first_seen is after its last_seen")
        if "date_added" in kev and kev.get("listed") is not True:
            E("R-19", "signals.kev.date_added without kev.listed: true")
        epss = (ti.get("signals") or {}).get("epss") or {}
        if ("score" in epss) != ("percentile" in epss):
            E("R-19", "signals.epss.score and percentile go together")
        if ex.get("in_the_wild") is False and kev.get("listed") is True:
            E("R-19", "exploitation.in_the_wild is false while kev.listed is true")
        for r in (ti.get("targeting") or {}).get("regions") or []:
            if r not in ISO_3166:
                W("R-20", f"targeting.regions {r} is not an assigned ISO 3166-1 alpha-2 code")

    # stored scores (R-21, R-22, R-30)
    s = score(resolved)
    parent_note = f"parent {info['unresolved']} not given" if info["unresolved"] else None
    pr = (ti or {}).get("priority") if isinstance(ti, dict) else None
    if pr:
        if pr.get("method") != METHOD:
            W("R-22", f"threat_intel.priority method {pr.get('method')!r} is unknown here: not checked")
        elif rcore is None:
            N("R-21", parent_note or "no core: the priority cannot be recomputed")
        else:
            got = s["priority"]
            if not same_score(pr, got):
                msg = f"threat_intel.priority {pr.get('value')} {pr.get('level')} != computed {got['value']} {got['level']}"
                (E if core is not None else W)("R-21", msg if core is not None else msg + " (stale: core is inherited)")
    sc = (cx or {}).get("score") if isinstance(cx, dict) else None
    if sc:
        if sc.get("method") != METHOD:
            W("R-22", f"context.score method {sc.get('method')!r} is unknown here: not checked")
        elif parent_note:
            N("R-30", parent_note)
        elif rcore is None:
            N("R-30", "no core: the severity input is not known")
        else:
            got = s["risk"]
            if not same_score(sc, got):
                msg = f"context.score {sc.get('value')} {sc.get('level')} != computed {got['value']} {got['level']}"
                (W if info["inherited"] else E)("R-30", msg + (" (stale: an input is inherited)" if info["inherited"] else ""))

    # posture
    if isinstance(po, dict):
        own_cves = {i.get("id") for i in (rcore or {}).get("identifiers") or [] if i.get("type") == "cve"}
        for x in (po.get("impact") or {}).get("chained_with") or []:
            if x == cid or x in own_cves:
                E("R-23", f"posture.impact.chained_with holds {x}, the issue itself")
        st, xp = po.get("status") or {}, po.get("exposure") or {}
        nd = xp.get("reachability") == "not_deployed"
        pn = xp.get("prevalence") == "none"
        na = st.get("state") == "not_affected" and st.get("justification") == "component_not_present"
        if (nd or pn or na) and not (na and ("reachability" not in xp or nd) and ("prevalence" not in xp or pn)):
            E("R-33", "not_deployed, prevalence none and not_affected/component_not_present must agree")

    # context
    if isinstance(cx, dict):
        dec, rem = cx.get("decision") or {}, cx.get("remediation") or {}
        if d(dec.get("review_on")) and d(dec.get("decided_on")) and dec["review_on"] <= dec["decided_on"]:
            E("R-24", "decision.review_on is not after decided_on")
        chain = [(k, rem.get(k)) for k in ("opened_on", "resolved_on", "verified_on") if d(rem.get(k))]
        for (a, x), (b, y) in zip(chain, chain[1:]):
            if x > y:
                E("R-25", f"remediation.{a} is after {b}")
        if d(rem.get("due")) and rem["due"] < today and rem.get("status") in ("open", "in_progress", "reopened"):
            W("R-26", f"remediation.due {rem['due']} is past and the remediation is {rem['status']}")
        if d(dec.get("review_on")) and dec["review_on"] < today:
            W("R-27", f"decision.review_on {dec['review_on']} is past")
        refs = [a.get("ref") for a in cx.get("assets") or []]
        for x in sorted({r for r in refs if refs.count(r) > 1}, key=str):
            E("R-28", f"assets ref {x} is not unique")
        cu = d(cx.get("updated"))
        if cu:
            dated = [("detected_on", cx.get("detected_on")), ("decision.decided_on", dec.get("decided_on"))]
            dated += [(f"remediation.{k}", rem.get(k)) for k in ("opened_on", "resolved_on", "verified_on", "reopened_on")]
            dated += [(f"communication[{n}].date", x.get("date")) for n, x in enumerate(cx.get("communication") or [])]
            dated += [(f"notes[{n}].date", x.get("date")) for n, x in enumerate(cx.get("notes") or [])]
            dated += [(f"assets[{n}].fixed_on", x.get("fixed_on")) for n, x in enumerate(cx.get("assets") or [])]
            for where, v in dated:
                if d(v) and v > cu:
                    E("R-29", f"context.{where} is after context.updated")
        if isinstance(po, dict):
            state = (po.get("status") or {}).get("state")
            if state == "fixed" and rem.get("status") in ("open", "in_progress", "reopened"):
                W("R-34", f"posture says fixed, context.remediation is {rem['status']}")
            if state == "not_affected" and any(a.get("state") == "affected" for a in cx.get("assets") or []):
                W("R-35", "posture says not_affected, an asset is affected")
        if dec.get("action") == "fix" and "remediation" not in cx:
            W("R-36", "decision is fix and there is no context.remediation")

    # R-31
    if info["unresolved"]:
        W("R-31", f"meta.based_on {info['unresolved']} is not resolved (use --parents DIR or --fetch): "
                  "rules that need the parent were not checked")
    # R-37
    if filename and Path(str(filename) + ".asc").exists():
        N("R-37", "a signature is present: verify it with gpg against the registry key, this helper does not")
    return errors, warns, skipped


# ---------------------------------------------------------------- export, X-01 to X-06

class ExportRefused(Exception):
    pass


def export(rec, audience):
    """Filtered copy of the record file as it is (never resolved, X-05), same id and revision (X-06)."""
    a = tlp_rank(audience)
    if a is None:
        raise ValueError(f"unknown TLP {audience}")
    mt = (rec.get("meta") or {}).get("tlp")
    if tlp_rank(mt) is None:
        raise ExportRefused("meta.tlp is missing or unknown: nothing can be exported")
    if tlp_rank(mt) > a:
        raise ExportRefused(f"X-01: meta.tlp is {mt}, the record cannot go to a TLP:{audience} audience")
    out = {k: v for k, v in rec.items() if k not in LAYERS}
    kept = []
    for layer in LAYERS:
        t = tlp_rank((rec.get(layer) or {}).get("tlp"))
        if layer in rec and t is not None and t <= a:
            out[layer] = rec[layer]
            kept.append(layer)
    if not kept:
        raise ExportRefused(f"X-03: no layer may go to TLP:{audience}, meta alone is not sent")
    if a <= tlp_rank("GREEN") and "core" in out:  # X-04
        core = dict(out["core"])
        ids = [i for i in core.get("identifiers") or [] if i.get("type") != "internal"]
        if ids:
            core["identifiers"] = ids
        else:
            core.pop("identifiers", None)
        out["core"] = core
    return out, kept


# ---------------------------------------------------------------- CLI

def run_vectors(path):
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    bad = 0
    for v in data["vectors"]:
        got = combine(**v["in"])
        if got != v["out"]:
            bad += 1
            print(f"FAIL {v['name']}: got {json.dumps(got)}")
    print(f"{len(data['vectors']) - bad}/{len(data['vectors'])} {data['method']} vectors pass")
    return 1 if bad else 0


def main():
    ap = argparse.ArgumentParser(description="CIR 1.0.0 helper")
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
    p = sub.add_parser("vectors"); p.add_argument("file", nargs="?", default=str(REFS / "scoring-vectors.json"))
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
    if args.cmd == "vectors":
        return run_vectors(args.file)

    try:
        rec = load(args.file)
    except yaml.YAMLError as e:
        print(f"error R-01 {' '.join(str(e).split())}")
        print("invalid: 1 error(s)")
        return 1
    if args.cmd == "export":
        try:
            out, kept = export(rec, args.audience)
        except ExportRefused as e:
            print(f"error: {e}", file=sys.stderr); return 1
        print(f"# exported for TLP:{args.audience}, kept: {', '.join(kept)}", file=sys.stderr)
        dump(out); return 0

    resolved, info = resolve(rec, args.parents, args.fetch)
    perr = f"parent {info['unresolved']} not found (use --parents DIR or --fetch)" if info["unresolved"] else None
    if args.cmd == "resolve":
        if perr:
            print(f"warning: {perr}", file=sys.stderr)
        dump(resolved); return 0
    if args.cmd == "score":
        s = score(resolved)
        if perr:
            s["warning"] = perr + ": inherited inputs scored as unknown"
        if args.json:
            print(json.dumps(s, indent=2)); return 0
        if perr:
            print(f"warning: {s['warning']}")
        for k in ("severity", "exploitation", "exposure", "impact"):
            print(f"  {k:<13} {s['points'][k]}  ({s['explain'][k]})")
        pp, rk = s["priority"], s["risk"]
        print(f"public priority  {pp['points']}/6  -> {pp['value']} {pp['level']}   (threat_intel.priority, {METHOD})")
        print(f"org risk         {rk['points']}/12 -> {rk['value']} {rk['level']}"
              + (f"  [override {rk['override']}]" if rk["override"] else "") + f"   (context.score, {METHOD})")
        return 0
    if args.cmd == "validate":
        errors, warns, skipped = validate(rec, resolved, info, args.file)
        for r, m in skipped:
            print(f"not checked {r} {m}")
        for r, m in warns:
            print(f"warn  {r} {m}")
        for r, m in errors:
            print(f"error {r} {m}")
        print("valid" if not errors else f"invalid: {len(errors)} error(s)")
        return 0 if not errors else 1


if __name__ == "__main__":
    sys.exit(main())
