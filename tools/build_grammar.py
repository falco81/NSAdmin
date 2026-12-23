"""Builds aerie/grammar.json from BIND's own grammar dumps + ARM short descriptions."""
import json, re, sys
from pathlib import Path
ref = Path(sys.argv[1]); out = Path(sys.argv[2])
rst = (ref / "reference.rst").read_text()
desc = {}
for m in re.finditer(r"\.\. namedconf:statement:: (\S+)\n((?:   :.*\n(?:      .*\n)*)*)", rst):
    body = m[2]
    s = re.search(r":short: (.*(?:\n      .*)*)", body); t = re.search(r":tags: (.*)", body)
    d = desc.setdefault(m[1], {})
    if s and "short" not in d: d["short"] = re.sub(r"\s+", " ", re.sub(r":\w+:`([^`]*)`|``([^`]*)``", lambda k: k[1] or k[2], s[1])).strip()
    if t and "tags" not in d: d["tags"] = [x.strip() for x in t[1].split(",")]

def parse(lines, i, depth):
    """Parses statements until the closing brace of this level."""
    res = {}
    while i < len(lines):
        ln = lines[i]; s = ln.strip(); i += 1
        if not s: continue
        if s.startswith("};") or s == "}": return res, i
        body, _, com = s.partition(" // ")
        flags = [c.strip() for c in com.split(",") if c.strip()]
        name = body.split()[0].rstrip(";")
        st = {"syntax": body.rstrip(";").strip()}
        if flags: st["flags"] = flags
        if body.endswith("{"):
            st["syntax"] = body[:-1].strip()
            kids, i = parse(lines, i, depth + 1); st["block"] = kids
        if name in res: res[name].setdefault("alt", []).append(st["syntax"])
        else: res[name] = st
    return res, i

def typ(syntax, name):
    r = syntax[len(name):].strip()
    if r == "<boolean>": return "bool"
    if r == "<integer>": return "int"
    if r in ("<duration>", "<duration_or_unlimited>"): return "duration"
    if r.startswith("<quoted_string>") and " " not in r: return "qstring"
    if r == "<string>": return "string"
    m = re.fullmatch(r"\( ([^()]*) \)", r)
    if m:
        opts = [x.strip() for x in m[1].split("|")]
        if all(re.fullmatch(r"[a-z0-9-]+", o) for o in opts): return {"enum": opts}
        if any(o == "<boolean>" for o in opts): return {"enum": ["yes", "no"] + [o for o in opts if o != "<boolean>"], "free": True}
        if any(o.startswith("<size") or o == "<sizeval>" for o in opts) or "<percentage>" in opts: return "size"
        if "<quoted_string>" in opts and "none" in opts: return "qstring_none"
    if r == "<sizeval>": return "size"
    if r == "{ <address_match_element>; ... }": return "aml"
    if r.startswith("{ <") or "{ ( <" in r or "{ <" in r: return "list"
    return "text"

top, _ = parse((ref / "options").read_text().splitlines(), 0, 0)
zones = {}
for f in sorted(ref.glob("*.zoneopt")):
    z, _ = parse(f.read_text().splitlines(), 0, 0)
    zones[f.stem] = z["zone"]["block"]
cs = dict(l.split("|", 1) for l in (Path(__file__).parent / "grammar_cs.txt").read_text().splitlines() if "|" in l)
def annotate(b):
    for n, s in b.items():
        s["type"] = "block" if "block" in s else typ(s["syntax"], n)
        if n in cs: s["cs"] = cs[n]
        if n in desc:
            if "short" in desc[n]: s["en"] = desc[n]["short"]
            if "tags" in desc[n]: s["tags"] = desc[n]["tags"]
        if "block" in s: annotate(s["block"])
annotate(top)
for z in zones.values(): annotate(z)
cats = re.findall(r"^``?([\w-]+)``?\n|^:any:`([\w-]+)`", (ref / "logging-categories.inc.rst").read_text(), re.M)
out.write_text(json.dumps({"version": "9.18.29", "top": top, "zones": zones}, separators=(",", ":"), ensure_ascii=False))
