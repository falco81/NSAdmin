"""Lists texts used in the interface that have no Czech translation, and translations nobody uses."""
import json, re, sys
from pathlib import Path
d = Path(__file__).parent.parent / "aerie/static/js"
used = set()
for f in d.glob("*.js"):
    if f.name == "cs.js": continue
    s = f.read_text()
    used |= {json.loads('"' + m + '"') for m in re.findall(r'\bt\("((?:[^"\\]|\\.)*)"', s)}
s = (d / "rr.js").read_text(); used |= {json.loads('"' + m.split("|")[0] + '"') for m in re.findall(r'e(?:\.\$raw|\[d\.key\]) = "((?:[^"\\]|\\.)*)"', s)}
m = re.search(r"const ERR = \[(.*?)\];", (d / "state.js").read_text(), re.S); used |= {x[0].upper() + x[1:] for x in json.loads("[" + m[1] + "]")}
m = re.search(r"const PREFIX = (\[.*?\]);", (d / "state.js").read_text(), re.S); used |= {x[0].upper() + x[1:] for x in json.loads(m[1])}
m = re.search(r"const ROUTER = (\[.*?\]);", (d / "state.js").read_text(), re.S); used |= set(json.loads(m[1]))
used |= {"deprecated", "obsolete", "experimental", "not configured"}
cs = (d / "cs.js").read_text() if (d / "cs.js").exists() else ""
have = {json.loads('"' + m + '"') for m in re.findall(r'^\s+"((?:[^"\\]|\\.)*)":', cs, re.M)}
miss = sorted(used - have); print(len(used), "texts,", len(miss), "missing"); print("\n".join(miss)); print("unused:", sorted(have - used)); sys.exit(bool(miss))
