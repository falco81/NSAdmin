"""What a change did, record by record, and how to take it back."""
from __future__ import annotations

import json
import re

from . import conffile, dhcp
from .store import DB, version_text
from .zonefile import Zone, ZoneError

EXACT = ("TXT", "SPF", "CAA", "OPENPGPKEY", "CERT", "DNSKEY", "DHCID")  # upper and lower case letters differ in their values
LIMIT = 3000                                                    # items kept for one file
SECRET = re.compile(r'(\bsecret\s+)("[^"]*"|[^\s;]+)')


def flat(s: str) -> str:
    return " ".join(s.split())


def seconds(t: str) -> int:
    mul = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800, "": 1}
    return sum(int(n) * mul[u.lower()] for n, u in re.findall(r"(\d+)([smhdwSMHDW]?)", t))


# ------------------------------------------------------------------ zones

def rows(doc: Zone) -> list[dict]:
    out, default = [], ""
    for i in doc.items:
        if i.kind == "directive" and i.name == "$TTL":
            if not default:
                out.append({"id": i.id, "fqdn": doc.zone, "rtype": "$TTL", "rdata": i.rdata, "ttl": "", "comment": "", "eff": 0})
            default = i.rdata.split()[0] if i.rdata else ""
        elif i.kind == "record":
            out.append({"id": i.id, "fqdn": i.fqdn, "rtype": i.rtype, "rdata": i.value(doc.zone), "ttl": i.ttl, "comment": i.comment, "eff": seconds(i.ttl or default)})
    return out


def key(r: dict) -> tuple:
    v = flat(r["rdata"])
    return r["fqdn"].lower(), r["rtype"], "" if r["rtype"] in ("SOA", "$TTL") else v if r["rtype"] in EXACT else v.lower()


def soa(rdata: str) -> list[str]:
    p = rdata.split()
    return p[:2] + [seconds(x) for x in p[3:]]


def same(a: dict, b: dict) -> bool:
    """Equal apart from the serial. A TTL counts only when one of them has its own."""
    v = soa(a["rdata"]) == soa(b["rdata"]) if a["rtype"] == "SOA" else seconds(a["rdata"]) == seconds(b["rdata"]) if a["rtype"] == "$TTL" else key(a) == key(b)
    return v and a["fqdn"].lower() == b["fqdn"].lower() and a["comment"] == b["comment"] and (a["ttl"] == b["ttl"] or a["eff"] == b["eff"])


def compare(old: list[dict], new: list[dict]) -> list[dict]:
    """Pairs of (before, after); one of them is None for an added or deleted record."""
    pairs, a, b = [], list(old), list(new)
    for how in (lambda r: key(r), lambda r: (r["fqdn"].lower(), r["rtype"]), lambda r: (r["rtype"], flat(r["rdata"]).lower())):
        by: dict = {}
        for r in b:
            by.setdefault(how(r), []).append(r)
        rest = []
        for r in a:
            l = by.get(how(r))
            (pairs.append((r, l.pop(0))) if l else rest.append(r))
        a, used = rest, {id(y) for _, y in pairs}
        b = [r for r in b if id(r) not in used]
    at = {id(r): n for n, r in enumerate(new)} | {id(r): n for n, r in enumerate(old)}
    out = [p for p in pairs if not same(*p)] + [(r, None) for r in a] + [(None, r) for r in b]
    return sorted(out, key=lambda p: at[id(p[1] or p[0])])


def zone_detail(old: str | None, new: str | None, zone: str) -> dict:
    a, b = Zone(old or "", zone), Zone(new or "", zone)
    if old is None:
        return {"first": len(b.records())}
    if new is None:
        return {"last": len(a.records())}
    ps = compare(rows(a), rows(b))
    only = [p for p in ps if p[0] and p[1] and p[0]["comment"] and not p[1]["comment"] and same({**p[0], "comment": ""}, p[1])]
    if len(only) > 10:                                          # BIND rewrote the file
        ps = [p for p in ps if p not in only]
    items = []
    for x, y in ps[:LIMIT]:
        r = y or x
        ip = dhcp.from_reverse(r["fqdn"]) if r["rtype"] == "PTR" else None
        i = {"op": "mod" if x and y else "new" if y else "del", **{k: r[k] for k in ("fqdn", "rtype", "rdata", "ttl", "comment")}}
        if ip:
            i["ip"] = str(ip)
        if x and y:
            i["was"] = {k: x[k] for k in ("fqdn", "rdata", "ttl", "comment") if x[k] != y[k]}
        items.append(i)
    d = {"items": items, "serial": [a.serial, b.serial]}
    if len(ps) > LIMIT:
        d["more"] = len(ps) - LIMIT
    if only and len(only) > 10 or not items and re.sub(r"\b%s\b" % re.escape(a.serial or "-"), "", old) != re.sub(r"\b%s\b" % re.escape(b.serial or "-"), "", new):
        d["layout"] = True
    return d


# ---------------------------------------------------------- configuration

def idents(text: str, stmts) -> list[tuple]:
    """(identity, statement, its text); repeated statements are numbered."""
    seen, out = {}, []
    for s in stmts:
        if s.key in ("zone", "view", "key", "acl", "primaries", "masters", "server", "include", "dnssec-policy", "tls", "http", "channel", "category", "grant"):
            k = (s.key, *[w.lower() for w in map(conffile.unq, s.words[1:3] if s.key != "grant" else s.words[1:])][:1 if s.key not in ("grant",) else 9])
        else:
            k = (s.key,) if s.kids is not None or len(s.words) > 1 else (flat(text[s.s:s.e]),)
        n = seen[k] = seen.get(k, 0) + 1
        out.append(((*k, n), s, text[s.s:s.e].rstrip(";").rstrip()))
    return out


def conf_pairs(old: str, a, new: str, b) -> list[tuple]:
    x, y = {i: (s, t) for i, s, t in idents(old, a)}, {i: (s, t) for i, s, t in idents(new, b)}
    return [(i, x.get(i), y.get(i)) for i in [*x, *(i for i in y if i not in x)] if i not in x or i not in y or flat(x[i][1]) != flat(y[i][1])]


def clean(t: str) -> str:
    t = SECRET.sub(r'\1"…"', t)
    return t if len(t) < 700 else t[:700] + " …"


def conf_detail(old: str | None, new: str | None) -> dict:
    if old is None or new is None:
        return {"first" if old is None else "last": 0}
    try:
        a, b = conffile.parse(old), conffile.parse(new)
    except conffile.ConfError:
        return {"items": [], "layout": True}
    items = []

    def walk(pairs, where):
        for i, x, y in pairs:
            s, t = y or x
            if x and y and s.key in ("zone", "view", "options", "logging") and x[0].kids is not None and s.kids is not None:
                walk(conf_pairs(old, x[0].kids, new, s.kids), where + [flat(" ".join(conffile.unq(w) for w in s.words[:2]))])
                continue
            r = {"op": "mod" if x and y else "new" if y else "del", "key": s.key, "text": clean(t), "where": where}
            if x and y:
                r["was"] = clean(x[1])
            items.append(r)
    walk(conf_pairs(old, a, new, b), [])
    d = {"items": items[:LIMIT]}
    if not items and old != new:
        d["layout"] = True
    return d


# ---------------------------------------------------------------- history

def zone_of(db: DB, path: str) -> str:
    if path.startswith("webglobe:"):
        return path.partition(":")[2]
    f = db.one("SELECT zone FROM files WHERE path=%s", path)
    return f["zone"] if f and f["zone"] else re.sub(r"\.(zone|rev|db)$", "", path.rsplit("/", 1)[-1])


def detail(db: DB, v: dict, old: str | None, new: str | None) -> dict:
    d = conf_detail(old, new) if v["kind"] == "conf" else zone_detail(old, new, v.get("zone") or zone_of(db, v["path"]))
    return d | ({"zone": v.get("zone") or zone_of(db, v["path"])} if v["kind"] != "conf" else {})


def previous(db: DB, v: dict) -> dict | None:
    return db.one("SELECT * FROM versions WHERE path=%s AND id<%s ORDER BY id DESC LIMIT 1", v["path"], v["id"])


def text(v: dict | None) -> str | None:
    return None if not v or v["content"] is None else version_text(v)


def describe(db: DB, vid: int) -> dict:
    """Reads or computes the description of one version. It never changes, so it is stored."""
    v = db.one("SELECT * FROM versions WHERE id=%s", vid)
    if v["detail"]:
        return json.loads(v["detail"])
    try:
        d = detail(db, v, text(previous(db, v)), text(v))
    except (ValueError, IndexError, KeyError) as e:             # an old file nobody can read any more
        print("history:", v["path"], vid, e, flush=True)
        d = {"items": [], "layout": True}
    db.x("UPDATE versions SET detail=%s WHERE id=%s", json.dumps(d, ensure_ascii=False), vid)
    return d


def backfill(db: DB, n: int = 40) -> bool:
    """Describes versions stored by older releases, newest first."""
    l = db.q("SELECT id FROM versions WHERE detail IS NULL ORDER BY id DESC LIMIT %s", n)
    for v in l:
        describe(db, v["id"])
    return bool(l)


def listing(db: DB, admin: bool, path: str = "", before: int = 0, q: str = "", source: str = "", limit: int = 30) -> list[dict]:
    w, a = ["c.id<%s"], [before or 2 ** 31 - 1]
    if not admin:
        w.append("v.kind<>'conf'")
    if path:
        w.append("v.path=%s")
        a.append(path)
    if source in ("ui", "manual", "import", "restore"):
        w.append("c.source=%s")
        a.append(source)
    for x in q.lower().split()[:6]:
        like = "%" + re.sub(r"([\\%_])", r"\\\1", json.dumps(x, ensure_ascii=False)[1:-1]) + "%"
        w.append("(LOWER(CONVERT(v.detail USING utf8mb4)) LIKE %s OR LOWER(v.path) LIKE %s OR LOWER(c.message) LIKE %s OR LOWER(c.user) LIKE %s)")
        a += [like] * 4
    out = db.q(f"SELECT DISTINCT c.* FROM changes c JOIN versions v ON v.change_id=c.id WHERE {' AND '.join(w)} ORDER BY c.id DESC LIMIT {int(limit)}", *a)
    return attach(db, out, admin)


def attach(db: DB, out: list[dict], admin: bool) -> list[dict]:
    ids = {(z["path"], z["name"]): z["id"] for z in db.q("SELECT z.id, z.name, f.path FROM zones z JOIN files f ON f.id=z.file_id ORDER BY z.pos DESC")}
    paths = {p: i for (p, _), i in ids.items()}
    public = {f"webglobe:{z['name']}": f"c{z['id']}" for z in db.q("SELECT id, name FROM cloud_zones")}
    for c in out:
        c["versions"] = db.q("SELECT id, path, kind, added, removed, content IS NULL deleted FROM versions WHERE change_id=%s ORDER BY id", c["id"])
        if not admin:
            c["versions"] = [v for v in c["versions"] if v["kind"] != "conf"]
        for v in c["versions"]:
            v["detail"], v["zone_id"] = describe(db, v["id"]), paths.get(v["path"]) or public.get(v["path"])
        # the very first load of a configuration has nothing to go back to
        c["undo"] = not any(v["kind"] == "conf" and "first" in v["detail"] for v in c["versions"]) and any("first" not in v["detail"] for v in c["versions"])
    return out


# ------------------------------------------------------------------- undo

def relative(fqdn: str, zone: str) -> str:
    z = zone.lower().rstrip(".") + "."
    return "@" if fqdn.lower() == z else fqdn[:-len(z) - 1] if fqdn.lower().endswith("." + z) else fqdn


def undo_zone(doc: Zone, pairs: list[tuple], notes: list) -> list[dict]:
    """Operations that take the pairs back in the present zone, without touching anything else."""
    have: dict = {}
    for r in rows(doc):
        have.setdefault(key(r), []).append(r)
    dele, upd, add = [], [], []

    def name(r):
        return f"{r['fqdn'].rstrip('.')} {r['rtype']}" + ("" if r["rtype"] in ("SOA", "$TTL") else f" {r['rdata']}")

    def put(r):
        return {"name": relative(r["fqdn"], doc.zone), "rtype": r["rtype"], "rdata": r["rdata"], "ttl": r["ttl"], "comment": r["comment"]}
    for x, y in pairs:
        now = have.get(key(y or x)) or []
        if y is None:
            if now:
                notes.append({"code": "exists", "text": name(x)})
            else:
                add.append({"op": "add", **put(x)})
        elif not now or y["rtype"] in ("SOA", "$TTL") and not same(now[0], y):
            notes.append({"code": "gone" if x is None else "changed", "text": name(y)})
        elif x is None:
            dele.append({"op": "delete", "id": now.pop(0)["id"]})
        else:
            r = now.pop(0)
            if y["rtype"] == "$TTL":
                upd.append({"op": "update", "id": r["id"], "raw": f"$TTL {x['rdata']}\n"})
            elif y["rtype"] == "SOA":
                p, c = x["rdata"].split(), r["rdata"].split()
                upd.append({"op": "update", "id": r["id"], **put(x), "rdata": " ".join(p[:2] + c[2:3] + p[3:])})
            else:
                upd.append({"op": "update", "id": r["id"], **put(x)})
    return dele + upd + add


def undo_conf(cur: str, old: str, new: str, notes: list, only: set | None = None) -> str:
    """Takes back the difference between `old` and `new` in the present text."""
    count = [0]

    def at(path):
        st = conffile.parse(cur)
        for p in path:
            st = next((s.kids or [] for i, s, _ in idents(cur, st) if i == p), [])
        return st

    def index(path):
        st, out = conffile.parse(cur), []
        for p in path:
            k = next((k for k, (i, _, _) in enumerate(idents(cur, st)) if i == p), None)
            if k is None:
                return None
            out.append(k)
            st = st[k].kids or []
        return out

    def walk(pairs, path):
        nonlocal cur
        for i, x, y in pairs:
            s = (y or x)[0]
            if x and y and s.key in ("zone", "view", "options", "logging") and x[0].kids is not None and s.kids is not None:
                walk(conf_pairs(old, x[0].kids, new, s.kids), path + [i])
                continue
            n = count[0]
            count[0] += 1
            if only is not None and n not in only:
                continue
            label = clean(flat((y or x)[1]))[:160]
            here = next((t for j, _, t in idents(cur, at(path)) if j == i), None)
            parent = index(path)
            if parent is None:
                notes.append({"code": "changed", "text": label})
            elif y is None:
                if here is not None:
                    notes.append({"code": "exists", "text": label})
                else:
                    cur = conffile.op_add(cur, parent, x[1])
            elif here is None or flat(here) != flat(y[1]):
                notes.append({"code": "gone" if x is None else "changed", "text": label})
            elif x is None:
                cur = conffile.op_delete(cur, index(path + [i]))
            else:
                cur = conffile.op_set(cur, index(path + [i]), x[1])
    walk(conf_pairs(old, conffile.parse(old), new, conffile.parse(new)), [])
    return cur


def raised(doc_text: str, zone: str, cur: str) -> str:
    """The text with a serial that is not lower than the present one; secondary servers accept only a higher serial."""
    doc = Zone(doc_text, zone)
    if doc.serial.isdigit() and cur.isdigit() and int(doc.serial) <= int(cur):
        t = doc.soa.toks[doc.soa.idx["type"] + 3]
        doc.soa.raw = doc.soa.raw[:t.s] + cur + doc.soa.raw[t.e:]
        return doc.text()
    return doc_text


def numbered(t: str, zone: str) -> list[dict]:
    return rows(Zone(t, zone))


def picked(db: DB, v: dict, ps: list, pick: set) -> list:
    """The chosen pairs. The description leaves out comments dropped by BIND, so match by content."""
    want = [x for n, x in enumerate(json.loads(v["detail"] or "{}").get("items") or describe(db, v["id"]).get("items", [])) if n in pick]
    keys = {(x["op"], x["fqdn"], x["rtype"], x["rdata"]) for x in want}
    return [(a, b) for a, b in ps if ("mod" if a and b else "new" if b else "del", (b or a)["fqdn"], (b or a)["rtype"], (b or a)["rdata"]) in keys]


def undo(db: DB, cid: int, only: dict | None = None) -> tuple[dict, list]:
    """A request for core.publish that takes back one change, or only some items of it. What was changed again later is left alone."""
    req, notes, files = {"conf": {}, "zones": {}, "files": {}}, [], db.files()
    vs = db.q("SELECT * FROM versions WHERE change_id=%s ORDER BY id", cid)
    if not vs:
        raise ZoneError("the change does not exist")
    for v in vs:
        pick = None
        if only is not None:
            if str(v["id"]) not in only:
                continue
            pick = {int(x) for x in only[str(v["id"])]}
        old, new, f = text(previous(db, v)), text(v), files.get(v["path"])
        if old is None:
            continue                                            # a new zone goes away with its statement, the file stays
        if new is None:
            if f:
                notes.append({"code": "exists", "text": v["path"]})
            elif v["kind"] == "zone":
                p = previous(db, v)
                req["files"][v["path"]] = {"text": old, "encoding": p["encoding"]}
            continue
        if not f:
            notes.append({"code": "gone", "text": v["path"]})
        elif v["kind"] == "conf":
            cur = db.render(f)
            t = old if f["sha"] == v["sha"] and pick is None else undo_conf(cur, old, new, notes, pick)
            if t != cur:
                req["conf"][v["path"]] = {"text": t, "sha": f["sha"]}
        else:
            z = db.one("SELECT id FROM zones WHERE file_id=%s ORDER BY pos LIMIT 1", f["id"])
            doc = db.load_zone(f)
            if not z:
                notes.append({"code": "gone", "text": f["zone"]})
            elif f["sha"] == v["sha"] and pick is None:
                req["zones"][z["id"]] = {"text": raised(old, f["zone"], doc.serial)}
            else:
                ps = compare(numbered(old, f["zone"]), numbered(new, f["zone"]))
                if pick is not None:
                    ps = picked(db, v, ps, pick)
                ops = undo_zone(doc, ps, notes)
                if ops:
                    req["zones"][z["id"]] = {"ops": ops}
    return {k: x for k, x in req.items() if x}, notes


def back_to(db: DB, cid: int) -> tuple[dict, list, int]:
    """A request that brings every file to the state right after the change `cid`."""
    req, notes, files = {"conf": {}, "zones": {}, "files": {}}, [], db.files()
    n = db.one("SELECT COUNT(DISTINCT change_id) n FROM versions WHERE change_id>%s AND kind<>'cloud'", cid)["n"]
    for p in [r["path"] for r in db.q("SELECT DISTINCT path FROM versions WHERE change_id>%s AND kind<>'cloud'", cid)]:
        v, f = db.one("SELECT * FROM versions WHERE path=%s AND change_id<=%s ORDER BY id DESC LIMIT 1", p, cid), files.get(p)
        if not v or v["content"] is None:
            continue                                            # it was not there yet, its statement in named.conf decides
        t = version_text(v)
        if not f:
            if v["kind"] == "zone":
                req["files"][p] = {"text": t, "encoding": v["encoding"]}
            else:
                notes.append({"code": "gone", "text": p})
        elif f["sha"] == v["sha"]:
            continue
        elif v["kind"] == "conf":
            req["conf"][p] = {"text": t, "sha": f["sha"]}
        else:
            z, doc = db.one("SELECT id FROM zones WHERE file_id=%s ORDER BY pos LIMIT 1", f["id"]), db.load_zone(f)
            new = raised(t, f["zone"], doc.serial)
            if z and new != doc.text():
                req["zones"][z["id"]] = {"text": new}
    return {k: x for k, x in req.items() if x}, notes, n
