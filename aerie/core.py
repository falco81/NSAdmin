"""Synchronisation between files and database, and publishing of changes."""
from __future__ import annotations

import difflib
import hashlib
import ipaddress
import json
import os
import re
import time

from . import agent, conffile
from .config import cfg
from .store import DB, version_text
from .zonefile import Zone, ZoneError, absolute, dotted

BUILTIN_FILES = ("named.rfc1912.zones",)


class Conflict(Exception):
    """Files on disk differ from the database."""

    def __init__(self, paths):
        super().__init__("files were changed on disk")
        self.paths = paths


def sha(text: str, enc: str = "utf-8") -> str:
    return hashlib.sha256(text.encode(enc)).hexdigest()


def resolve(path: str, base: str) -> str:
    return os.path.normpath(path if os.path.isabs(path) else os.path.join(base, path))


def udiff(old: str, new: str, path: str = "") -> str:
    a, b = old.splitlines(keepends=True), new.splitlines(keepends=True)
    out = []
    for l in difflib.unified_diff(a, b, path, path, n=3):
        out.append(l if l.endswith("\n") else l + "\n")
    return "".join(out[2:])


# --------------------------------------------------------------- sync

def drift(db: DB, snap: dict | None = None) -> list[dict]:
    snap = snap or agent.call("snapshot")
    known, res = db.files(), []
    disk = {f["path"]: f for f in snap["files"]}
    for p, f in disk.items():
        if p not in known:
            res.append({"path": p, "state": "new", "kind": f["kind"]})
        elif known[p]["sha"] != f["sha"]:
            res.append({"path": p, "state": "changed", "kind": f["kind"]})
    res += [{"path": p, "state": "missing", "kind": f["kind"]} for p, f in known.items() if p not in disk]
    return res


def sync(db: DB, user: str, source: str = "manual", message: str = "", snap: dict | None = None) -> dict:
    """Files -> database. Records a version of every file that differs."""
    snap = snap or agent.call("snapshot")
    diff = drift(db, snap)
    known = db.files()
    change = db.change(user, source, message) if diff else None
    paths = {d["path"] for d in diff}
    for pos, f in enumerate(snap["files"]):
        old = db.render(known[f["path"]]) if f["path"] in paths and f["path"] in known else None
        db.save_file(f["path"], f["kind"], f.get("zone", ""), f["content"], f["encoding"], f["sha"], f["writable"], pos)
        if f["path"] in paths:
            db.version(change, f["path"], f["kind"], f["encoding"], f["sha"], f["content"], old)
    for d in diff:
        if d["state"] == "missing":
            k = known[d["path"]]
            db.version(change, d["path"], k["kind"], k["encoding"], "", None, db.render(k))
            db.x("DELETE FROM files WHERE id=%s", k["id"])
    db.rebuild_zones(snap["directory"], resolve)
    _serials(db, {d["path"]: (known.get(d["path"]), d) for d in diff if d["kind"] == "zone"})
    return {"changed": diff, "problems": snap["problems"], "change": change}


def _serials(db: DB, diff: dict) -> None:
    """Remembers zones edited in their files whose serial stayed the same. Other servers would not notice such a change."""
    was = set(unraised(db))
    now = set(was)
    for path, (old, d) in diff.items():
        serials = [Zone(version_text(v), old["zone"]).serial for v in db.q("SELECT * FROM versions WHERE path=%s ORDER BY id DESC LIMIT 2", path)] if old and d["state"] == "changed" else []
        (now.add if len(serials) == 2 and serials[0] == serials[1] else now.discard)(path)
    if now != was:
        db.x("REPLACE INTO settings (k, v) VALUES ('unraised', %s)", json.dumps(sorted(now)))


def unraised(db: DB) -> list[str]:
    r = db.one("SELECT v FROM settings WHERE k='unraised'")
    return json.loads(r["v"]) if r else []


def lock(db: DB, wait: int = 0) -> bool:
    """One reader or writer of the files at a time, also across processes. It ends with the connection or unlock()."""
    got = bool(db.one("SELECT GET_LOCK('aerie_files', %s) ok", wait)["ok"])
    db.conn.commit()                                            # what others stored meanwhile must be visible
    return got


def unlock(db: DB) -> None:
    db.conn.commit()
    db.one("SELECT RELEASE_LOCK('aerie_files') ok")


_refused: dict = {"key": None, "lines": []}


def dynamic_zones(db: DB) -> list[dict]:
    zs = [dict(z, options=json.loads(z["options"])) for z in db.q("SELECT z.*, f.path fpath FROM zones z JOIN files f ON f.id=z.file_id WHERE z.type='master'")]
    return [z for z in zs if conffile.has_dynamic(z["options"])]


def absorb(db: DB, flush: bool = False) -> dict:
    """Loads edits made on the server by hand or by BIND. The caller holds the lock.

    Nothing is loaded while BIND would refuse the files, so a half finished edit waits."""
    dyn = dynamic_zones(db)
    if flush:
        for z in dyn:                                           # BIND keeps dynamic updates in a journal and writes the file later
            agent.call("rndc", args=["sync", z["name"], *([z["klass"], z["view"]] if z["view"] else [])])
    snap = agent.call("snapshot")
    diff = drift(db, snap)
    if not diff:
        _refused.update(key=None, lines=[])
        return {"drift": [], "problems": snap["problems"], "snap": snap}
    key = sorted((f["path"], f["sha"]) for f in snap["files"])
    if key != _refused["key"]:
        r = agent.call("check")
        if r["ok"]:
            by_bind = {z["fpath"] for z in dyn}
            s = sync(db, "BIND" if all(d["path"] in by_bind for d in diff) else "server", "manual", "", snap)
            db.conn.commit()
            return {"drift": [], "problems": s["problems"], "snap": snap}
        _refused.update(key=key, lines=r["lines"])
    return {"drift": diff, "problems": snap["problems"], "snap": snap, "refused": _refused["lines"]}


def watcher() -> None:
    """Follows the files, so that edits made on the server appear without anybody asking for them."""
    from . import changes
    from .store import connect
    n = 0
    while True:
        try:
            with connect() as db:
                if lock(db):
                    absorb(db, flush=n % 4 == 0)
                    changes.backfill(db)
        except Exception as e:                                  # noqa: BLE001
            print("watcher:", e, flush=True)
        n += 1
        time.sleep(15)


def raise_serials(db: DB, user: str) -> dict:
    """Zones edited by hand without a new serial get one, and BIND loads everything again."""
    lock(db, 20)
    absorb(db, True)
    paths = unraised(db)
    ids = [z["id"] for z in db.q("SELECT z.id, f.path, f.writable FROM zones z JOIN files f ON f.id=z.file_id WHERE z.type='master' ORDER BY z.id") if z["path"] in paths and z["writable"]]
    r = publish(db, {"zones": {i: {"bump": True} for i in ids}}, user) if ids else {"files": []}
    db.x("REPLACE INTO settings (k, v) VALUES ('unraised', '[]')")
    return r | {"reload": agent.call("reload")}


def write_from_db(db: DB, user: str, paths: list[str]) -> dict:
    """Database -> files: throws away manual edits of the given files."""
    snap = {f["path"]: f for f in agent.call("snapshot")["files"]}
    files, change = {}, None
    for p, f in db.files().items():
        if p in paths and f["writable"]:
            files[p] = {"content": db.render(f), "encoding": f["encoding"], "expect": snap[p]["sha"] if p in snap else None}
    if not files:
        raise ZoneError("nothing to write")
    res = agent.call("apply", files=files, reload="all")
    # keep what was overwritten in the history, then the restored state
    change = db.change(user, "manual", "manual edit discarded in favour of the database")
    for p in files:
        k = db.files()[p]
        if p in snap:
            db.version(change, p, k["kind"], k["encoding"], snap[p]["sha"], snap[p]["content"], files[p]["content"])
    change = db.change(user, "restore", "files written from the database")
    for p in files:
        k = db.files()[p]
        db.version(change, p, k["kind"], k["encoding"], k["sha"], files[p]["content"], snap[p]["content"] if p in snap else None)
    return res


# --------------------------------------------------------------- publish

def zone_row(db: DB, zid: int) -> dict:
    z = db.one("SELECT z.*, f.path AS fpath, c.path AS cpath, c.writable AS cwritable FROM zones z LEFT JOIN files f ON f.id=z.file_id "
               "JOIN files c ON c.id=z.conf_file_id WHERE z.id=%s", int(zid))
    if not z:
        raise ZoneError("the zone does not exist")
    z["options"], z["path"] = json.loads(z["options"]), json.loads(z["path"])
    return z


def default_filename(name: str) -> str:
    """Names new files the way the existing ones are named."""
    lab = name.lower().rstrip(".").split(".")
    if name.lower().rstrip(".").endswith("in-addr.arpa"):
        n = lab[:-2][::-1]
        if all(x.isdigit() for x in n):
            return ".".join((n + ["0"] * 4)[:4]) + ".rev"
    if name.lower().rstrip(".").endswith("ip6.arpa"):
        n = "".join(lab[:-2][::-1])
        if re.fullmatch(r"[0-9a-f]+", n):
            g = [n[i:i + 4].ljust(4, "0").lstrip("0") or "0" for i in range(0, len(n), 4)]
            return "_".join(g) + ".rev"
    return re.sub(r"[^a-z0-9._-]", "_", name.lower().rstrip(".")) + ".zone"


def template_text(db: DB, name: str, mname: str, rname: str, serial: str) -> str:
    """Header of an existing zone (SOA layout and comments), so new files look like the others."""
    rev = name.rstrip(".").endswith(".arpa")
    rows = db.q("SELECT f.* FROM files f JOIN zones z ON z.file_id=f.id JOIN files c ON c.id=z.conf_file_id "
                "WHERE z.type='master' AND f.writable AND c.path NOT LIKE %s ORDER BY z.pos", "%rfc1912%")
    rows.sort(key=lambda f: f["zone"].endswith(".arpa") != rev)
    for f in rows:
        z = db.load_zone(f)
        s = z.soa
        if not s or not re.search(r"\d", s.rdata):
            continue
        out = ""
        for i in z.items:
            if i.kind == "record" and i.rtype not in ("SOA", "NS"):
                break
            if i.kind == "record" and i.rtype == "NS":
                continue
            if i.kind == "directive" and i.name == "$ORIGIN":
                break
            out += i.raw
        new = Zone(out.rstrip("\n") + "\n\n", name)
        p = new.soa.rdata.split()
        new.soa.id = 1
        new.apply([{"op": "update", "id": 1, "name": "@", "rdata": " ".join([mname, rname, serial] + p[3:])}])
        ns = next((i for i in z.records() if i.rtype == "NS"), None)
        line = re.sub(re.escape(ns.toks[ns.idx["type"] + 1].text) + r".*", lambda _: mname, ns.raw.rstrip("\r\n"), count=1) \
            if ns and ns.inherits else "\t\t\tIN\tNS\t" + mname
        return new.text() + line + "\n"
    return (f"$TTL 1H\n@\t\t\tIN\tSOA\t{mname} {rname} (\n\t\t\t{serial} ; serial\n\t\t\t3h         ; refresh\n"
            f"\t\t\t1h         ; retry\n\t\t\t1w         ; expire\n\t\t\t3h )       ; minimum\n\n\t\t\tIN\tNS\t{mname}\n")


def zone_statement(db: DB, name: str, ztype: str, file: str, opts: list[str]) -> str:
    """Formats a zone block with the indentation used by the existing zones."""
    votes: dict[str, int] = {}
    for f in db.q("SELECT raw FROM statements WHERE keyword='zone'"):
        if m := re.search(r"\{[^\n]*\n([ \t]+)\S", f["raw"]):
            votes[m[1]] = votes.get(m[1], 0) + 1
    ind = max(votes, key=votes.get) if votes else "\t"
    words = {"master": "master", "slave": "slave"}
    if db.one("SELECT 1 FROM statements WHERE keyword='zone' AND raw LIKE %s", "%type primary%"):
        words = {"master": "primary", "slave": "secondary"}
    body = [f"type {words.get(ztype, ztype)};"] + ([f'file "{file}";'] if file else [])
    body += [conffile.check_fragment(o) for o in opts if o.strip()]
    return f'zone "{name}" IN {{\n' + "".join(ind + b.replace("\n", "\n" + ind) + "\n" for b in body) + "};"


NAME_RE = re.compile(r"^(\.|([A-Za-z0-9_/-]{1,63}\.)*[A-Za-z0-9_/-]{1,63}\.?)$")
TYPES = ("master", "slave", "forward", "stub", "static-stub", "hint", "mirror", "redirect")


def plan(db: DB, req: dict) -> dict:
    """Turns a change request into new file contents without touching anything."""
    files = db.files()
    old: dict[str, str | None] = {}
    new: dict[str, str] = {}
    enc: dict[str, str] = {}
    touched, freeze, checks, deletes = [], [], [], []
    conf_changed = False
    directory = "/"
    for path in req.get("files") or {}:                         # only changes.py asks for it
        if path in files:
            raise ZoneError(f"{path} is already used")

    def text_of(path: str) -> str:
        if path not in files:
            raise ZoneError(f"{path} is not a managed file")
        if not files[path]["writable"]:
            raise ZoneError(f"{path} is read-only")
        if path not in new:
            old[path] = new[path] = db.render(files[path])
            enc[path] = files[path]["encoding"]
        return new[path]

    for f in files.values():
        if f["kind"] == "conf":
            try:
                d = conffile.option(db.render(f), "directory")
            except conffile.ConfError:
                d = ""
            if d:
                directory = d
                break
    zone_dir = directory if directory != "/" else cfg.zone_dir

    for zid, ch in (req.get("zones") or {}).items():
        z = zone_row(db, zid)
        if not z["fpath"] or z["type"] != "master":
            raise ZoneError(f"{z['name']}: records are managed on another server")
        text_of(z["fpath"])
        f = files[z["fpath"]]
        doc = db.load_zone(f)
        if ch.get("sha") and ch["sha"] != f["sha"]:
            raise Conflict([z["fpath"]])
        serial = doc.serial
        if "text" in ch:
            t = ch["text"].replace("\r\n", "\n") if "\r\n" not in old[z["fpath"]] else ch["text"]
            doc = Zone(t, z["name"])
            bad = next((i for i in doc.items if i.kind == "invalid"), None)
            if bad:
                raise ZoneError(f"cannot read this line: {bad.raw.strip()}")
            if not doc.soa:
                raise ZoneError("the zone must contain a SOA record")
        else:
            doc.apply(ch.get("ops", []))
        if doc.text() == old[z["fpath"]] and not ch.get("bump"):
            continue
        if doc.serial == serial:
            doc.bump_serial()
        new[z["fpath"]] = doc.text()
        touched.append({"name": z["name"], "klass": z["klass"], "view": z["view"]})
        if conffile.has_dynamic(z["options"]):
            freeze.append({"name": z["name"], "klass": z["klass"], "view": z["view"]})
        checks.append((z["name"], z["fpath"]))

    for path, ch in (req.get("conf") or {}).items():
        t = text_of(path)
        if ch.get("sha") and ch["sha"] != files[path]["sha"]:
            raise Conflict([path])
        new[path] = ch["text"] if "text" in ch else conffile.apply(t, ch.get("ops", []))
        conffile.parse(new[path])
        conf_changed |= new[path] != old[path]

    if req.get("files"):                                        # zone files that come back together with their statements
        used = {resolve(z["file"], zone_dir): z["name"] for p, t in [(p, text_of(p)) for p, f in files.items() if f["kind"] == "conf" and f["writable"]]
                for z in conffile.zones(t) if z["type"] in ("master", "hint", "redirect") and z["file"]}
        for path, t in req["files"].items():
            if path in used:
                old[path], new[path], enc[path] = None, t["text"], t["encoding"]
                checks.append((used[path], path))

    # deletions first (their paths refer to the stored state), last statement first
    rem = sorted(((zone_row(db, r["id"]), r) for r in req.get("remove") or []), key=lambda x: x[0]["path"], reverse=True)
    for z, r in rem:
        if (req.get("conf") or {}).get(z["cpath"]):
            raise ZoneError("publish configuration changes and zone removal separately")
        new[z["cpath"]] = conffile.op_delete(text_of(z["cpath"]), z["path"])
        conf_changed = True
        if r.get("delete_file") and z["fpath"]:
            if db.one("SELECT COUNT(*) n FROM zones WHERE file_id=%s", z["file_id"])["n"] == 1:
                deletes.append(z["fpath"])

    for c in req.get("create") or []:
        name, zt = c["name"].strip().lower(), c["type"]
        name = name.rstrip(".") or "."
        if not NAME_RE.match(name) or zt not in TYPES:
            raise ZoneError(f"invalid zone name {name!r}")
        view = c.get("view", "")
        if db.one("SELECT 1 FROM zones WHERE LOWER(name)=%s AND view=%s", name, view):
            raise ZoneError(f"zone {name} already exists")
        conf = cfg.named_conf
        fname = ""
        if zt in ("master", "slave", "stub", "mirror", "hint", "redirect"):
            fname = (c.get("file") or "").strip() or ("slaves/" if zt in ("slave", "stub", "mirror") else "") + default_filename(name)
            if not re.fullmatch(r"[A-Za-z0-9_@+][A-Za-z0-9._@+/-]*", fname) or ".." in fname:
                raise ZoneError(f"invalid file name {fname!r}")
        stmt = zone_statement(db, name, zt, fname, c.get("options") or [])
        t = text_of(conf)
        parent = []
        if view:
            st = conffile.parse(t)
            parent = [next(k for k, s in enumerate(st) if s.key == "view" and s.arg(1) == view)]
        new[conf] = conffile.op_add(t, parent, stmt)
        conf_changed = True
        if zt in ("master", "redirect", "hint"):
            path = resolve(fname, zone_dir)
            if path in files or path in new:
                raise ZoneError(f"{path} is already used by another zone")
            from datetime import date
            t = c.get("content") or template_text(db, name, dotted(c.get("mname") or "ns." + name),
                                                  dotted(c.get("rname") or "admin." + name), date.today().strftime("%Y%m%d") + "01")
            t = t if t.endswith("\n") else t + "\n"
            doc = Zone(t, name)
            for k, i in enumerate(doc.items, 1):
                i.id = k
            doc.apply(c.get("ops") or [])
            old[path], new[path], enc[path] = None, doc.text(), "utf-8"
            checks.append((name, path))

    changed = {p: t for p, t in new.items() if t != old[p]}
    for p, t in changed.items():
        if enc[p] == "latin-1":
            try:
                t.encode("latin-1")
            except UnicodeEncodeError:
                enc[p] = "utf-8"
    own, flush = [], []
    if conf_changed:
        dyn = {(z["name"], z["klass"], z["view"]) for z in dynamic_zones(db)}
        flush = [{"name": n, "klass": k, "view": v} for n, k, v in sorted(dyn)]
        for path in files | new:
            if files.get(path, {}).get("kind") == "conf":
                own += [resolve(z["file"], zone_dir) for z in conffile.zones(text_of(path)) if z["type"] == "master" and z["file"] and conffile.has_dynamic(z["options"])]
    return {"files": changed, "old": old, "enc": enc, "touched": touched, "freeze": freeze, "own": own, "flush": flush, "conf": conf_changed,
            "checks": [c for c in checks if c[1] in changed], "delete": deletes, "directory": zone_dir}


def ensure_no_drift(db: DB, paths, snap: dict) -> None:
    disk = {f["path"]: f["sha"] for f in snap["files"]}
    known = db.files()
    bad = [p for p in paths if p in known and disk.get(p) != known[p]["sha"]]
    if bad:
        raise Conflict(bad)


def preview(db: DB, req: dict) -> dict:
    lock(db, 20)
    snap = absorb(db, True)["snap"]
    p = plan(db, req)
    ensure_no_drift(db, p["files"], snap)
    checks = []
    for name, path in p["checks"]:
        r = agent.call("check_zone", name=name, content=p["files"][path], encoding=p["enc"][path])
        checks.append({"name": name, **r})
    main = cfg.named_conf
    for path in p["files"]:
        if path == main:
            r = agent.call("check_conf_text", content=p["files"][path], encoding=p["enc"][path])
            checks.append({"name": path, **r})
    return {"files": [{"path": f, "diff": udiff(p["old"][f] or "", t, f), "new": p["old"][f] is None} for f, t in p["files"].items()],
            "delete": p["delete"], "checks": checks, "ok": all(c["ok"] for c in checks)}


def publish(db: DB, req: dict, user: str, source: str = "ui") -> dict:
    lock(db, 20)
    snap = absorb(db, True)["snap"]
    p = plan(db, req)
    if not p["files"] and not p["delete"]:
        return {"files": [], "reload": {"ok": True, "output": ""}, "check": []}
    ensure_no_drift(db, p["files"], snap)
    known = db.files()
    message = (req.get("message") or "").strip()
    change = db.change(user, source, message)
    for path, text in p["files"].items():
        kind = known[path]["kind"] if path in known else "zone"
        zone = known[path]["zone"] if path in known else next((n for n, q in p["checks"] if q == path), "")
        h = sha(text, p["enc"][path])
        db.save_file(path, kind, zone, text, p["enc"][path], h, True, None if path in known else 10_000)
        db.version(change, path, kind, p["enc"][path], h, text, p["old"][path])
    for path in p["delete"]:
        k = known[path]
        db.version(change, path, k["kind"], k["encoding"], "", None, db.render(k))
        db.x("DELETE FROM files WHERE id=%s", k["id"])
    db.rebuild_zones(p["directory"], resolve)
    for k in db.q("SELECT f.* FROM files f LEFT JOIN zones z ON z.file_id=f.id WHERE f.kind='zone' AND z.id IS NULL"):
        db.version(change, k["path"], "zone", k["encoding"], "", None, db.render(k))     # its zone is gone, the file stays on the disk
        db.x("DELETE FROM files WHERE id=%s", k["id"])
    left = [x for x in unraised(db) if x not in p["files"]]
    db.x("REPLACE INTO settings (k, v) VALUES ('unraised', %s)", json.dumps(left))
    # the database transaction is committed only after the files are safely in place
    res = agent.call("apply", files={f: {"content": t, "encoding": p["enc"][f], "expect": known[f]["sha"] if f in known else None}
                                     for f, t in p["files"].items()},
                     delete=p["delete"], freeze=p["freeze"], own=p["own"], flush=p["flush"], reload="all" if p["conf"] else p["touched"])
    return {"files": list(p["files"]), "change": change, **res}


# --------------------------------------------------------------- health

def secondaries(options: dict) -> list[str]:
    out = []
    for k in ("allow-transfer", "also-notify"):
        for w in re.findall(r"[^\s{};]+", options.get(k, "")):
            try:
                a = str(ipaddress.ip_address(w))
            except ValueError:
                continue
            if a not in out:
                out.append(a)
    return out


def shown(name: str, fqdn: str, zone: str) -> str:
    """Absolute owner with the letter case used in the file."""
    full = name if name.endswith(".") else f"{name}.{dotted(zone)}"
    return full if full.lower() == fqdn else fqdn


def health(db: DB) -> list[dict]:
    """Findings about the content. Each may carry ready made operations to fix it."""
    zs = [dict(z, options=json.loads(z["options"])) for z in db.q(
        "SELECT z.*, c.path cpath FROM zones z JOIN files c ON c.id=z.conf_file_id WHERE z.type='master' AND z.file_id IS NOT NULL ORDER BY z.pos")
        if not z["cpath"].endswith(BUILTIN_FILES)]
    recs, by_name, names = [], {}, set()
    for z in zs:
        z["fq"] = dotted(z["name"])
        for r in db.q("SELECT id, name, fqdn, ttl, rtype, rdata FROM records WHERE file_id=%s AND kind='record' ORDER BY pos", z["file_id"]):
            r["zone"], r["shown"] = z, shown(r["name"], r["fqdn"], z["name"])
            recs.append(r)
            by_name.setdefault((z["view"], r["fqdn"]), {}).setdefault(r["rtype"], []).append(r)
            names.add((z["view"], r["fqdn"]))
    out = []

    def add(code, level, r=None, **kw):
        z = kw.pop("zone", None) or (r and r["zone"])
        out.append({"code": code, "level": level, "zone": z["name"] if z else "", "zone_id": z["id"] if z else None,
                    "record": r["id"] if r else None, "name": r["shown"].rstrip(".") if r else "", "type": r["rtype"] if r else "", **kw})

    def zone_for(fq, view):
        best = None
        for z in zs:
            if z["view"] == view and (fq == z["fq"] or fq.endswith("." + z["fq"])) and (not best or len(z["fq"]) > len(best["fq"])):
                best = z
        return best

    def rel(fq, z):
        return "@" if fq.lower() == z["fq"] else fq[: -len(z["fq"]) - 1]

    ptrs = {}
    for r in recs:
        if r["rtype"] == "PTR":
            ptrs.setdefault((r["zone"]["view"], r["fqdn"]), []).append(r)
    cname_of = lambda v, n: by_name.get((v, n), {}).get("CNAME")
    ips: dict = {}
    for r in recs:
        z, v = r["zone"], r["zone"]["view"]
        t, rd = r["rtype"], r["rdata"]
        if t in ("A", "AAAA"):
            try:
                ip = ipaddress.ip_address(rd.split()[0])
            except ValueError:
                continue
            ips.setdefault((v, ip), []).append(r)
        elif t == "PTR":
            tgt = absolute(rd.split()[0], z["fq"])
            tshow = rd.split()[0] if rd.split()[0].endswith(".") else tgt
            m = re.match(r"^((?:\d+\.){4})in-addr\.arpa\.$", r["fqdn"])
            m6 = re.match(r"^((?:[0-9a-f]\.){32})ip6\.arpa\.$", r["fqdn"])
            if not (m or m6):
                continue
            ip = ipaddress.ip_address(".".join(m[1].strip(".").split(".")[::-1])) if m else \
                ipaddress.IPv6Address(int(m6[1].replace(".", "")[::-1], 16))
            tz = zone_for(tgt, v)
            if not tz:
                continue
            fam = "A" if ip.version == 4 else "AAAA"
            rs = by_name.get((v, tgt), {})
            if fam not in rs and "CNAME" not in rs:
                near = [x for x in recs if x["rtype"] == fam and x["zone"]["view"] == v and x["rdata"].split()[0].lower() == str(ip)
                        or x["rtype"] == fam and _ip(x["rdata"]) == ip]
                if near:
                    add("ptr_typo", "error", r, value=str(ip), target=tgt.rstrip("."), other=near[0]["shown"].rstrip("."),
                        fix={"zone_id": z["id"], "ops": [{"op": "update", "id": r["id"], "rdata": near[0]["shown"]}]})
                else:
                    add("ptr_dangling", "warn", r, value=str(ip), target=tgt.rstrip("."),
                        fix={"zone_id": tz["id"], "ops": [{"op": "add", "name": rel(tshow, tz), "rtype": fam, "rdata": str(ip)}]})
            elif fam in rs and all(_ip(x["rdata"]) != ip for x in rs[fam]) and not tgt.startswith("gw."):
                add("ptr_mismatch", "warn", r, value=str(ip), target=tgt.rstrip("."), other=", ".join(x["rdata"] for x in rs[fam]))
        elif t in ("CNAME", "MX", "NS", "SRV", "DNAME"):
            p = rd.split()
            tgt = absolute(p[-1], z["fq"])
            tz = zone_for(tgt, v)
            if tgt == "." or not tz or t == "DNAME":
                pass
            elif (v, tgt) not in names and not (v, "*." + tgt.split(".", 1)[1]) in names:
                add("target_missing", "error", r, target=tgt.rstrip("."))
            elif t in ("MX", "NS", "SRV") and cname_of(v, tgt):
                add("target_cname", "warn", r, target=tgt.rstrip("."))
            if t == "CNAME" and any(k not in ("CNAME", "RRSIG", "NSEC", "KEY") for k in by_name[(v, r["fqdn"])]):
                add("cname_conflict", "error", r)
        elif t == "TXT" and re.search(r"^\"?v=spf1", rd):
            n = len(re.findall(r"\b(?:include:|redirect=|a\b|mx\b|exists:|ptr\b)", rd))
            if n > 10:
                add("spf_lookups", "warn", r, value=n)
        elif t == "SOA":
            p = rd.split()
            sec = [ttl_seconds(x) for x in p[3:7]]
            if len(sec) == 4 and sec[1] < 60:
                add("soa_retry", "info", r, value=p[4],
                    fix={"zone_id": z["id"], "ops": [{"op": "update", "id": r["id"], "rdata": " ".join(p[:4] + ["15m"] + p[5:])}]})
    for (v, ip), rs in ips.items():
        rn = ip.reverse_pointer + "."
        rz = zone_for(rn, v)
        if rz and (v, rn) not in ptrs:
            add("ptr_missing", "warn", rs[0], value=str(ip),
                fix={"zone_id": rz["id"], "ops": [{"op": "add", "name": rel(rn, rz), "rtype": "PTR", "rdata": rs[0]["shown"]}]})
        uniq = {r["fqdn"] for r in rs}
        if len(uniq) > 1:
            add("ip_shared", "info", rs[0], value=str(ip), names=sorted({r["shown"].rstrip(".") for r in rs}))
    for z in zs:
        sec, notify = secondaries({"allow-transfer": z["options"].get("allow-transfer", "")}), secondaries({"also-notify": z["options"].get("also-notify", "")})
        nss = {absolute(r["rdata"].split()[0], z["fq"]) for r in recs if r["zone"] is z and r["rtype"] == "NS" and r["fqdn"] == z["fq"]}
        ns_ips = {str(_ip(x["rdata"])) for n in nss for f in ("A", "AAAA") for x in by_name.get((z["view"], n), {}).get(f, [])}
        miss = [i for i in sec if i not in notify and i not in ns_ips]
        if miss and z["options"].get("notify", "yes") != "no":
            add("notify_missing", "warn", zone=z, value=", ".join(miss))
    rank = {"error": 0, "warn": 1, "info": 2}
    return sorted(out, key=lambda x: (rank[x["level"]], x["code"]))


def _ip(s: str):
    try:
        return ipaddress.ip_address(s.split()[0])
    except (ValueError, IndexError):
        return None


def ttl_seconds(t: str) -> int:
    mul = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800, "": 1}
    return sum(int(n) * mul[u.lower()] for n, u in re.findall(r"(\d+)([smhdwSMHDW]?)", t))
