"""HTTP API and static files. Runs unprivileged behind nginx on a unix socket."""
from __future__ import annotations

import base64
import contextlib
import csv
import functools
import hashlib
import hmac
import io
import json
import os
import re
import secrets
import tarfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import date, datetime

import pymysql
from starlette.applications import Starlette
from starlette.concurrency import run_in_threadpool
from starlette.requests import Request
from starlette.responses import FileResponse, Response
from starlette.routing import Mount, Route
from starlette.staticfiles import StaticFiles

from . import __version__, agent, backup as backups, changes, cloud, conffile, core, dhcp, ipam, keys, qlog, release, related, remote, routeros, scan, targets, tools, updates
from .config import cfg
from .store import connect, version_text
from .webglobe import CloudError
from .zonefile import Zone, ZoneError, clean_rdata, dotted

STATIC = os.path.join(os.path.dirname(__file__), "static")
ROLES = {"viewer": 0, "editor": 1, "admin": 2}
COOKIE = "__Host-aerie"
FAILS: dict[str, list[float]] = {}


class ApiError(Exception):
    def __init__(self, msg, status=400, **extra):
        super().__init__(msg)
        self.status, self.extra = status, extra


def js(o, status=200):
    def d(x):
        if isinstance(x, datetime):
            return x.isoformat() + "Z"
        raise TypeError(type(x))
    return Response(json.dumps(o, default=d, ensure_ascii=False, separators=(",", ":")), status, media_type="application/json")


# ----------------------------------------------------------------- accounts

def hash_pw(pw: str) -> str:
    salt = secrets.token_bytes(16)
    return "scrypt$" + salt.hex() + "$" + hashlib.scrypt(pw.encode(), salt=salt, n=2 ** 15, r=8, p=1, maxmem=2 ** 26).hex()


def check_pw(pw: str, h: str) -> bool:
    try:
        _, salt, want = h.split("$")
        return hmac.compare_digest(hashlib.scrypt(pw.encode(), salt=bytes.fromhex(salt), n=2 ** 15, r=8, p=1, maxmem=2 ** 26).hex(), want)
    except ValueError:
        return False


DUMMY = hash_pw("x")


def client_ip(req: Request) -> str:
    return req.headers.get("x-real-ip", "")[:64] or (req.client.host if req.client else "")


def session(req: Request) -> dict | None:
    tok = req.cookies.get(COOKIE)
    if not tok:
        return None
    h = hashlib.sha256(tok.encode()).hexdigest()
    with connect() as db:
        u = db.one("SELECT u.id, u.name, u.role, u.prefs, s.seen < UTC_TIMESTAMP() - INTERVAL 1 MINUTE AS stale FROM sessions s JOIN users u ON u.id=s.user_id "
                   "WHERE s.token=%s AND u.active AND s.seen > UTC_TIMESTAMP() - INTERVAL %s HOUR", h, cfg.session_hours)
        if u and u.pop("stale"):
            db.x("UPDATE sessions SET seen=UTC_TIMESTAMP() WHERE token=%s", h)
    return u


def api(role: str | None = "viewer", body: bool = False):
    """Authentication, CSRF protection, JSON bodies and error handling in one place."""
    def deco(fn):
        @functools.wraps(fn)
        async def wrap(req: Request):
            try:
                if req.method not in ("GET", "HEAD") and req.headers.get("x-aerie") != "1":
                    raise ApiError("missing request header", 403)
                data = None
                if body:
                    if int(req.headers.get("content-length") or 0) > 48 * 1024 * 1024:
                        raise ApiError("the request is too large", 413)
                    try:
                        data = json.loads(await req.body() or b"{}")
                    except ValueError:
                        raise ApiError("invalid JSON") from None
                    if not isinstance(data, dict):
                        raise ApiError("invalid JSON")

                def work():
                    if role is not None:
                        u = session(req)
                        if not u:
                            raise ApiError("login required", 401)
                        if ROLES[u["role"]] < ROLES[role]:
                            raise ApiError("your account does not allow this", 403)
                        req.state.user = u
                    r = fn(req, data) if body else fn(req)
                    return r if isinstance(r, Response) else js(r)
                return await run_in_threadpool(work)
            except ApiError as e:
                return js({"error": str(e), **e.extra}, e.status)
            except core.Conflict as e:
                return js({"error": "files were changed on disk", "code": "drift", "paths": e.paths}, 409)
            except agent.AgentError as e:
                m = str(e)
                return js({"error": m, **({"code": "drift"} if m.startswith("conflict:") else {})}, 409 if m.startswith("conflict:") else 422)
            except routeros.Untrusted as e:
                return js({"error": str(e), "code": "untrusted", "cert": e.cert, "changed": e.changed}, 409)
            except (ZoneError, CloudError, ipam.IpamError, keys.KeyError_, backups.BackupError, remote.RemoteError, targets.TargetError, release.ReleaseError, scan.ScanError, qlog.LogError, conffile.ConfError, tools.ToolError, routeros.RouterError) as e:
                return js({"error": str(e)}, 422)
            except (KeyError, TypeError) as e:
                import traceback
                traceback.print_exc()
                return js({"error": f"incomplete request ({e})"}, 400)
            except pymysql.err.OperationalError as e:
                if e.args and e.args[0] < 2000 and e.args[0] not in (1040, 1044, 1045, 1049, 1698):
                    print("SQL error", e.args, flush=True)
                    return js({"error": "internal database error"}, 500)
                return js({"error": f"the database is not available: {e.args[-1]}"}, 503)
            except Exception as e:                              # noqa: BLE001
                import traceback
                traceback.print_exc()
                return js({"error": f"internal error: {type(e).__name__}"}, 500)
        return wrap
    return deco


@api(None, body=True)
def login(req, d):
    ip, name, pw = client_ip(req), str(d.get("name", ""))[:64], str(d.get("password", ""))[:1024]
    now = time.time()
    a = dhcp.addr(ip)
    src = dhcp.net64(a) if a and a.version == 6 else ip             # one IPv6 client has a whole /64
    for key in [k for k, v in FAILS.items() if now - v[-1] >= 900]:
        FAILS.pop(key, None)
    recent = lambda key: sum(now - t < 900 for t in FAILS.get(key, []))
    with connect() as db:
        # strangers guessing a name must not lock out its owner, who has signed in from the same address before
        known = db.one("SELECT 1 x FROM audit WHERE user=%s AND ip=%s AND action='login' LIMIT 1", name, ip)
        if recent(src) >= 10 or not known and recent("u:" + name) >= 10:
            raise ApiError("too many attempts, try again in 15 minutes", 429, code="throttled")
        u = db.one("SELECT * FROM users WHERE name=%s AND active", name)
        if not check_pw(pw, u["password"] if u else DUMMY) or not u:
            FAILS.setdefault(src, []).append(now), FAILS.setdefault("u:" + name, []).append(now)
            db.audit(name, ip, "login.failed")
            db.conn.commit()
            raise ApiError("wrong name or password", 401, code="badlogin")
        FAILS.pop(src, None)
        tok = secrets.token_urlsafe(32)
        db.x("DELETE FROM sessions WHERE seen < UTC_TIMESTAMP() - INTERVAL %s HOUR", cfg.session_hours)
        db.x("INSERT INTO sessions (token, user_id, ip, agent) VALUES (%s,%s,%s,%s)", hashlib.sha256(tok.encode()).hexdigest(), u["id"], ip,
             req.headers.get("user-agent", "")[:255])
        db.x("UPDATE users SET last_login=UTC_TIMESTAMP() WHERE id=%s", u["id"])
        db.audit(name, ip, "login")
        new = updates.newest(db) if u["role"] == "admin" else ""
        look = ipam.look(db)
    r = js({"name": u["name"], "role": u["role"], "prefs": json.loads(u["prefs"]), "version": __version__, "update": new, "look": look})
    r.set_cookie(COOKIE, tok, secure=True, httponly=True, samesite="strict", path="/", max_age=cfg.session_hours * 3600)
    return r


@api()
def logout(req):
    with connect() as db:
        db.x("DELETE FROM sessions WHERE token=%s", hashlib.sha256(req.cookies[COOKIE].encode()).hexdigest())
    r = js({"ok": True})
    r.delete_cookie(COOKIE, path="/", secure=True, httponly=True, samesite="strict")
    return r


@api()
def me(req):
    u = req.state.user
    with connect() as db:
        new = updates.newest(db) if u["role"] == "admin" else ""
        look, bad = ipam.look(db), u["role"] == "admin" and remote.trouble(db)
    return {"name": u["name"], "role": u["role"], "prefs": json.loads(u["prefs"]), "version": __version__, "update": new, "look": look, "backup": bad}


def need_pw(p: str) -> str:
    if len(p) < 10:
        raise ApiError("the password must have at least 10 characters", code="shortpw")
    return p


@api(body=True)
def me_save(req, d):
    u = req.state.user
    with connect() as db:
        if "prefs" in d:
            p = {k: str(v)[:40] for k, v in d["prefs"].items() if k in ("lang", "theme")}
            db.x("UPDATE users SET prefs=%s WHERE id=%s", json.dumps(p), u["id"])
        if "password" in d:
            if not check_pw(str(d.get("old", "")), db.one("SELECT password FROM users WHERE id=%s", u["id"])["password"]):
                raise ApiError("the current password is wrong", code="badpw")
            db.x("UPDATE users SET password=%s WHERE id=%s", hash_pw(need_pw(str(d["password"]))), u["id"])
            db.x("DELETE FROM sessions WHERE user_id=%s AND token<>%s", u["id"], hashlib.sha256(req.cookies[COOKIE].encode()).hexdigest())
            db.audit(u["name"], client_ip(req), "password.changed")
    return {"ok": True}


@api("admin")
def users(req):
    with connect() as db:
        return {"users": db.q("SELECT id, name, role, active, created, last_login FROM users ORDER BY name"),
                "audit": db.q("SELECT created, user, ip, action, detail FROM audit ORDER BY id DESC LIMIT 200")}


@api("admin", body=True)
def user_save(req, d):
    uid = req.path_params.get("id")
    if "role" in d and d["role"] not in ROLES:
        raise ApiError("unknown role")
    with connect() as db:
        if uid is None:
            if not re.fullmatch(r"[A-Za-z0-9._@-]{2,64}", d.get("name", "")):
                raise ApiError("use 2 to 64 letters, digits, dots or dashes for the name", code="badname")
            if db.one("SELECT 1 FROM users WHERE name=%s", d["name"]):
                raise ApiError("this name is already taken", code="taken")
            db.x("INSERT INTO users (name, password, role) VALUES (%s,%s,%s)", d["name"], hash_pw(need_pw(d.get("password", ""))), d.get("role", "viewer"))
            db.audit(req.state.user["name"], client_ip(req), "user.created", d["name"])
            return {"ok": True}
        u = db.one("SELECT * FROM users WHERE id=%s", uid)
        if not u:
            raise ApiError("user not found", 404)
        gone = d.get("delete") or d.get("active") is False or d.get("role", "admin") != "admin"
        if u["role"] == "admin" and gone and db.one("SELECT COUNT(*) n FROM users WHERE role='admin' AND active")["n"] < 2:
            raise ApiError("at least one active administrator must remain", code="lastadmin")
        if d.get("delete"):
            db.x("DELETE FROM users WHERE id=%s", uid)
        else:
            if "role" in d:
                db.x("UPDATE users SET role=%s WHERE id=%s", d["role"], uid)
            if "active" in d:
                db.x("UPDATE users SET active=%s WHERE id=%s", bool(d["active"]), uid)
            if d.get("password"):
                db.x("UPDATE users SET password=%s WHERE id=%s", hash_pw(need_pw(d["password"])), uid)
            if d.get("password") or d.get("active") is False:
                db.x("DELETE FROM sessions WHERE user_id=%s", uid)
        db.audit(req.state.user["name"], client_ip(req), "user.deleted" if d.get("delete") else "user.changed", u["name"])
    return {"ok": True}


# -------------------------------------------------------------------- zones

BUILTIN = "%named.rfc1912.zones"


def ttl_key(name: str, view: str = "", public: bool = False) -> str:
    """By name, so that it survives a zone that is removed and added again."""
    return ("webglobe:" if public else f"{view or ''}:") + name.lower()


@api("editor", body=True)
def zone_ttl(req, d):
    """TTL that is filled in for new records of one zone. Nothing in DNS changes."""
    zid, ttl = str(d.get("zone") or ""), str(d.get("ttl") or "").strip().lower()
    with connect() as db:
        pub = zid[:1] == "c"
        z = cloud.zone_row(db, zid) if pub else core.zone_row(db, int(zid) if zid.isdigit() else 0)
        n = cloud.seconds(ttl)
        db.conn.begin()
        db.q("SELECT v FROM settings WHERE k='ttls' FOR UPDATE")
        l, k = backups.get(db, "ttls", {}), ttl_key(z["name"], z.get("view") or "", pub)
        l.pop(k, None)
        if ttl:
            l[k] = n if pub else ttl
        backups.put(db, "ttls", l)
        db.audit(req.state.user["name"], client_ip(req), "zone.ttl", f"{z['name']}{' (Webglobe)' if pub else ''}: {l.get(k, '-')}")
        return {"ttl": l.get(k, "")}


def zone_list(db) -> list[dict]:
    ttls = backups.get(db, "ttls", {})
    r = db.q("SELECT z.id, z.name, z.view, z.klass, z.type, z.file, z.serial, z.records, z.options, z.file_id, f.path fpath, f.writable, f.updated, "
             "c.path LIKE %s AS builtin FROM zones z JOIN files c ON c.id=z.conf_file_id LEFT JOIN files f ON f.id=z.file_id ORDER BY z.pos", BUILTIN)
    for z in r:
        o = json.loads(z.pop("options"))
        z["prefill"] = ttls.get(ttl_key(z["name"], z["view"] or ""), "")
        z["builtin"] = bool(z["builtin"]) or z["name"] == "."
        z["secondaries"] = core.secondaries(o) if z["type"] == "master" else []
        z["dnssec"] = o.get("dnssec-policy", "").strip('"') not in ("", "none")
        if z["type"] == "forward":
            z["forwarders"] = re.findall(r"[^\s{};]+", o.get("forwarders", ""))
        if z["type"] in ("slave", "stub", "mirror"):
            z["primaries"] = re.findall(r"[^\s{};]+", o.get("masters", o.get("primaries", "")))
    return r


@api()
def zones(req):
    with connect() as db:
        return {"zones": zone_list(db)}


@api()
def zone_get(req):
    with connect() as db:
        z = core.zone_row(db, req.path_params["id"])
        if z["fpath"] and conffile.has_dynamic(z["options"]):
            if core.lock(db):
                core.absorb(db, True)
            core.unlock(db)
            z = core.zone_row(db, z["id"])
        out = {k: z[k] for k in ("id", "name", "view", "klass", "type", "file", "fpath", "cpath", "serial", "options", "path")}
        out["secondaries"] = core.secondaries(z["options"]) if z["type"] == "master" else []
        out["editable"] = False
        if z["fpath"]:
            f = db.files()[z["fpath"]]
            doc = db.load_zone(f)
            out.update(sha=f["sha"], items=[i.public(doc.zone) for i in doc.items], editable=bool(f["writable"]) and z["type"] == "master")
        out["conf_sha"] = db.files()[z["cpath"]]["sha"]
        if ROLES[req.state.user["role"]] < 2:
            out.pop("options"), out.pop("path")
        return out


@api()
def zone_text(req):
    with connect() as db:
        z = core.zone_row(db, req.path_params["id"])
        if z["fpath"]:
            return {"text": db.render(db.files()[z["fpath"]]), "sha": db.files()[z["fpath"]]["sha"]}
    if z["type"] in ("slave", "mirror") and z["file"]:
        r = agent.call("dump_zone", zone={"name": z["name"], "file": z["file"]})
        doc = Zone(r["text"], z["name"])
        return {"text": r["text"], "items": [dict(i.public(doc.zone), id=k) for k, i in enumerate(doc.items)], "readonly": True}
    raise ApiError("this zone type has no records here", 404)


def _limits(u: dict, d: dict) -> None:
    if ROLES[u["role"]] < 2 and (d.get("conf") or d.get("files") or d.get("create") or d.get("remove")):
        raise ApiError("only an administrator can change the server configuration", 403)


@api("editor", body=True)
def preview(req, d):
    _limits(req.state.user, d)
    with connect() as db:
        return core.preview(db, d)


@api("editor", body=True)
def publish(req, d):
    _limits(req.state.user, d)
    u = req.state.user["name"]
    with connect() as db:
        r = core.publish(db, d, u)
        db.audit(u, client_ip(req), "publish", ", ".join(os.path.basename(f) for f in r["files"]))
        if d.get("conf"):
            qlog.WAKE.set()                                      # the collection may have just been turned on
        return r


@api()
def drift(req):
    with connect() as db:
        r = core.absorb(db) if core.lock(db) else {"drift": [], "problems": [], "snap": {"files": []}}
        core.unlock(db)
        res, snap = r["drift"], r["snap"]
        known, disk = db.files(), {f["path"]: f for f in snap["files"]}
        full = req.query_params.get("full") and ROLES[req.state.user["role"]] >= 1
        for d in res:
            if full and (d["kind"] == "zone" or req.state.user["role"] == "admin"):
                old = db.render(known[d["path"]]) if d["path"] in known else ""
                d["diff"] = core.udiff(old, disk[d["path"]]["content"] if d["path"] in disk else "", d["path"])
        last = db.one("SELECT id, user FROM changes ORDER BY id DESC LIMIT 1") or {"id": 0, "user": ""}
        wait = [z for z in db.q("SELECT z.id, z.name, f.path FROM zones z JOIN files f ON f.id=z.file_id WHERE z.type='master' ORDER BY z.pos") if z["path"] in core.unraised(db)]
        return {"drift": res, "problems": r["problems"], "refused": r.get("refused", []), "change": last["id"], "by": last["user"], "raise": wait,
                "conf_newer": req.state.user["role"] == "admin" and bool(agent.call("info").get("conf_newer")), "backup": req.state.user["role"] == "admin" and remote.trouble(db)}


@api("editor", body=True)
def drift_solve(req, d):
    u = req.state.user["name"]
    with connect() as db:
        if d.get("keep") == "raise":
            db.audit(u, client_ip(req), "serials.raise")
            return core.raise_serials(db, u)
        core.lock(db, 20)
        if d.get("keep") == "disk":
            r = core.sync(db, u, "manual", d.get("message", ""))
        elif d.get("keep") == "db":
            if req.state.user["role"] != "admin":
                raise ApiError("your account does not allow this", 403)
            r = core.write_from_db(db, u, d["paths"])
        else:
            raise ApiError("choose which version to keep")
        db.audit(u, client_ip(req), "sync." + d["keep"])
        return r


@api()
def search(req):
    q = req.query_params.get("q", "").strip().lower()
    if len(q) < 2:
        return {"results": []}
    like = "%" + re.sub(r"([%_\\])", r"\\\1", q) + "%"
    with connect() as db:
        r = db.q("SELECT r.id, z.id zone_id, z.name zone, r.fqdn, r.rtype, r.rdata, r.comment FROM records r JOIN zones z ON z.file_id=r.file_id "
                 "WHERE r.kind='record' AND (LOWER(r.fqdn) LIKE %s OR LOWER(r.rdata) LIKE %s OR LOWER(r.comment) LIKE %s) "
                 "ORDER BY (r.fqdn LIKE %s) DESC, LENGTH(r.fqdn), z.pos, r.pos LIMIT 60", like, like, like, like[1:])
        r += cloud.search(db, q)
    return {"results": r}


@api()
def names(req):
    """Names a record can point to, and whether the typed one exists; `exact` is null outside the zones managed here."""
    q = req.query_params.get("q", "").strip().lower().rstrip(".")[:255]
    like = "%" + re.sub(r"([%_\\])", r"\\\1", q) + "%"
    with connect() as db:
        l = db.q("SELECT LOWER(r.fqdn) name, GROUP_CONCAT(DISTINCT r.rtype ORDER BY r.rtype SEPARATOR ' ') types, MIN(CASE WHEN r.rtype IN ('A','AAAA') THEN r.rdata END) ip "
                 "FROM records r JOIN zones z ON z.file_id=r.file_id WHERE r.kind='record' AND z.type='master' AND r.rtype IN ('A','AAAA','CNAME') AND r.fqdn NOT LIKE %s "
                 "AND r.fqdn NOT LIKE '*%%' AND LOWER(r.fqdn) LIKE %s GROUP BY LOWER(r.fqdn) ORDER BY (LOWER(r.fqdn) LIKE %s) DESC, LENGTH(LOWER(r.fqdn)), LOWER(r.fqdn) LIMIT 60", "%.arpa.", like, like[1:])
        p, exact = q.split("."), None
        zone = lambda n: db.one("SELECT id FROM zones WHERE type='master' AND LOWER(name)=%s", n)
        if len(p) > 1 and any(zone(".".join(p[i:])) for i in range(len(p))):
            exact = bool(db.one("SELECT 1 FROM records WHERE kind='record' AND LOWER(fqdn) IN (%s, %s) LIMIT 1", q + ".", "*." + ".".join(p[1:]) + "."))
            up = [".".join(p[i:]) for i in range(len(p))]
            if not exact and any(not zone(n) and db.one("SELECT 1 FROM records WHERE kind='record' AND rtype='NS' AND LOWER(fqdn)=%s LIMIT 1", n + ".") for n in up):
                exact = None                                     # delegated to somebody else
    return {"names": l, "exact": exact}


@api()
def rrtypes_used(req):
    with connect() as db:
        return {r["rtype"]: r["n"] for r in db.q("SELECT rtype, COUNT(*) n FROM records WHERE kind='record' GROUP BY rtype ORDER BY n DESC")}


# ------------------------------------------------------------------- config

@api("admin")
def conf(req):
    with connect() as db:
        out = []
        for f in db.files().values():
            if f["kind"] == "conf":
                t = db.render(f)
                try:
                    tr = conffile.tree(t)
                except conffile.ConfError:
                    tr = []
                out.append({"path": f["path"], "sha": f["sha"], "writable": bool(f["writable"]), "text": t, "tree": tr})
        return {"files": out, "main": cfg.named_conf}


# --------------------------------------------------------------- TSIG keys

@api("admin")
def keys_view(req):
    with connect() as db:
        return keys.overview(db)


@api("admin", body=True)
def keys_change(req, d):
    """Creates, grants, revokes, replaces or removes a key; `preview` only shows the change."""
    u = req.state.user["name"]
    with connect() as db:
        core.lock(db, 20)
        core.absorb(db, True)
        r = keys.request(db, d)
        if d.get("preview"):
            return core.preview(db, r)
        r["message"] = d.get("message") or ""
        db.audit(u, client_ip(req), "key." + d["action"], str(d.get("name", ""))[:200])
        return core.publish(db, r, u)


@api("admin", body=True)
def keys_export(req, d):
    with connect() as db:
        r = keys.secret(db, d["name"], d.get("view", ""))
        db.audit(req.state.user["name"], client_ip(req), "key.export", r["name"])
        return r


@api("admin", body=True)
def keys_try(req, d):
    with connect() as db:
        k, z = keys.secret(db, d["name"], d.get("view", "")), core.zone_row(db, d["zone_id"])
    return keys.attempt(k, z["name"])


@api()
def grammar(req):
    return FileResponse(os.path.join(os.path.dirname(__file__), "grammar.json"), headers={"Cache-Control": "private, max-age=3600"})


# ---------------------------------------------------------- overview, health

@api()
def overview(req):
    with connect() as db:
        z = zone_list(db)
        last = changes.listing(db, req.state.user["role"] == "admin", limit=8)
        used = db.q("SELECT rtype, COUNT(*) n FROM records r JOIN zones z ON z.file_id=r.file_id JOIN files c ON c.id=z.conf_file_id WHERE r.kind='record' "
                    "AND c.path NOT LIKE %s AND z.name<>'.' GROUP BY rtype ORDER BY n DESC", BUILTIN)
    try:
        info = agent.call("info")
    except agent.AgentError as e:
        info = {"running": False, "error": str(e)}
    return {"zones": z, "changes": last, "types": used, "info": info}


@api()
def address(req):
    """Everything about one address: names, reverse records, the device behind it and records that depend on the names."""
    ip = dhcp.addr(req.query_params.get("ip", ""))
    if ip is None:
        raise ApiError("enter one address", 422)
    key, own, rev, rows = str(ip), [], [], []
    with connect() as db:
        for r in db.q("SELECT r.id, r.name, r.fqdn, r.ttl, r.rtype, r.rdata, r.comment, z.id zone_id, z.name zone FROM records r JOIN zones z ON z.file_id=r.file_id WHERE r.kind='record' "
                      "AND z.type='master' AND r.rtype IN ('A','AAAA','PTR','CNAME','DNAME','MX','SRV','NS') ORDER BY z.pos, r.pos"):
            z = dotted(r["zone"])
            full = core.shown(r["name"], r["fqdn"], r["zone"])
            rel = "@" if full.lower() == z.lower() else full[:-len(z) - 1] if full.lower().endswith("." + z.lower()) else full
            r = {**r, "name": rel, "fqdn": full}
            if r["rtype"] in ("A", "AAAA"):
                r["ip"] = str(dhcp.addr(r["rdata"].split()[0]))
                (own if r["ip"] == key else rows).append(r)
            elif r["rtype"] == "PTR":
                if dhcp.from_reverse(r["fqdn"]) == ip:
                    rev.append(r)
            else:
                t = r["rdata"].split()[{"MX": 1, "SRV": 3}.get(r["rtype"], 0):][:1]
                if t:
                    rows.append({**r, "target": t[0] if t[0].endswith(".") else f"{t[0]}.{z}"})
        names = {r["fqdn"].lower() for r in own}
        v = dhcp.view(db)
        dev = next((d for d in v["devices"] if any(x["ip"] == key and x["online"] for x in d["ips"])), None) or next((d for d in v["devices"] if any(x["ip"] == key for x in d["ips"])), None)
        lease = next((x for x in v["leases"] if x["ip"] == key and x["active"]), None) or next((x for x in v["leases"] if x["ip"] == key), None)
        since = int(time.time()) // 3600 - 24
        asked = db.one("SELECT COALESCE(SUM(n),0) n FROM qhour WHERE hour>=%s AND kind='c' AND k=%s", since, key)["n"]
        net = ipam.subnet_of(ipam.networks(db, v, {ip: {"a": own}}), ip)
        note = db.one("SELECT * FROM ipam_ips WHERE ip=%s", key)
        ptr = ip.reverse_pointer
        zones = [z for z in db.q("SELECT id, name FROM zones WHERE type='master' AND name LIKE %s", "%.arpa") if ptr.endswith("." + z["name"].lower())]
    other = [{"ip": r["ip"], "name": r["fqdn"].rstrip(".")} for r in rows if "ip" in r and r["fqdn"].lower() in names]
    seen = {x["ip"] for x in other}
    if dev and not dev["own"]:
        other += [{"ip": x["ip"], "name": ""} for x in dev["ips"] if x["ip"] not in seen | {key} and x.get("kind") != "random"]
    out = {"ip": key, "segments": dhcp.segments(v, dhcp.network(key)), "records": own, "ptr": rev, "reverse": max(zones, key=lambda z: len(z["name"]), default=None), "others": other,
           "refs": [{"rtype": r["rtype"], "name": r["fqdn"].rstrip("."), "target": r["target"].rstrip("."), "zone_id": r["zone_id"]} for r in rows if "target" in r and r["target"].lower() in names],
           "pool": ip.version == 4 and any(a <= int(ip) <= b for n in v["networks"] for a, b in n["_r"]), "asked": int(asked), "plan": note and {**note, "own": ipam.taken(note, "ip")}, "router_name": ipam.router_name(lease, dev and {"mac": dev["mac"], "name": dhcp.title(dev)}), "net": ipam.public(net), "device": None, "lease": None}
    if dev:
        x = next(x for x in dev["ips"] if x["ip"] == key)
        out["device"] = {**{k: dev[k] for k in ("key", "mac", "host", "comment", "identity", "model", "port", "own", "probe", "title", "vendor", "services", "random_mac")}, "title_text": dhcp.title(dev),
                         "online": x["online"], "last": x["last"], "kind": x.get("kind", ""), "via": x["src"]}
    if lease:
        out["lease"] = {k: lease[k] for k in ("host", "comment", "static", "active", "expires", "server", "mac")}
    return out


@api("editor", body=True)
def published(req, d):
    """Published values of records that the draft changes or deletes."""
    ids = [int(i) for i in d["ids"][:5000]]
    with connect() as db:
        l = db.q(f"SELECT r.id, r.name, r.fqdn, r.rtype, r.rdata, r.comment, z.name zone FROM records r JOIN zones z ON z.file_id=r.file_id WHERE r.kind='record' AND r.id IN ({', '.join(['%s'] * len(ids))})", *ids) if ids else []
    return {"records": [{"id": r["id"], "fqdn": core.shown(r["name"], r["fqdn"], r["zone"]), "rtype": r["rtype"], "rdata": r["rdata"], "comment": r["comment"]} for r in l]}


@api("editor", body=True)
def related_records(req, d):
    """What else belongs to records that are going to be deleted. Nothing is changed here."""
    items = [{"id": i.get("id"), "zone": str(i["zone"]), "fqdn": str(i["fqdn"]), "rtype": str(i["rtype"]), "rdata": str(i["rdata"])} for i in d["items"][:5000]]
    with connect() as db:
        if d.get("cloud"):
            return {"records": related.find(related.merged(cloud.related_rows(cloud.zone_row(db, d["cloud"])), d.get("draft") or {}), items)}
        rows = db.q("SELECT r.id, r.name, r.fqdn, r.rtype, r.rdata, r.comment, z.id zone_id, z.name zone FROM records r JOIN zones z ON z.file_id=r.file_id JOIN files f ON f.id=z.file_id "
                    "JOIN files c ON c.id=z.conf_file_id WHERE r.kind='record' AND z.type='master' AND f.writable=1 AND c.path NOT LIKE %s ORDER BY z.pos, r.pos", BUILTIN)
    for r in rows:
        z = dotted(r["zone"])
        r["fqdn"] = full = core.shown(r["name"], r["fqdn"], r["zone"])
        r["name"] = "@" if full.lower() == z.lower() else full[:-len(z) - 1] if full.lower().endswith("." + z.lower()) else full
    return {"records": related.find(related.merged(rows, d.get("draft") or {}), items)}


@api()
def ipmap(req):
    """Addresses in use: every IPv4 /24 and every IPv6 /64 with records, a reverse zone or devices."""
    import ipaddress
    nets: dict = {}
    six: dict = {}
    with connect() as db:
        for a, ptr, rid, zid, name in ipam.dns_rows(db):
            if a.version == 4:
                e = nets.setdefault(str(a).rsplit(".", 1)[0], {}).setdefault(int(a) & 255, {"a": [], "ptr": []})
            else:
                e = six.setdefault(dhcp.net64(a), {}).setdefault(a, {"a": [], "ptr": []})
            e["ptr" if ptr else "a"].append({"id": rid, "zone": zid, "name": name})
        rev = {r["name"].lower(): r["id"] for r in db.q("SELECT id, name FROM zones WHERE type='master' AND name LIKE %s", "%.arpa")}
        v = dhcp.view(db)
    rev6 = {}
    for name, zid in rev.items():                                 # empty but managed networks
        p = name.split(".")[:-2]
        if name.endswith(".in-addr.arpa") and len(p) == 3 and all(x.isdigit() for x in p):
            nets.setdefault(".".join(p[::-1]), {})
        elif name.endswith(".ip6.arpa") and len(p) == 16 and all(re.fullmatch("[0-9a-f]", x) for x in p):
            n = ipaddress.IPv6Address(int("".join(p[::-1]), 16) << 64)
            rev6[str(n)] = zid
            six.setdefault(str(n), {})
    extra = dhcp.for_map(v)
    for n, x in extra.items():                                    # networks known only to the router
        if x["leases"] or x["pools"] or x["arp"]:
            nets.setdefault(n, {})
    out = [{"net": n, "hosts": h, "segments": dhcp.segments(v, dhcp.network(n + ".0/24")), "dhcp": extra.get(n), "scan": v["_scans"].get(n), "reverse": rev.get(".".join(n.split(".")[::-1]) + ".in-addr.arpa")} for n, h in nets.items()]
    out.sort(key=lambda x: (-len(x["hosts"]), x["net"]))
    seen = dhcp.for_map6(v)
    for n in seen:
        six.setdefault(n, {})
    out6 = []
    for n, h in six.items():
        x = seen.get(n, {"hosts": {}, "temporary": 0})
        hosts = [{"ip": str(i), **h.get(i, {"a": [], "ptr": []}), "dev": x["hosts"].get(i)} for i in sorted({*h, *x["hosts"]})]
        out6.append({"net": n, "segments": dhcp.segments(v, dhcp.network(n + "/64")), "temporary": x["temporary"], "scan": v["_scans"].get(n), "reverse": rev6.get(n), "hosts": hosts})
    out6.sort(key=lambda x: (-sum(bool(i["a"] or i["ptr"]) for i in x["hosts"]), int(ipaddress.IPv6Address(x["net"]))))
    return {"nets": out, "nets6": out6}


@api()
def ipam_view(req):
    with connect() as db:
        return ipam.overview(db)


@api()
def ipam_net(req):
    with connect() as db:
        return ipam.show(db, req.query_params.get("net", ""), req.query_params.get("at", ""))


@api()
def ipam_free(req):
    p = req.query_params.get("prefix", "")
    with connect() as db:
        return {"free": ipam.free(db, req.query_params.get("net", ""), int(p) if p.isdigit() else 0)}


@api()
def ipam_refs(req):
    with connect() as db:
        return ipam.refs(db, req.query_params.get("net", "")[:60])


@api()
def ipam_check(req):
    with connect() as db:
        return ipam.check(db, req.query_params.get("net", ""), req.query_params.get("ip", "")[:60])


@api("admin", body=True)
def ipam_look(req, d):
    """The look of the IP plan is one for the whole application."""
    with connect() as db:
        look = ipam.save_look(db, d.get("look"))
        db.audit(req.state.user["name"], client_ip(req), "plan.look", look)
    return {"look": look}


@api("editor", body=True)
def ipam_save(req, d):
    """What people write into the plan. It never touches zones or routers."""
    act, u, r = req.path_params["act"], req.state.user["name"], None
    with connect() as db:
        if act == "net":
            r = {"net": ipam.save_net(db, d, u)}
        elif act == "remove":
            r = {"n": ipam.remove(db, d.get("net"), bool(d.get("inside"))), "net": d.get("net")}
        elif act == "split":
            r = {"n": ipam.split(db, d.get("net"), int(d["prefix"]), u), "net": d.get("net")}
        elif act == "ip":
            r = {"ip": ipam.save_ip(db, d, u)}
        elif act == "vlan":
            r = {"vid": ipam.save_vlan(db, d, u)}
        else:
            raise ApiError("not found", 404)
        db.audit(u, client_ip(req), "plan." + act + (".deleted" if act == "vlan" and d.get("delete") else ""), " ".join(f"{k}={x}" for k, x in r.items()))
    return r


@api()
def ipam_csv(req):
    net = req.query_params.get("net", "")
    with connect() as db:
        rows = ipam.table(db, net)
    b = io.StringIO()
    w = csv.writer(b, delimiter=";")
    w.writerow(ipam.HEAD)
    safe = lambda v: "'" + v if isinstance(v, str) and v[:1] in "=+-@" and v else v   # a spreadsheet must not run a text as a formula
    w.writerows([safe(v) for v in r] for r in rows)
    return attach(b.getvalue().encode("utf-8-sig"), f"ip-plan-{re.sub('[^0-9a-f]+', '-', net) + '-' if net else ''}{date.today()}.csv", "text/csv; charset=utf-8")


@api()
def secondary_state(req):
    """Compares serials on this server and its secondaries."""
    with connect() as db:
        zs = [z for z in zone_list(db) if z["type"] == "master" and not z["builtin"]]
    jobs = [(z["name"], s) for z in zs for s in [cfg.query_server, *z["secondaries"]]]
    with ThreadPoolExecutor(24) as ex:
        res = dict(zip(jobs, ex.map(lambda j: tools.soa_serial(j[1], j[0]), jobs)))
    return {"zones": [{"id": z["id"], "name": z["name"], "file": z["serial"], "primary": res[(z["name"], cfg.query_server)],
                       "secondaries": {s: res[(z["name"], s)] for s in z["secondaries"]}} for z in zs]}


@api()
def health(req):
    with connect() as db:
        rank = {"error": 0, "warn": 1, "info": 2}
        return {"findings": sorted(core.health(db) + dhcp.findings(db, dhcp.view(db)), key=lambda x: rank[x["level"]])}


@api()
def stats(req):
    return agent.call("stats")


# ----------------------------------------------------------------- mikrotik

@api()
def dhcp_view(req):
    with connect() as db:
        return dhcp.public(dhcp.view(db))


@api()
def scan_status(req):
    with connect() as db:
        return scan.status(db)


@api()
def scan_progress(req):
    return dict(scan.STATE)


@api("admin", body=True)
def scan_settings(req, d):
    with connect() as db:
        s = scan.settings(d, [n["net"] for n in scan.status(db)["nets"]])
        backups.put(db, "scan", s)
        scan.expire(db)
        db.audit(req.state.user["name"], client_ip(req), "scan.settings", json.dumps(s))
    return {"ok": True}


@api("editor", body=True)
def scan_run(req, d):
    nets = d.get("nets")
    with connect() as db:
        if nets is not None:
            known = {n["net"] for n in scan.status(db)["nets"]}
            if not isinstance(nets, list) or not nets or not set(map(str, nets)) <= known:   # only own networks can be scanned
                raise ApiError("this network cannot be scanned", 422)
        scan.start(nets)
        db.audit(req.state.user["name"], client_ip(req), "scan.run", ", ".join(nets or ["*"]))
    return {"ok": True}


@api("editor", body=True)
def scan_forget(req, d):
    ip = dhcp.addr(str(d.get("ip", "")))
    if not ip:
        raise ApiError("enter one address", 422)
    with connect() as db:
        scan.forget(db, str(ip))
        db.audit(req.state.user["name"], client_ip(req), "scan.forget", str(ip))
    return {"ok": True}


@api("editor", body=True)
def scan_stop(req, d):
    scan.STOP.set()
    return {"ok": True}


@api("admin")
def routers(req):
    with connect() as db:
        rs = db.q("SELECT id, name, host, port, mode, username, fingerprint, enabled, every, last_try, last_ok, error, identity, version, data FROM routers ORDER BY id")
    for r in rs:
        d = json.loads(r.pop("data") or "null") or {}
        r["counts"] = {k: len(d.get(k, [])) for k in ("servers", "networks", "leases", "arp", "neighbors6", "bindings6", "dns_static")} if d else None
        r["rights"], r["warnings"] = d.get("rights"), d.get("warnings", [])
    return {"routers": rs}


def router_input(db, d: dict, rid: int | None) -> dict:
    old = db.one("SELECT * FROM routers WHERE id=%s", rid) if rid else None
    if rid and not old:
        raise ApiError("the router no longer exists", 404)
    mode = d.get("mode", "api-ssl")
    if mode not in routeros.PORTS:
        raise ApiError("unknown connection type")
    r = {"host": tools.host(d.get("host", "")), "mode": mode, "port": tools.port(d.get("port") or routeros.PORTS[mode]), "username": str(d.get("username", "")).strip()[:100],
         "fingerprint": re.sub(r"[^0-9a-f]", "", str(d.get("fingerprint", "")).lower())[:64] if mode != "api" else ""}
    if not r["username"]:
        raise ApiError("enter the user name")
    if d.get("password"):
        r["secret"] = dhcp.seal(str(d["password"])[:500])
    elif old and (old["host"], old["port"], old["mode"], old["username"]) == (r["host"], r["port"], r["mode"], r["username"]):
        r["secret"] = old["secret"]
    else:                                                         # never send a stored password somewhere new
        raise ApiError("enter the password")
    r["name"] = str(d.get("name", "")).strip()[:64] or r["host"]
    r["every"] = int(d.get("every", 5))
    if r["every"] not in (0, 1, 5, 15, 60):
        raise ApiError("unknown interval")
    r["enabled"] = bool(d.get("enabled", True))
    return r


@api("admin", body=True)
def router_test(req, d):
    """Connects and reads without saving. An unknown certificate is reported before the password is sent."""
    with connect() as db:
        r = router_input(db, d, d.get("id"))
    with dhcp.client(r) as c:
        x = routeros.collect(c)
    res = (x["resource"] or [{}])[0]
    return {"identity": (x["identity"] or [{}])[0].get("name", ""), "version": f"{res.get('board-name', '')} {res.get('version', '')}".strip(), "rights": x["rights"],
            "warnings": x["warnings"], "counts": {k: len(x[k]) for k in ("servers", "networks", "leases", "arp", "neighbors6", "bindings6", "dns_static")}}


@api("admin", body=True)
def router_save(req, d):
    rid = req.path_params.get("id")
    with connect() as db:
        if d.get("delete"):
            old = db.one("SELECT name FROM routers WHERE id=%s", rid)
            db.x("DELETE FROM routers WHERE id=%s", rid)
            db.audit(req.state.user["name"], client_ip(req), "router.deleted", old["name"] if old else "")
            return {"ok": True}
        r = router_input(db, d, rid)
        if r["mode"] != "api" and len(r["fingerprint"]) != 64:
            raise ApiError("test the connection and confirm the certificate first")
        cols = ["name", "host", "port", "mode", "username", "secret", "fingerprint", "enabled", "every"]
        if rid:
            db.x(f"UPDATE routers SET {', '.join(c + '=%s' for c in cols)}, error='' WHERE id=%s", *[r[c] for c in cols], rid)
        else:
            rid = db.x(f"INSERT INTO routers ({', '.join(cols)}) VALUES ({', '.join(['%s'] * len(cols))})", *[r[c] for c in cols])
        db.audit(req.state.user["name"], client_ip(req), "router.saved", f"{r['name']} {r['host']}")
    return {"ok": True, "id": rid, "error": dhcp.refresh(rid) if r["enabled"] else ""}


@api("editor", body=True)
def router_read(req, d):
    """Reads all active routers now."""
    with connect() as db:
        ids = [r["id"] for r in db.q("SELECT id FROM routers WHERE enabled" + (" AND id=%s" if d.get("id") else ""), *([int(d["id"])] if d.get("id") else []))]
    with ThreadPoolExecutor(4) as ex:
        return {"errors": [e for e in ex.map(dhcp.refresh, ids) if e]}


def sampler() -> None:
    """Stores query counters every five minutes; the chart shows differences between samples."""
    while True:
        try:
            st = agent.call("stats")
            types = st["sections"].get("Incoming Queries", {}).get("", {})
            with connect() as db:
                db.x("REPLACE INTO samples (t, boot, types) VALUES (%s,%s,%s)", int(time.time()), agent.call("info").get("boot_time", "")[:40], json.dumps(types))
                db.x("DELETE FROM samples WHERE t < %s", int(time.time()) - 32 * 86400)
        except Exception as e:                                  # noqa: BLE001
            print("sampler:", e, flush=True)
        time.sleep(300)


@api()
def samples(req):
    hours = max(1, min(int(req.query_params.get("hours", 24)), 744))
    with connect() as db:
        rows = db.q("SELECT * FROM samples WHERE t > %s ORDER BY t", int(time.time()) - hours * 3600 - 330)
    pts, types = [], {}
    for a, b in zip(rows, rows[1:]):
        if a["boot"] != b["boot"] or b["t"] - a["t"] > 900:
            continue
        x, y = json.loads(a["types"]), json.loads(b["types"])
        n = 0
        for k, v in y.items():
            d = max(0, v - x.get(k, 0))
            types[k] = types.get(k, 0) + d
            n += d
        pts.append((b["t"], n / max(1, b["t"] - a["t"]) * 60))
    size = max(1, -(-len(pts) // 288))
    out = [{"t": g[-1][0], "v": round(sum(p[1] for p in g) / len(g), 1)} for g in (pts[i:i + size] for i in range(0, len(pts), size))]
    return {"points": out, "types": {k: v for k, v in types.items() if v}}


@api("editor")
def traffic(req):
    with connect() as db:
        return qlog.summary(db, max(1, min(int(req.query_params.get("hours", 24)), 24 * 1100)))


@api("editor")
def querylog(req):
    q = dict(req.query_params)
    with connect() as db:
        return {"rows": qlog.search(db, q, max(1, min(int(q.get("limit", 100)), 500))), "names": qlog.who(db) if "names" in q else {}}


@api("editor")
def querylog_detail(req):
    with connect() as db:
        return qlog.detail(db, dict(req.query_params))


@api("editor")
def querylog_csv(req):
    b = io.StringIO()
    w = csv.writer(b)
    w.writerow(["time", "client", "name", "type", "result", "ms", "own zone", "protocol", "answer"])
    with connect() as db:
        rows = qlog.search(db, dict(req.query_params), 100000)
        db.audit(req.state.user["name"], client_ip(req), "querylog.export", str(len(rows)))
    safe = lambda v: "'" + v if v[:1] in "=+-@" and v else v                # a spreadsheet must not run a name as a formula
    for r in rows:
        w.writerow([datetime.fromtimestamp(r["t"]).isoformat(sep=" "), r["client"], safe(r["name"]), r["type"], r["rcode"], "" if r["us"] is None else r["us"] / 1000,
                    int(r["own"]), r["proto"], safe(r["answer"])])
    return attach(b.getvalue().encode("utf-8-sig"), f"queries-{date.today()}.csv", "text/csv; charset=utf-8")


@api("editor")
def collection(req):
    with connect() as db:
        s = qlog.status(db)
    s["available"] = agent.call("info").get("dnstap", False)
    return s


@api("admin", body=True)
def collection_settings(req, d):
    s = qlog.clean(d)
    with connect() as db:
        backups.put(db, "qlog", s)
        db.audit(req.state.user["name"], client_ip(req), "querylog.settings", json.dumps(s))
    return {"ok": True}


@api("admin", body=True)
def collection_clear(req, d):
    with connect() as db:
        qlog.clear(db)
        db.audit(req.state.user["name"], client_ip(req), "querylog.clear")
    return {"ok": True}


@api("editor")
def logs(req):
    return agent.call("logs", lines=int(req.query_params.get("lines", 200)), source=req.query_params.get("source", ""))


@api("admin", body=True)
def rndc(req, d):
    r = agent.call("rndc", args=d["args"])
    with connect() as db:
        db.audit(req.state.user["name"], client_ip(req), "rndc", " ".join(map(str, d["args"])))
    return r


@api()
def zone_status(req):
    with connect() as db:
        z = core.zone_row(db, req.path_params["id"])
    a = agent.zone_args(z)
    r = {"status": agent.call("rndc", args=["zonestatus", *a])}
    if z["options"].get("dnssec-policy", "none").strip('"') != "none":
        r["dnssec"] = agent.call("rndc", args=["dnssec", "-status", *a])
        try:
            r["dnskey"] = [x["data"] for x in tools.lookup(z["name"], "DNSKEY")["answer"] if x["type"] == "DNSKEY"]
        except tools.ToolError:
            r["dnskey"] = []
    return r


@api("admin", body=True)
def service(req, d):
    r = agent.call("service", action=d["action"])
    with connect() as db:
        db.audit(req.state.user["name"], client_ip(req), "service", d["action"])
    return r


# ------------------------------------------------------------------ history

def visible(u, rows):
    return rows if u["role"] == "admin" else [r for r in rows if r["kind"] != "conf"]


@api()
def history(req):
    q = req.query_params
    with connect() as db:
        return {"changes": changes.listing(db, req.state.user["role"] == "admin", q.get("path") or "", int(q.get("before") or 0), q.get("q") or "", q.get("source") or ""),
                "latest": (db.one("SELECT MAX(change_id) n FROM versions WHERE kind<>'cloud'") or {}).get("n")}


@api()
def history_one(req):
    with connect() as db:
        c = db.q("SELECT * FROM changes WHERE id=%s", req.path_params["id"])
        c = changes.attach(db, c, req.state.user["role"] == "admin")
        if not c or not c[0]["versions"]:
            raise ApiError("the change does not exist", 404)
        return c[0]


@api("editor", body=True)
def history_undo(req, d):
    """Takes back one change, some of its items, or everything newer than it (`back`)."""
    u, cid = req.state.user, int(req.path_params["id"])
    with connect() as db:
        if db.one("SELECT id FROM versions WHERE change_id=%s AND kind='cloud'", cid):
            zid, ops, notes, n = cloud.undo(db, cid, d.get("only"), bool(d.get("back")))
            if d.get("preview"):
                return {**cloud.preview(db, zid, ops), "notes": notes, "newer": n}
            db.audit(u["name"], client_ip(req), "history.back" if d.get("back") else "history.undo", f"#{cid}")
            m = d.get("message") or (f"returned to change #{cid}" if d.get("back") else f"undid change #{cid}" + (" partly" if d.get("only") else ""))
            return cloud.publish(db, zid, ops, u["name"], m, "restore", d.get("sure"))
        core.lock(db, 20)
        core.absorb(db, True)
        if d.get("back"):
            r, notes, n = changes.back_to(db, cid)
            r["message"] = f"returned to change #{cid}"
        else:
            r, notes = changes.undo(db, cid, d.get("only"))
            n, r["message"] = 0, f"undid change #{cid}" + (" partly" if d.get("only") else "")
        _limits(u, r)
        r["message"] = d.get("message") or r["message"]
        if d.get("preview"):
            return {**core.preview(db, r), "notes": notes, "newer": n}
        db.audit(u["name"], client_ip(req), "history.back" if d.get("back") else "history.undo", f"#{cid}")
        return core.publish(db, r, u["name"], "restore")


@api()
def version(req):
    with connect() as db:
        v = db.one("SELECT v.*, c.created, c.user, c.source, c.message FROM versions v JOIN changes c ON c.id=v.change_id WHERE v.id=%s", req.path_params["id"])
        if not v or not visible(req.state.user, [v]):
            raise ApiError("version not found", 404)
        prev = db.one("SELECT * FROM versions WHERE path=%s AND id<%s ORDER BY id DESC LIMIT 1", v["path"], v["id"])
        cur = db.one("SELECT sha FROM files WHERE path=%s", v["path"])
    t = version_text(v)
    return {"id": v["id"], "path": v["path"], "kind": v["kind"], "created": v["created"], "user": v["user"], "message": v["message"], "source": v["source"],
            "diff": core.udiff(version_text(prev) if prev else "", t, v["path"]), "text": t, "current": bool(cur and cur["sha"] == v["sha"]),
            "restorable": v["content"] is not None and bool(cur)}


@api("editor", body=True)
def restore(req, d):
    """Publishes an older version (zones get a new, higher serial)."""
    u = req.state.user
    with connect() as db:
        v = db.one("SELECT * FROM versions WHERE id=%s", req.path_params["id"])
        if not v or v["content"] is None or not visible(u, [v]):
            raise ApiError("version not found", 404)
        r = _text_request(db, v["path"], v["kind"], version_text(v))
        r["message"] = d.get("message") or f"restored version #{v['id']}"
        if d.get("preview"):
            return core.preview(db, r)
        db.audit(u["name"], client_ip(req), "restore", f"{v['path']} #{v['id']}")
        return core.publish(db, r, u["name"], "restore")


def _text_request(db, path: str, kind: str, text: str) -> dict:
    if kind == "conf":
        return {"conf": {path: {"text": text}}}
    f = db.files().get(path)
    z = f and db.one("SELECT id FROM zones WHERE file_id=%s ORDER BY pos LIMIT 1", f["id"])
    if not z:
        raise ApiError("the zone no longer exists, create it first")
    return {"zones": {z["id"]: {"text": changes.raised(text, f["zone"], db.load_zone(f).serial)}}}


# ---------------------------------------------------------- import / export

def attach(b: bytes, name: str, mt: str) -> Response:
    name = re.sub(r"[^A-Za-z0-9._-]", "_", name)
    return Response(b, media_type=mt, headers={"Content-Disposition": f'attachment; filename="{name}"'})


@api()
def zone_export(req):
    fmt = req.query_params.get("format", "bind")
    with connect() as db:
        z = core.zone_row(db, req.path_params["id"])
        if not z["fpath"]:
            raise ApiError("this zone type has no records here", 404)
        f = db.files()[z["fpath"]]
        doc = db.load_zone(f)
    name = z["name"].rstrip(".")
    if fmt == "bind":
        return attach(doc.text().encode(f["encoding"]), os.path.basename(z["fpath"]), "text/dns")
    rows = [{"name": i.fqdn.rstrip("."), "ttl": i.ttl, "type": i.rtype, "value": i.rdata, "comment": i.comment} for i in doc.records()]
    if fmt == "json":
        return attach(json.dumps({"zone": name, "serial": doc.serial, "records": rows}, indent=2, ensure_ascii=False).encode(), name + ".json", "application/json")
    s = io.StringIO()
    w = csv.DictWriter(s, ["name", "ttl", "type", "value", "comment"])
    w.writeheader()
    for r in rows:
        w.writerow({k: "'" + v if v[:1] in "=+-" and k in ("comment",) else v for k, v in r.items()})
    return attach(b"\xef\xbb\xbf" + s.getvalue().encode(), name + ".csv", "text/csv")


@api("admin")
def backup(req):
    """All managed files as tar.gz with their original paths."""
    data, _ = backups.archive()
    with connect() as db:
        db.audit(req.state.user["name"], client_ip(req), "backup")
    return attach(data, f"dns-{date.today()}.tar.gz", "application/gzip")


@api("admin")
def backup_list(req):
    with connect() as db:
        return backups.status(db)


@api("admin", body=True)
def backup_settings(req, d):
    s = backups.clean(d)
    with connect() as db:
        backups.put(db, "backup", s)
        db.audit(req.state.user["name"], client_ip(req), "backup.settings", json.dumps(s))
    return {"ok": True}


@api("admin", body=True)
def backup_run(req, d):
    name, missing = backups.create(False)
    with connect() as db:
        db.audit(req.state.user["name"], client_ip(req), "backup.create", name)
    return {"name": name, "missing": missing}


@api("admin")
def backup_download(req):
    n = req.path_params["name"]
    data = backups.read(n)
    with connect() as db:
        db.audit(req.state.user["name"], client_ip(req), "backup", n)
    return attach(data, n, "application/gzip")


@api("admin", body=True)
def backup_delete(req, d):
    n = req.path_params["name"]
    try:
        os.unlink(backups.path(n))
    except FileNotFoundError:
        raise ApiError("backup not found", 404) from None
    with connect() as db:
        db.audit(req.state.user["name"], client_ip(req), "backup.delete", n)
    return {"ok": True}


# ------------------------------------------------------------ whole backups

@api("admin")
def rbackup(req):
    return remote.view()


@api("admin")
def rbackup_file(req):
    """A file prepared by a finished task. Only the administrator who sees its random name can take it."""
    st = remote.STAGED.get(req.query_params.get("id", ""))
    if not st or "file" not in st:
        raise ApiError("backup not found", 404)
    name = os.path.basename(st["file"])
    remote.audit(req.state.user["name"], client_ip(req), "remote.download", name)
    return FileResponse(st["file"], media_type="application/octet-stream", filename=name)


def rb_settings(d, by, ip):
    with connect() as db:
        old = backups.get(db, "rbackup", remote.DEFAULT)
        s = remote.clean(d, old)
        backups.put(db, "rbackup", s)
        if (s["enabled"], s["time"], s["weekday"]) != (old["enabled"], old["time"], old["weekday"]) or not old["password"]:
            backups.put(db, "rbackup_state", {**remote.STATUS, "last": datetime.now().isoformat()})      # the first one comes at the chosen time
        db.audit(by, ip, "remote.settings", json.dumps({k: v for k, v in s.items() if k not in ("password", "old_password", "hint")}) + (" password changed" if s["password"] != old["password"] else ""))
    return {"ok": True}


def rb_target(d, by, ip):
    t = remote.set_target(d)
    remote.audit(by, ip, "remote.target", f"{t['name']} ({t['kind']})")
    return {"target": targets.public(t)}


def rb_switch(d, by, ip):
    with connect() as db:
        t = remote.find(db, d["id"])
    remote.change(t["id"], enabled=bool(d["enabled"]))
    remote.audit(by, ip, "remote.target", f"{t['name']} {'on' if d['enabled'] else 'off'}")
    return {"ok": True}


def rb_remove(d, by, ip):
    with remote.LOCK, connect() as db:
        t = remote.find(db, d["id"])
        remote.save_targets(db, [x for x in remote.load_targets(db) if x["id"] != t["id"]])
        db.audit(by, ip, "remote.target.delete", t["name"])
    return {"ok": True}


def rb_stored(d):
    with connect() as db:
        return remote.find(db, d["id"])


def rb_test(d, by, ip):
    """Tests what is in the form, also before it is saved. Stored secrets are used when they were not typed again."""
    if d.get("id"):
        old = rb_stored(d)
        t = targets.clean(d, old) if "path" in d else old
    else:
        t = targets.clean(d)
    r = targets.test(t)
    if d.get("id"):
        remote.change(t["id"], tested={"at": int(time.time()), "ok": r["ok"], "error": r.get("error", "")})
    return r


def rb_key(d, by, ip):
    """The SSH key of a target: a new one, an own one, forgotten or shown."""
    t, do = rb_stored(d), d["do"]
    if t["kind"] not in ("sftp", "scp"):
        raise ApiError("this kind of target has no SSH key")
    if do == "make":
        k, pub = targets.make_key(f"aerie@{remote.HOST}")
        remote.change(t["id"], key=dhcp.seal(k), pub=pub, key_pass=None, ssh_cert="")
    elif do == "own":
        pw = str(d.get("password") or "")
        k, pub = targets.public_half(str(d["text"]), pw)
        remote.change(t["id"], key=dhcp.seal(k), pub=pub, key_pass=dhcp.seal(pw) if pw else None, ssh_cert="")
    elif do == "forget":
        remote.change(t["id"], key=None, pub=None, key_pass=None, ssh_cert="")
    else:
        raise ApiError("unknown action")
    remote.audit(by, ip, "remote.key." + do, t["name"])
    return {"target": targets.public(rb_stored(d))}


def rb_key_text(d, by, ip):
    t = rb_stored(d)
    if not t.get("key"):
        raise ApiError("there is no key")
    remote.audit(by, ip, "remote.key.download", t["name"])
    return {"text": targets.secret(t, "key")}


def rb_hostkey(d, by, ip):
    """Host key of the server: shown, trusted (only the one the server shows right now) or forgotten."""
    t, do = rb_stored(d), d["do"]
    if do == "forget":
        remote.change(t["id"], hostkey=None)
    else:
        now = targets.keyscan(t)
        if do == "show":
            return {"fingerprints": targets.fingerprints(now), "known": t.get("hostkey") == now}
        if sorted(targets.fingerprints(now)) != sorted(d.get("fingerprints") or []):
            raise ApiError("the server shows a different host key than a moment ago, compare it again")
        remote.change(t["id"], hostkey=now)
    remote.audit(by, ip, "remote.hostkey." + do, t["name"])
    return {"target": targets.public(rb_stored(d))}


def rb_cert(d, by, ip):
    """Client certificate for FTPS."""
    t, do = rb_stored(d), d["do"]
    if t["kind"] != "ftps":
        raise ApiError("this kind of target has no certificate")
    if do == "forget":
        remote.change(t["id"], client_cert=None, client_key=None)
    else:
        k, c = targets.make_cert(f"aerie@{remote.HOST}") if do == "make" else targets.own_cert(base64.b64decode(d["data"]), str(d.get("password") or ""))
        remote.change(t["id"], client_cert=c, client_key=dhcp.seal(k))
    remote.audit(by, ip, "remote.cert." + do, t["name"])
    return {"target": targets.public(rb_stored(d))}


def rb_forget(d, by, ip):
    """Removes entries from the list of runs or of tried backups. The backups stay where they are."""
    key = {"runs": "rbackup_runs", "verified": "rbackup_verified"}[d["list"]]
    with remote.LOCK, connect() as db:
        l = backups.get(db, key, {"l": []})["l"]
        backups.put(db, key, {"l": [x for x in l if "at" in d and x["at"] != d["at"]]})
        if "at" not in d:
            db.audit(by, ip, "remote.list.clear", d["list"])
    return {"ok": True}


def rb_erase(d, by, ip):
    t = rb_stored(d)
    remote.erase(t, str(d["name"]))
    remote.audit(by, ip, "remote.backup.delete", f"{d['name']} ({t['name']})")
    return {"ok": True}


RB = {
    "erase": rb_erase,
    "settings": rb_settings, "target": rb_target, "switch": rb_switch, "remove": rb_remove, "test": rb_test, "key": rb_key, "keytext": rb_key_text, "hostkey": rb_hostkey, "cert": rb_cert, "forget": rb_forget,
    "job": lambda d, by, ip: remote.job(),
    "guide": lambda d, by, ip: remote.guide(),
    "list": lambda d, by, ip: {"items": remote.listing(rb_stored(d))},
    "upload": lambda d, by, ip: remote.upload(d),
    "run": lambda d, by, ip: remote.start("backup", lambda step: remote.verify_sent(remote.run(step, by, ip), by, ip)),
    "verify": lambda d, by, ip: remote.start("verify", lambda step: remote.verify(step, str(d.get("id") or ""), str(d.get("name") or ""), by, ip)),
    "download": lambda d, by, ip: remote.start("fetch" if d.get("id") else "download", lambda step: remote.offer(step, str(d.get("id") or ""), str(d.get("name") or ""))),
    "inspect": lambda d, by, ip: remote.start("inspect", lambda step: remote.inspect(step, str(d.get("id") or ""), str(d.get("name") or ""), str(d.get("upload") or ""), str(d.get("password") or ""))),
    "restore": lambda d, by, ip: remote.start("restore", lambda step: remote.restore(step, str(d["staged"]), list(d["parts"]), by, ip)),
}


@api("admin", body=True)
def rbackup_do(req, d):
    f = RB.get(req.path_params["act"])
    if not f:
        raise ApiError("unknown action", 404)
    return f(d, req.state.user["name"], client_ip(req))


# ------------------------------------------------------------------ updates

@api("admin")
def update_view(req):
    with connect() as db:
        url, (found, at), auto = updates.url(db), updates.known(db), updates.schedule(db)
    try:
        st = agent.call("update_status")
    except agent.AgentError:                                     # it restarts during an update
        st = {}
    return {"version": __version__, "url": url, "default_url": release.DEFAULT_URL, "at": at, "versions": found, "status": st, "auto": auto}


@api("admin", body=True)
def update_check(req, d):
    return {"found": len(updates.check())}


@api("admin", body=True)
def update_schedule(req, d):
    s = updates.clean(d)
    with connect() as db:
        backups.put(db, "update_auto", s)
        backups.put(db, "update_state", {"last": datetime.now().isoformat(), "error": "", "tried": 0})    # the first check comes at the chosen time
        db.audit(req.state.user["name"], client_ip(req), "update.schedule", json.dumps(s))
    return {"ok": True}


@api("admin", body=True)
def update_settings(req, d):
    url = release.clean_url(d.get("url") or release.DEFAULT_URL)
    with connect() as db:
        # the default is not stored, so that it follows the application
        backups.put(db, "update_url", {"url": "" if url == release.DEFAULT_URL else url})
        db.audit(req.state.user["name"], client_ip(req), "update.settings", url)
    return {"ok": True}


@api("admin", body=True)
def update_install(req, d):
    v = str(d["version"])
    if remote.JOB["running"]:                                    # the installation restarts the service in the middle of it
        raise ApiError("a backup is running, install the update when it finishes")
    with connect() as db:
        url = updates.url(db)
    data, sig = release.download(url, v)
    agent.call("update", version=v, package=base64.b64encode(data).decode(), signature=base64.b64encode(sig).decode())
    with connect() as db:
        db.audit(req.state.user["name"], client_ip(req), "update.install", f"{__version__} -> {v}")
    return {"ok": True}


def parse_import(fmt: str, text: str, zone: str) -> list[dict]:
    text = text.lstrip("\ufeff")
    if fmt == "auto":
        s = text.lstrip()
        fmt = "json" if s[:1] in "{[" else "csv" if re.match(r'^"?name"?\s*[,;]', s, re.I) else "bind"
    z = dotted(zone)
    out = []

    def rel(n):
        n = (n or "@").strip()
        fq = n.lower().rstrip(".") + "."
        if fq == z or n == "@":
            return "@"
        return n.rstrip(".")[: -len(z)] if fq.endswith("." + z) else n
    if fmt == "bind":
        for i in Zone(text if text.endswith("\n") else text + "\n", zone).items:
            if i.kind == "invalid" or i.kind == "directive" and i.name in ("$GENERATE", "$INCLUDE"):
                raise ApiError(f"cannot import this line: {i.raw.strip()[:200]}")
            if i.kind == "record":
                out.append({"name": rel(i.fqdn if i.inherits or i.origin != z or i.name.endswith(".") else i.name), "ttl": i.ttl, "rtype": i.rtype,
                            "rdata": i.rdata, "comment": i.comment})
    else:
        if fmt == "json":
            try:
                j = json.loads(text)
            except ValueError as e:
                raise ApiError(f"invalid JSON: {e}") from None
            rows = j.get("records", []) if isinstance(j, dict) else j
        else:
            head = text.splitlines()[0] if text.strip() else ""
            rows = csv.DictReader(io.StringIO(text), delimiter=";" if head.count(";") > head.count(",") else ",")
        for r in rows:
            if not isinstance(r, dict):
                raise ApiError("each record must be an object")
            r = {str(k).strip().lower(): str(v if v is not None else "") for k, v in r.items()}
            t = (r.get("type") or r.get("rtype", "")).upper()
            v = r.get("value") or r.get("rdata") or r.get("content", "")
            if not t or not v:
                raise ApiError(f"a record needs name, type and value: {json.dumps(r, ensure_ascii=False)[:200]}")
            out.append({"name": rel(r.get("name")), "ttl": r.get("ttl", ""), "rtype": t, "rdata": v, "comment": r.get("comment", "")})
    for r in out:
        r["rdata"] = clean_rdata(r["rdata"])
    return out


@api("editor", body=True)
def zone_import(req, d):
    """Compares imported records with the zone and returns operations for the draft."""
    with connect() as db:
        z = core.zone_row(db, req.path_params["id"])
        if not z["fpath"]:
            raise ApiError("this zone type has no records here", 404)
        doc = db.load_zone(db.files()[z["fpath"]])
    text = tools.axfr(d["server"], z["name"], d.get("key", "")) if d.get("format") == "axfr" else d["text"]
    rows = parse_import("bind" if d.get("format") == "axfr" else d.get("format", "auto"), text, z["name"])
    from .zonefile import absolute
    norm = lambda fq, t, v: (fq, t, " ".join(v.lower().split()) if t not in ("TXT", "SPF") else v)
    have = {norm(i.fqdn, i.rtype, i.rdata): i for i in doc.records()}
    ops, seen, same = [], set(), 0
    for r in rows:
        k = norm(absolute(r["name"], doc.zone), r["rtype"], r["rdata"])
        seen.add(k)
        if r["rtype"] == "SOA":
            continue
        if k in have:
            same += 1
        else:
            ops.append({"op": "add", **r})
            have[k] = None
    if d.get("mode") == "replace":
        ops = [{"op": "delete", "id": i.id} for k, i in have.items() if i and k not in seen and i.rtype != "SOA"] + ops
    return {"ops": ops, "same": same, "total": len(rows)}


@api("admin", body=True)
def restore_backup(req, d):
    """Reads a tar.gz backup and returns or publishes the files that differ."""
    import base64
    try:
        raw = backups.read(str(d["name"])) if "name" in d else base64.b64decode(d["data"], validate=True)
        t = tarfile.open(fileobj=io.BytesIO(raw), mode="r:*")
        members = {"/" + m.name.lstrip("./"): t.extractfile(m).read() for m in t if m.isreg() and m.size < 32 * 2 ** 20}
    except backups.BackupError:
        raise
    except (ValueError, tarfile.TarError, EOFError, OSError):
        raise ApiError("this is not a backup archive") from None
    with connect() as db:
        files, r, skipped = db.files(), {"zones": {}, "conf": {}}, []
        for p, b in members.items():
            f = files.get(p)
            if not f or not f["writable"]:
                skipped.append(p)
                continue
            text = agent.decode(b)[0]
            cur = db.render(f)
            if text == cur:
                continue
            q = _text_request(db, p, f["kind"], text)
            for k, v in q.items():
                r[k].update(v)
        r["message"] = d.get("message") or "restored from backup"
        if d.get("preview", True):
            return {**core.preview(db, r), "skipped": skipped}
        db.audit(req.state.user["name"], client_ip(req), "restore.backup")
        return core.publish(db, r, req.state.user["name"], "import")


# -------------------------------------------------------------------- tools

TOOLS = {
    "cert": lambda d: tools.fetch_cert(d["host"], d.get("port", 443), d.get("starttls", ""), d.get("sni", "")),
    "pem": lambda d: tools.pem_certs(d["pem"]),
    "sshscan": lambda d: tools.sshfp_scan(d["host"], d.get("port", 22)),
    "sshkeys": lambda d: tools.sshfp_text(d["text"]),
    "dkim": lambda d: tools.dkim(str(d.get("kind", "2048"))),
    "tsig": lambda d: tools.tsig(d.get("alg", "hmac-sha256")),
    "ds": lambda d: tools.ds(d["name"], d["dnskey"]),
    "openpgp": lambda d: tools.openpgp(d["email"], d["key"]),
    "smimea": lambda d: tools.smimea_owner(d["email"]),
    "dhcid": lambda d: tools.dhcid(d["fqdn"], d["kind"], d["ident"]),
    "axfr": lambda d: {"text": tools.axfr(d["server"], d["zone"], d.get("key", ""))},
}


@api("editor", body=True)
def tool(req, d):
    f = TOOLS.get(req.path_params["name"])
    if not f:
        raise ApiError("unknown tool", 404)
    return f(d)


@api(body=True)
def lookup(req, d):
    return tools.lookup(d["name"], d.get("type", "A").upper(), d.get("server", ""), bool(d.get("tcp")), bool(d.get("dnssec")), d.get("recurse", True))


# ---------------------------------------------------------------------- app

async def index(req):
    return FileResponse(os.path.join(STATIC, "index.html"), headers={"Cache-Control": "no-cache"})


class Static(StaticFiles):
    async def get_response(self, path, scope):
        r = await super().get_response(path, scope)
        r.headers["Cache-Control"] = "public, max-age=31536000, immutable" if path.startswith("vendor/") else "no-cache"
        return r


HEADERS = {
    "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; font-src 'self'; img-src 'self' data:; "
                               "connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer", "X-Frame-Options": "DENY",
    "Permissions-Policy": "geolocation=(self), camera=(), microphone=()",
}


class SecurityHeaders:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        async def s(m):
            if m["type"] == "http.response.start":
                h = m.setdefault("headers", [])
                h += [(k.lower().encode(), v.encode()) for k, v in HEADERS.items()]
                if scope.get("path", "").startswith("/api/") and not any(k == b"cache-control" for k, _ in h):
                    h.append((b"cache-control", b"no-store"))
            await send(m)
        await self.app(scope, receive, s if scope["type"] == "http" else send)


# ------------------------------------------------- public domains at Webglobe

@api()
def cloud_list(req):
    with connect() as db:
        s = cloud.settings(db)
        r = {"connected": bool(s["secret"]), "zones": cloud.listing(db)}
        if req.state.user["role"] == "admin":
            r |= {"url": s["url"], "login": s["login"], "method": s["method"], "default": cloud.URL}
        return r


@api("admin", body=True)
def cloud_connect(req, d):
    with connect() as db:
        l = cloud.connect_account(db, d)
        db.audit(req.state.user["name"], client_ip(req), "webglobe.connected", str(d.get("login") or ""))
        return {"domains": len(l)}


@api("admin", body=True)
def cloud_disconnect(req, d):
    with connect() as db:
        cloud.disconnect(db)
        db.audit(req.state.user["name"], client_ip(req), "webglobe.disconnected")
        return {"ok": True}


@api("admin")
def cloud_domains(req):
    """Domains of the account, each with its public copy here and the local zone of the same name."""
    with connect() as db:
        with cloud.LOCK:
            l = cloud.ask(db, lambda c: c.domains())
        here = {z["domain_id"]: f"c{z['id']}" for z in db.q("SELECT id, domain_id FROM cloud_zones")}
        local = {z["name"].lower() for z in db.q("SELECT name FROM zones WHERE type='master'")}
    return {"domains": [x | {"here": here.get(x["id"]), "local": x["name"] in local} for x in l]}


@api("admin", body=True)
def cloud_import(req, d):
    done, bad = [], []
    with connect() as db:
        with cloud.LOCK:
            names = {x["id"]: x["name"] for x in cloud.ask(db, lambda c: c.domains())}
        for i in [int(x) for x in d["domains"]][:500]:
            try:
                if i not in names:
                    raise CloudError("this domain is not in the account")
                done.append({"id": f"c{cloud.bring(db, i, names[i], req.state.user['name'])}", "name": names[i]})
            except CloudError as e:
                bad.append({"name": names.get(i, str(i)), "error": str(e)})
        db.audit(req.state.user["name"], client_ip(req), "webglobe.import", ", ".join(x["name"] for x in done))
    return {"done": done, "failed": bad}


@api()
def cloud_zone(req):
    with connect() as db:
        return cloud.view(db, cloud.zone_row(db, req.path_params["id"]))


@api(body=True)
def cloud_read(req, d):
    """Reads the domain from Webglobe when the copy is older than `age` seconds."""
    with connect() as db:
        z = db.one("SELECT id, name, COALESCE(tried < UTC_TIMESTAMP() - INTERVAL %s SECOND, 1) old FROM cloud_zones WHERE id=%s", max(0, int(d.get("age") or 0)), req.path_params["id"])
        if not z:
            raise ApiError("this public domain is not in the application", 404)
        if not cloud.settings(db)["secret"] or d.get("age") and not z["old"]:
            return {"read": False, "change": None}
        return {"read": True, "change": cloud.sync(db, z)}


@api("admin", body=True)
def cloud_remove(req, d):
    """Forgets the copy. Nothing happens to the domain itself."""
    with connect() as db:
        z = cloud.zone_row(db, req.path_params["id"])
        db.x("DELETE FROM cloud_zones WHERE id=%s", z["id"])
        db.audit(req.state.user["name"], client_ip(req), "webglobe.removed", z["name"])
        return {"ok": True}


@api()
def cloud_export(req):
    with connect() as db:
        z = cloud.zone_row(db, req.path_params["id"])
    recs = cloud.records(z["data"], z["name"])
    return attach(cloud.text(recs, z["name"]).encode(), z["name"] + ".public.zone", "text/plain; charset=utf-8")


@api("editor", body=True)
def cloud_preview(req, d):
    with connect() as db:
        return cloud.preview(db, req.path_params["id"], d["ops"])


@api("editor", body=True)
def cloud_publish(req, d):
    u = req.state.user["name"]
    with connect() as db:
        z = cloud.zone_row(db, req.path_params["id"])
        db.audit(u, client_ip(req), "webglobe.publish", f"{z['name']}, {len(d['ops'])}")
        db.conn.commit()
        return cloud.publish(db, z["id"], d["ops"], u, str(d.get("message") or "").strip(), sure=d.get("sure"))


def R(p, f, *m):
    return Route("/api" + p, f, methods=list(m) or ["GET"])


@contextlib.asynccontextmanager
async def lifespan(_):
    threading.Thread(target=core.watcher, daemon=True, name="files").start()
    threading.Thread(target=sampler, daemon=True, name="sampler").start()
    threading.Thread(target=dhcp.poller, daemon=True, name="mikrotik").start()
    threading.Thread(target=backups.scheduler, daemon=True, name="backup").start()
    threading.Thread(target=remote.scheduler, daemon=True, name="remote-backup").start()
    threading.Thread(target=updates.scheduler, daemon=True, name="update-check").start()
    threading.Thread(target=qlog.collector, daemon=True, name="queries").start()
    threading.Thread(target=cloud.poller, daemon=True, name="webglobe").start()
    threading.Thread(target=scan.scheduler, daemon=True, name="scan-timer").start()
    yield


app = Starlette(lifespan=lifespan, routes=[
    R("/login", login, "POST"), R("/logout", logout, "POST"), R("/me", me), R("/me", me_save, "POST"),
    R("/users", users), R("/users", user_save, "POST"), R("/users/{id:int}", user_save, "POST"),
    R("/overview", overview), R("/ipmap", ipmap), R("/ipam", ipam_view), R("/ipam/net", ipam_net), R("/ipam/free", ipam_free), R("/ipam/check", ipam_check), R("/ipam/refs", ipam_refs), R("/ipam/look", ipam_look, "POST"), R("/ipam.csv", ipam_csv), R("/ipam/{act}", ipam_save, "POST"), R("/address", address), R("/related", related_records, "POST"), R("/published", published, "POST"), R("/secondaries", secondary_state), R("/health", health), R("/stats", stats), R("/samples", samples), R("/logs", logs),
    R("/zones", zones), R("/zones/ttl", zone_ttl, "POST"), R("/zones/{id:int}", zone_get), R("/zones/{id:int}/text", zone_text), R("/zones/{id:int}/status", zone_status),
    R("/zones/{id:int}/export", zone_export), R("/zones/{id:int}/import", zone_import, "POST"),
    R("/preview", preview, "POST"), R("/publish", publish, "POST"), R("/keys", keys_view), R("/keys", keys_change, "POST"), R("/keys/export", keys_export, "POST"), R("/keys/try", keys_try, "POST"), R("/drift", drift), R("/drift", drift_solve, "POST"),
    R("/cloud", cloud_list), R("/cloud/connect", cloud_connect, "POST"), R("/cloud/disconnect", cloud_disconnect, "POST"), R("/cloud/domains", cloud_domains), R("/cloud/import", cloud_import, "POST"),
    R("/cloud/{id:int}", cloud_zone), R("/cloud/{id:int}/read", cloud_read, "POST"), R("/cloud/{id:int}/remove", cloud_remove, "POST"), R("/cloud/{id:int}/export", cloud_export),
    R("/cloud/{id:int}/preview", cloud_preview, "POST"), R("/cloud/{id:int}/publish", cloud_publish, "POST"),
    R("/search", search), R("/names", names), R("/types", rrtypes_used), R("/conf", conf), R("/grammar", grammar),
    R("/history", history), R("/history/{id:int}", history_one), R("/history/{id:int}/undo", history_undo, "POST"), R("/versions/{id:int}", version), R("/versions/{id:int}/restore", restore, "POST"),
    R("/backups", backup_list), R("/backups", backup_settings, "POST"), R("/backups/run", backup_run, "POST"), R("/backups/{name}", backup_download),
    R("/backups/{name}/delete", backup_delete, "POST"), R("/backup", backup), R("/backup", restore_backup, "POST"),
    R("/rbackup", rbackup), R("/rbackup/file", rbackup_file), R("/rbackup/{act}", rbackup_do, "POST"),
    R("/update", update_view), R("/update", update_settings, "POST"), R("/update/check", update_check, "POST"), R("/update/schedule", update_schedule, "POST"), R("/update/install", update_install, "POST"),
    R("/traffic", traffic), R("/querylog", querylog), R("/querylog/detail", querylog_detail), R("/querylog.csv", querylog_csv), R("/collection", collection),
    R("/collection", collection_settings, "POST"), R("/collection/clear", collection_clear, "POST"),
    R("/scan", scan_status), R("/scan", scan_settings, "POST"), R("/scan/run", scan_run, "POST"), R("/scan/stop", scan_stop, "POST"), R("/scan/forget", scan_forget, "POST"), R("/scan/progress", scan_progress),
    R("/dhcp", dhcp_view), R("/dhcp/read", router_read, "POST"), R("/routers", routers), R("/routers", router_save, "POST"), R("/routers/test", router_test, "POST"),
    R("/routers/{id:int}", router_save, "POST"),
    R("/rndc", rndc, "POST"), R("/service", service, "POST"), R("/tools/{name}", tool, "POST"), R("/lookup", lookup, "POST"),
    Mount("/static", Static(directory=STATIC, check_dir=False)),
    Route("/{path:path}", index),
])
app = SecurityHeaders(app)
