"""Public domains kept at Webglobe: a copy for viewing, safe publishing of single records, history and undo.

They live beside the zones of BIND and never mix with them, because a public domain may have the same name as a local zone."""
from __future__ import annotations

import hashlib
import ipaddress
import json
import threading
import time
from collections import Counter

from . import changes, core, dhcp
from .backup import get, put
from .store import DB, connect
from .webglobe import URL, AuthError, Client, CloudError, canon, clean_url, decode, encode
from .zonefile import Zone, ZoneError, absolute, clean_name, clean_type, dotted, parse_item

PRE = "webglobe:"                                               # paths of versions in the history
EVERY = 15 * 60
LOCK = threading.RLock()                                         # one conversation with Webglobe at a time
CLIENT: dict = {"key": None, "c": None, "bad": "", "until": 0.0}


# ------------------------------------------------------------------ connection

def settings(db: DB) -> dict:
    return get(db, "webglobe", {"url": URL, "login": "", "method": "token", "secret": ""})


def client(db: DB) -> Client:
    s = settings(db)
    if not s["secret"]:
        raise CloudError("Webglobe is not connected, an administrator connects it in the settings")
    k = json.dumps(s, sort_keys=True)
    if CLIENT["key"] != k:
        CLIENT.update(key=k, c=Client(s["url"], s["login"], s["method"], dhcp.unseal(s["secret"])), bad="", until=0.0)
    if CLIENT["bad"] and time.monotonic() < CLIENT["until"]:     # repeated wrong sign-ins could lock the account
        raise AuthError(CLIENT["bad"])
    return CLIENT["c"]


def ask(db: DB, f):
    c = client(db)
    try:
        r = f(c)
        CLIENT["bad"] = ""
        return r
    except AuthError as e:
        CLIENT.update(bad=str(e), until=time.monotonic() + 600)
        raise


def connect_account(db: DB, d: dict) -> list[dict]:
    """Tries the sign-in and saves it only when it works."""
    old = settings(db)
    s = {"url": clean_url(d.get("url")), "login": str(d.get("login") or "").strip()[:200], "method": "password" if d.get("method") == "password" else "token"}
    secret = str(d.get("secret") or "").strip() if s["method"] == "token" else str(d.get("secret") or "")
    if not s["login"]:
        raise CloudError("enter the login name")
    if not secret:
        if not old["secret"] or any(old[k] != s[k] for k in s):  # a stored secret is never sent to another address
            raise CloudError("enter the token or password")
        secret = dhcp.unseal(old["secret"])
    with LOCK:
        l = Client(s["url"], s["login"], s["method"], secret[:1000]).domains()
        put(db, "webglobe", s | {"secret": dhcp.seal(secret[:1000])})
        CLIENT["key"] = None
    return l


def disconnect(db: DB) -> None:
    put(db, "webglobe", settings(db) | {"secret": ""})
    CLIENT.update(key=None, c=None, bad="")


# --------------------------------------------------------------------- records

def records(data: dict, zone: str) -> list[dict]:
    """Records in the form of a zone file, sorted. `locked` ones are shown only, `why` tells the reason."""
    out, z = [], dotted(zone)
    for r in data["records"]:
        n = r["name"].strip()
        fq = absolute(n if n not in ("", "@") else "@", z)
        rd, why = decode(r, zone, data["bare"]), ""
        try:
            c = canon(r["type"], rd, zone)
        except (ZoneError, IndexError):
            c, why = rd, "type"
        if r["type"] not in data["types"]:
            why = "type"
        elif r["type"] == "NS" and fq.lower() == z:
            why = "ns"
        out.append({"id": r["id"], "name": changes.relative(fq, zone), "fqdn": fq, "rtype": r["type"], "rdata": rd, "canon": c, "ttl": str(r["ttl"] or ""), "locked": bool(why), "why": why, "raw": r})
    return sorted(out, key=place(z))


def place(z: str):
    kinds = {k: n for n, k in enumerate(("NS", "A", "AAAA", "CNAME", "MX", "TXT"))}

    def key(r):
        fq = r["fqdn"].lower()
        return fq != z, fq[:-len(z) - 1].split(".")[::-1] if fq != z else [], kinds.get(r["rtype"], 9), r["rtype"], r["canon"], r["id"] or 0
    return key


def line(r: dict) -> str:
    return f"{r['name']}\t{r['ttl']}{chr(9) if r['ttl'] else ''}IN\t{r['rtype']}\t{' '.join(r['rdata'].split(chr(10)))}\n"


def plain(r: dict) -> bool:
    try:
        return parse_item(line(r), ".", ".").kind == "record"
    except ZoneError:
        return False


def text(recs: list[dict], zone: str) -> str:
    return f"; Public DNS of {zone} at Webglobe\n$ORIGIN {dotted(zone)}\n" + "".join(line(r) if plain(r) else "; cannot be shown as a record: " + repr(line(r)) + "\n" for r in recs)


def ident(r: dict, ttl: bool = True) -> tuple:
    return (r["fqdn"].lower(), r["rtype"], r["canon"]) + ((r["ttl"],) if ttl else ())


def shown(r: dict) -> str:
    """An IPv6 address is shown in its short form, however Webglobe writes it. It is the same address."""
    return r["canon"] if r["rtype"] == "AAAA" else r["rdata"]


def public(r: dict) -> dict:
    return {"id": f"w{r['id']}", "kind": "record", "origin": "", "inherits": False, "comment": "", "raw": "", **{k: r[k] for k in ("name", "fqdn", "rtype", "ttl", "locked", "why")}, "rdata": shown(r)}


# ------------------------------------------------------------------- local copy

def zone_row(db: DB, zid) -> dict:
    z = db.one("SELECT * FROM cloud_zones WHERE id=%s", int(str(zid).lstrip("c") or 0) if str(zid).lstrip("c").isdigit() else 0)
    if not z:
        raise CloudError("this public domain is not in the application")
    return z | {"data": json.loads(z["data"])}


def store(db: DB, z: dict, data: dict, user: str, source: str, message: str = "") -> int | None:
    """Saves what Webglobe has now; a difference from the last known state becomes a change in the history."""
    path, new = PRE + z["name"], text(records(data, z["name"]), z["name"])
    v = db.one("SELECT * FROM versions WHERE path=%s ORDER BY id DESC LIMIT 1", path)
    old, cid = changes.text(v), None
    if old != new:
        cid = db.change(user, source, message)
        db.version(cid, path, "cloud", "utf-8", hashlib.sha256(new.encode()).hexdigest(), new, old)
    db.x("UPDATE cloud_zones SET data=%s, records=%s, read_at=UTC_TIMESTAMP(), tried=UTC_TIMESTAMP(), error='', pending=NULL WHERE id=%s", json.dumps(data), len(data["records"]), z["id"])
    db.conn.commit()
    z["data"] = data
    return cid


def sync(db: DB, z: dict) -> int | None:
    """Reads the domain again. Never writes to Webglobe."""
    with LOCK:
        db.conn.commit()
        z.update(zone_row(db, z["id"]))
        try:
            data = ask(db, lambda c: c.zone(z["domain_id"]))
        except CloudError as e:
            db.x("UPDATE cloud_zones SET error=%s, tried=UTC_TIMESTAMP() WHERE id=%s", str(e)[:500], z["id"])
            db.conn.commit()
            raise
        p = json.loads(z["pending"] or "null")                  # a publishing whose end was not seen
        return store(db, z, data, *(p or ["Webglobe", "manual"]))


def bring(db: DB, domain: int, name: str, user: str) -> int:
    """Takes a domain into the application for the first time."""
    with LOCK:
        db.conn.commit()
        if db.one("SELECT id FROM cloud_zones WHERE domain_id=%s OR name=%s", domain, name):
            raise CloudError("this domain is already here")
        data = ask(db, lambda c: c.zone(domain))
        zid = db.x("INSERT INTO cloud_zones (domain_id, name, data) VALUES (%s,%s,%s)", domain, name, json.dumps(data))
        store(db, {"id": zid, "name": name}, data, user, "import", "")
        return zid


def listing(db: DB) -> list[dict]:
    ttls = get(db, "ttls", {})
    return [{**z, "id": f"c{z['id']}", "cloud": True, "type": "master", "prefill": ttls.get(PRE + z["name"], "")} for z in db.q("SELECT id, name, records, read_at, error FROM cloud_zones ORDER BY name")]


def view(db: DB, z: dict) -> dict:
    d = z["data"]
    recs = records(d, z["name"])
    local = db.one("SELECT id FROM zones WHERE LOWER(name)=%s AND type='master' ORDER BY pos LIMIT 1", z["name"])
    return {"id": f"c{z['id']}", "cloud": True, "name": z["name"], "type": "master", "items": [public(r) for r in recs], "types": d["types"], "dnssec": d["dnssec"], "soa": d["soa"], "moving": d["moving"],
            "ns": [r["canon"].rstrip(".") for r in recs if r["why"] == "ns"], "read_at": z["read_at"], "error": z["error"], "local": local and local["id"],
            "editable": bool(settings(db)["secret"]) and not d["moving"]}


def search(db: DB, q: str, limit: int = 40) -> list[dict]:
    out = []
    for z in db.q("SELECT id, name, data FROM cloud_zones ORDER BY name"):
        for r in records(json.loads(z["data"]), z["name"]):
            if q in r["fqdn"].lower() or q in r["rdata"].lower() or q in r["canon"].lower():
                out.append(public(r) | {"zone_id": f"c{z['id']}", "zone": z["name"], "cloud": True})
    return sorted(out, key=lambda r: (not r["fqdn"].lower().startswith(q), len(r["fqdn"])))[:limit]


def related_rows(z: dict) -> list[dict]:
    return [public(r) | {"zone_id": f"c{z['id']}", "zone": z["name"]} for r in records(z["data"], z["name"]) if not r["locked"]]


# ----------------------------------------------------------------------- plan

def seconds(t) -> str:
    t = str(t or "").strip()
    if not t:
        return ""
    n = changes.seconds(t)
    if not 1 <= n <= 2 ** 31 - 1 or changes.re.sub(r"(\d+[smhdwSMHDW]?)+", "", t):
        raise ZoneError("invalid TTL")
    return str(n)


def plan(data: dict, zone: str, ops: list[dict]) -> dict:
    """Steps from the present records to the wanted ones, with everything that speaks against them.

    A change or deletion names the value it was made from (`base`); when the record is different now, nothing is done to it."""
    cur, z = records(data, zone), dotted(zone)
    by, steps, stop, used = {r["id"]: r for r in cur}, [], [], set()

    def say(code, r=None, **kw):
        stop.append({"code": code, "name": (r["fqdn"].rstrip(".") + " " + r["rtype"]) if r else "", **kw})

    def wanted(o, old=None):
        t, n = clean_type(o.get("rtype", "")), clean_name(o.get("name", "@"))
        fq = absolute(n, z)
        if fq.lower() != z and not fq.lower().endswith("." + z):
            raise ZoneError(f"{fq} does not belong to this domain")
        r = {"id": None, "name": changes.relative(fq, zone), "fqdn": fq, "rtype": t, "rdata": "", "canon": "", "ttl": seconds(o.get("ttl")), "locked": False, "why": ""}
        if t not in data["types"]:
            say("type", r)
            return None
        if t == "NS" and fq.lower() == z:
            say("ns", r)
            return None
        r["canon"] = r["rdata"] = canon(t, str(o.get("rdata") or ""), zone)
        raw = {"id": None, "name": "" if r["name"] == "@" else r["name"], "type": t, "ttl": int(r["ttl"] or 0)}
        if old and old["rtype"] == t and old["canon"] == r["canon"]:
            raw |= {"data": old["raw"]["data"], "aux": old["raw"]["aux"]}    # only its name or TTL changes, the value stays letter by letter
        else:
            d, a = encode(t, r["rdata"], zone, data["bare"], [old["raw"]] if old and old["rtype"] == t else data["records"])
            raw |= {"data": d, "aux": a}
        return r | {"raw": raw}

    for o in ops:
        if o.get("op") == "add":
            if r := wanted(o):
                steps.append({"do": "add", "old": None, "new": r})
            continue
        b = o.get("base") or {}
        try:
            old = by.get(int(str(o.get("id") or "").lstrip("w")))
            try:
                value = canon(b["rtype"], b["rdata"], zone)
            except (ZoneError, IndexError):
                value = str(b["rdata"])
            want = (str(b["fqdn"]).lower(), b["rtype"], value, str(b.get("ttl") or ""))
        except (KeyError, ValueError):
            raise CloudError("the change does not say what it was made from, discard it and make it again") from None
        if not old:                                              # deleted and written again meanwhile with the same value
            old = next((r for r in cur if ident(r) == want and r["id"] not in used), None)
        if not old or ident(old) != want:
            say("moved", {"fqdn": str(b["fqdn"]), "rtype": b["rtype"]}, now=f"{old['rdata']} ({old['ttl']})" if old else "")
            continue
        if old["locked"]:
            say("ns" if old["why"] == "ns" else "type", old)
            continue
        if old["id"] in used:
            raise CloudError("one record is changed twice, discard the changes and make them again")
        used.add(old["id"])
        if o.get("op") == "delete":
            steps.append({"do": "delete", "old": old, "new": None})
        elif r := wanted(o, old):
            if ident(r) != ident(old) and (r["ttl"] or ident(r, False) != ident(old, False)):
                if r["rtype"] == old["rtype"]:
                    steps.append({"do": "set", "old": old, "new": r | {"id": old["id"]}})
                else:
                    steps += [{"do": "delete", "old": old, "new": None}, {"do": "add", "old": None, "new": r}]
    # a record that is deleted and added again stays where it is
    for a in [s for s in steps if s["do"] == "add"]:
        d = next((s for s in steps if s["do"] == "delete" and ident(s["old"], False) == ident(a["new"], False)), None)
        if d:
            steps.remove(a), steps.remove(d)
            if a["new"]["ttl"] and a["new"]["ttl"] != d["old"]["ttl"]:
                steps.append({"do": "set", "old": d["old"], "new": a["new"] | {"id": d["old"]["id"], "raw": a["new"]["raw"] | {k: d["old"]["raw"][k] for k in ("data", "aux")}}})
    gone, new = {s["old"]["id"] for s in steps if s["old"]}, [s["new"] for s in steps if s["new"]]
    final = sorted([r for r in cur if r["id"] not in gone] + new, key=place(z))
    warn = check(final, new, z, say)
    cn = {r["fqdn"].lower() for r in new + [s["old"] for s in steps if s["old"]] if r["rtype"] == "CNAME"}

    def order(s):                                                # a CNAME cannot stand beside anything else, so its place is cleared first; otherwise nothing is missing in between
        return 0 if s["do"] == "delete" and s["old"]["fqdn"].lower() in cn else {"set": 1, "add": 2, "delete": 3}[s["do"]]
    return {"cur": cur, "final": final, "steps": sorted(steps, key=order), "stop": stop, "warn": warn}


def check(final: list[dict], new: list[dict], z: str, say) -> list[dict]:
    warn, names, seen = [], {}, Counter(ident(r, False) for r in final)
    for r in final:
        names.setdefault(r["fqdn"].lower(), []).append(r)
    for r in new:
        l = names[r["fqdn"].lower()]
        if r["rtype"] == "CNAME" and r["fqdn"].lower() == z:
            say("apex", r)
        elif len(l) > 1 and any(x["rtype"] == "CNAME" for x in l):
            say("cname", r)
        elif seen[ident(r, False)] > 1:
            say("twice", r)
        if r["rtype"] in ("A", "AAAA"):
            a = ipaddress.ip_address(r["canon"])
            if not a.is_global or a.is_multicast:
                warn.append({"code": "private", "name": r["fqdn"].rstrip("."), "ip": str(a)})
        to = r["canon"].split()[-1] if r["rtype"] in ("CNAME", "MX", "SRV", "NS") else ""
        if to.endswith("." + z) and to not in names and "*." + to.partition(".")[2] not in names:
            warn.append({"code": "nowhere", "name": r["fqdn"].rstrip("."), "to": to.rstrip(".")})
    return warn


def bulk(p: dict) -> dict | None:
    """A change of a large part of the domain has to be confirmed on purpose. The code belongs to exactly this change of exactly this state."""
    n = Counter(s["do"] for s in p["steps"])
    if not (n["delete"] >= 5 or n["delete"] >= 2 and n["delete"] * 2 >= len(p["cur"]) or len(p["steps"]) >= 10):
        return None
    say = json.dumps([[s["do"], s["old"] and [s["old"]["id"], *ident(s["old"])], s["new"] and [*ident(s["new"])]] for s in p["steps"]] + [len(p["cur"])])
    return {"code": hashlib.sha256(say.encode()).hexdigest()[:20], "total": len(p["cur"])}


def _result(z: dict, p: dict) -> dict:
    a, b, path = text(p["cur"], z["name"]), text(p["final"], z["name"]), PRE + z["name"]
    n = Counter(s["do"] for s in p["steps"])
    return {"cloud": True, "zone": z["name"], "files": [{"path": path, "diff": core.udiff(a, b, path), "new": False}] if p["steps"] else [], "delete": [], "checks": [], "stop": p["stop"], "warn": p["warn"],
            "ok": not p["stop"], "bulk": bulk(p), "count": {"add": n["add"], "set": n["set"], "delete": n["delete"]}}


def preview(db: DB, zid, ops: list[dict]) -> dict:
    """What would be done, compared with the present state at Webglobe."""
    z = zone_row(db, zid)
    sync(db, z)
    return _result(z, plan(z["data"], z["name"], ops))


# -------------------------------------------------------------------- publishing

def count(recs: list[dict]) -> Counter:
    return Counter(ident(r) for r in recs)


def differs(now: list[dict], want: list[dict]) -> bool:
    """A new record without a TTL gets the one of the domain."""
    a, loose = count(now), Counter()
    for r in want:
        if r["ttl"]:
            a[ident(r)] -= 1
        else:
            loose[ident(r, False)] += 1
    left = Counter()
    for k, n in a.items():
        if n < 0:
            return True
        left[k[:3]] += n
    return any(left[k] != loose[k] for k in {*left, *loose})


def read_back(c: Client, z: dict, want: list[dict] | None = None) -> dict | None:
    data = None
    for n in range(3):
        try:
            data = c.zone(z["domain_id"])
            if want is None or not differs(records(data, z["name"]), want):
                break
        except CloudError as e:
            print("webglobe:", e, flush=True)
        time.sleep(1 + n)
    return data


def give_back(c: Client, z: dict, p: dict, data: dict) -> None:
    """Returns the finished steps of a publishing that failed. Works from what is really there and touches only the records of the plan."""
    now = records(data, z["name"])
    by, first = {r["id"]: r for r in now}, {r["id"] for r in p["cur"]}
    for s in reversed(p["steps"]):
        try:
            if s["do"] == "add":
                mine = next((r for r in now if r["id"] not in first and ident(r, False) == ident(s["new"], False)), None)
                if mine:
                    now.remove(mine)
                    c.delete(z["domain_id"], mine["id"])
                continue
            live = by.get(s["old"]["id"])
            if s["do"] == "set" and live:
                if ident(live, False) == ident(s["new"], False) and ident(live) != ident(s["old"]):
                    c.set(z["domain_id"], live["id"], s["old"]["raw"])
            elif not live and not any(ident(r, False) == ident(s["old"], False) for r in now):
                c.add(z["domain_id"], s["old"]["raw"])
        except CloudError as e:
            print("webglobe, returning:", e, flush=True)


def publish(db: DB, zid, ops: list[dict], user: str, message: str = "", source: str = "ui", sure=None) -> dict:
    """Writes the changes one record at a time. When one fails, the finished ones are returned, so that the domain is not left half changed."""
    with LOCK:
        z = zone_row(db, zid)
        sync(db, z)
        p = plan(z["data"], z["name"], ops)
        if p["stop"]:
            raise CloudError("these changes cannot be published, open the review again")
        if z["data"]["moving"]:
            raise CloudError("the domain is being transferred, its DNS cannot be changed now")
        if not p["steps"]:
            return {"cloud": True, "files": [], "change": None, "same": True}
        b = bulk(p)
        if b and (not isinstance(sure, dict) or str(sure.get("name") or "").strip().lower().rstrip(".") != z["name"] or sure.get("code") != b["code"]):
            raise CloudError("this changes a large part of the domain and was not confirmed, or the domain changed meanwhile. Open the review again")
        c = client(db)
        db.x("UPDATE cloud_zones SET pending=%s WHERE id=%s", json.dumps([user, source, message]), z["id"])
        db.conn.commit()                                         # survives a stop of the application in the middle
        try:
            for s in p["steps"]:
                if s["do"] == "add":
                    ask(db, lambda c: c.add(z["domain_id"], s["new"]["raw"]))
                elif s["do"] == "set":
                    ask(db, lambda c: c.set(z["domain_id"], s["old"]["id"], s["new"]["raw"]))
                else:
                    ask(db, lambda c: c.delete(z["domain_id"], s["old"]["id"]))
        except CloudError as e:
            why = str(e)
            data = read_back(c, z)
            if data and differs(records(data, z["name"]), p["cur"]):
                give_back(c, z, p, data)
                data = read_back(c, z, p["cur"])
            if not data:
                raise CloudError("the connection was lost in the middle, it is not known what was written. Read the domain again and check it: " + why) from None
            store(db, z, data, user, source, message)
            if differs(records(data, z["name"]), p["cur"]):
                raise CloudError("only a part was written and it could not be returned, see the history of the domain: " + why) from None
            raise CloudError("nothing was changed, the domain is as it was before: " + why) from None
        data = read_back(c, z, p["final"])
        if not data:
            return {"cloud": True, "files": [PRE + z["name"]], "change": None, "unseen": True}
        cid = store(db, z, data, user, source, message)
        return {"cloud": True, "files": [PRE + z["name"]], "change": cid, "differs": differs(records(data, z["name"]), p["final"])}


# ------------------------------------------------------------------------- undo

def undo(db: DB, cid: int, only: dict | None, back: bool) -> tuple[str, list[dict], list, int]:
    """Operations that take back one change, or return the domain to the state right after it."""
    v = db.one("SELECT * FROM versions WHERE change_id=%s AND kind='cloud'", cid)
    if not v:
        raise CloudError("the change does not exist")
    z = db.one("SELECT id, name FROM cloud_zones WHERE name=%s", v["path"][len(PRE):])
    if not z:
        raise CloudError("import the domain again first")
    zid = f"c{z['id']}"
    sync(db, z)
    cur, notes = records(z["data"], z["name"]), []
    doc, shown = Zone(text(cur, z["name"]), z["name"]), [r for r in cur if plain(r)]
    for n, i in enumerate(doc.items):
        i.id = -1 - n
    for i, r in zip(doc.records(), shown, strict=True):
        i.id = r["id"]
    new = changes.text(v)
    if back:
        ps = changes.compare(changes.numbered(new, z["name"]), changes.rows(doc))
    else:
        old = changes.text(changes.previous(db, v))
        if old is None:
            raise CloudError("this is the first import, there is nothing to go back to")
        ps = changes.compare(changes.numbered(old, z["name"]), changes.numbered(new, z["name"]))
        if only is not None:
            ps = changes.picked(db, v, ps, {int(x) for x in only.get(str(v["id"]), [])})
    by, ops = {r["id"]: r for r in cur}, []
    for o in changes.undo_zone(doc, ps, notes):
        r = by.get(o.get("id"))
        if r and r["locked"] or not r and (o["rtype"] not in z["data"]["types"] or o["rtype"] == "NS" and o["name"] == "@"):
            notes.append({"code": "locked", "text": f"{r['fqdn'].rstrip('.') if r else z['name']} {r['rtype'] if r else o['rtype']}"})
            continue
        ops.append(o | ({"id": f"w{r['id']}", "base": {k: r[k] for k in ("fqdn", "rtype", "rdata", "ttl")}} if r else {}))
    later = db.one("SELECT COUNT(*) n FROM versions WHERE path=%s AND id>%s", v["path"], v["id"])["n"]
    return zid, ops, notes, later


def poller() -> None:
    """Notices changes made in the administration of Webglobe. Only reads."""
    while True:
        time.sleep(60)
        try:
            with connect() as db:
                if not settings(db)["secret"]:
                    continue
                for z in db.q("SELECT id, name FROM cloud_zones WHERE tried IS NULL OR tried < UTC_TIMESTAMP() - INTERVAL %s SECOND ORDER BY tried LIMIT 20", EVERY):
                    try:
                        sync(db, z)
                    except CloudError as e:
                        print("webglobe:", z["name"], e, flush=True)
        except Exception as e:                                   # noqa: BLE001
            print("webglobe:", e, flush=True)
