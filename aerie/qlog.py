"""Statistics and the log of answered queries, read from the dnstap file that BIND writes."""
from __future__ import annotations

import base64
import ipaddress
import json
import struct
import threading
import time

import dns.rcode
import dns.rdatatype

from . import agent, conffile, dhcp
from .backup import get, put
from .config import cfg
from .store import DB, connect

FILE = "data/aerie.dnstap"
DEFAULT = {"log": True, "days": 7, "summary": 400, "shorten": False}
MAX_ROWS = 6_000_000
TOP = 300                                                       # how many names or devices each finished hour keeps
LAT = (1, 5, 20, 50, 100, 250, 1000)                            # milliseconds
STATE = {"error": "", "lag": 0, "last": 0, "path": ""}
WAKE = threading.Event()


class LogError(ValueError):
    pass


# ------------------------------------------------------------------- parsing

def frames(b: bytes) -> tuple[list[bytes], int]:
    """Data frames of a Frame Streams file and the number of bytes used; an unfinished frame waits for the next reading."""
    out, p = [], 0
    while p + 4 <= len(b):
        n = int.from_bytes(b[p:p + 4])
        if n == 0:                                               # control frame
            if p + 8 > len(b):
                break
            c = int.from_bytes(b[p + 4:p + 8])
            if c > 512:
                raise LogError("damaged file")
            if p + 8 + c > len(b):
                break
            p += 8 + c
            continue
        if n > 1 << 18:
            raise LogError("damaged file")
        if p + 4 + n > len(b):
            break
        out.append(b[p + 4:p + 4 + n])
        p += 4 + n
    return out, p


def fields(b: bytes) -> dict[int, int | bytes]:
    """The top level of one protobuf message."""
    out: dict = {}
    p = 0

    def varint(p):
        r = s = 0
        while True:
            c = b[p]
            r |= (c & 127) << s
            p += 1
            if c < 128:
                return r, p
            s += 7
    while p < len(b):
        k, p = varint(p)
        w = k & 7
        if w == 0:
            v, p = varint(p)
        elif w == 2:
            n, p = varint(p)
            v, p = b[p:p + n], p + n
        elif w == 5:
            v, p = int.from_bytes(b[p:p + 4], "little"), p + 4
        elif w == 1:
            v, p = int.from_bytes(b[p:p + 8], "little"), p + 8
        else:
            raise LogError("damaged file")
        out[k >> 3] = v
    return out


def name_at(m: bytes, p: int) -> tuple[str, int]:
    """A domain name in presentation form, lower case, and the position after it."""
    parts, end, hops = [], None, 0
    while True:
        n = m[p]
        if n == 0:
            p += 1
            break
        if n >= 192:
            end = end or p + 2
            p = (n & 63) << 8 | m[p + 1]
            hops += 1
            if hops > 20:
                raise IndexError
            continue
        parts.append("".join(chr(c) if 33 <= c <= 126 and c not in b'."\\;()@$' else f"\\{c:03d}" for c in m[p + 1:p + 1 + n]).lower())
        p += n + 1
    return ".".join(parts) or ".", end or p


def answer(m: bytes, p: int, count: int) -> str:
    """A short text of the answer section, addresses and targets only."""
    out = []
    for _ in range(min(count, 6)):
        _, p = name_at(m, p)
        t, _, _, n = struct.unpack_from("!HHIH", m, p)
        p += 10
        if t == 1 and n == 4 or t == 28 and n == 16:
            out.append(str(ipaddress.ip_address(m[p:p + n])))
        elif t in (2, 5, 12, 39):
            out.append(name_at(m, p)[0])
        elif t == 15:
            out.append(name_at(m, p + 2)[0])
        elif t not in (46, 47, 50):
            out.append(dns.rdatatype.to_text(t))
        p += n
    return ", ".join(out)[:200]


ASKED: dict[tuple, int] = {}                                  # queries that wait for their answer: BIND writes the two separately


def parse(frame: bytes) -> dict | None:
    """One answered query, or None for anything else. A query is only remembered, so the time to its answer can be measured."""
    d = fields(frame)
    x = fields(d[14]) if isinstance(d.get(14), bytes) else {}
    if x.get(1) == 5 and isinstance(x.get(10), bytes) and 8 in x:  # 5 is CLIENT_QUERY
        if len(ASKED) > 50000:
            for k in list(ASKED)[:25000]:
                del ASKED[k]
        ASKED[(x.get(4), x.get(6), x[10][:2])] = x[8] * 1_000_000 + x.get(9, 0) // 1000
        return None
    m = x.get(14)
    if x.get(1) != 6 or not isinstance(m, bytes) or len(m) < 12:  # 6 is CLIENT_RESPONSE
        return None
    flags, qd, an = struct.unpack_from("!HHH", m, 2)
    if not qd:
        return None
    name, p = name_at(m, 12)
    qtype = struct.unpack_from("!H", m, p)[0]
    t = x.get(12) or x.get(8) or 0
    us = None
    if 12 in x and (q := ASKED.pop((x.get(4), x.get(6), m[:2]), None)) is not None:
        us = x[12] * 1_000_000 + x.get(13, 0) // 1000 - q
        us = us if 0 <= us < 60_000_000 else None
    try:
        a = answer(m, p + 4, an)
    except (IndexError, struct.error, ValueError):
        a = ""
    return {"t": t, "us": us, "client": str(ipaddress.ip_address(x[4])) if 4 in x else "", "name": name[:255], "type": qtype, "rcode": flags & 15,
            "own": bool(flags & 0x0400), "proto": {1: "UDP", 2: "TCP", 3: "DoT", 4: "DoH"}.get(x.get(3), "UDP"), "answer": a}


def domain(name: str) -> str:
    """Names are counted together by their last two labels; reverse names by network."""
    p = name.split(".")
    if name.endswith(".in-addr.arpa"):
        return ".".join(p[-5:]) if len(p) >= 5 else name
    if name.endswith(".ip6.arpa"):
        return ".".join(p[-18:]) if len(p) >= 18 else name
    n = 3 if len(p) >= 3 and len(p[-1]) == 2 and p[-2] in ("co", "com", "org", "net", "gov", "ac", "edu") else 2
    return ".".join(p[-n:])


def shorten(ip: str) -> str:
    a = dhcp.addr(ip)
    return "" if not a else str(ipaddress.ip_network(f"{a}/{24 if a.version == 4 else 64}", strict=False)[0])


# -------------------------------------------------------------------- storing
# qhour.kind: m minutes, f failures in them, c client, n name, d domain, x name that does not exist, e name that failed, t type, r result, p protocol, l speed, o own zones

def add(db: DB, rows: list[dict], s: dict) -> None:
    hours: dict = {}
    for r in rows:
        if s["shorten"]:
            r["client"] = shorten(r["client"])
        h = r["t"] // 3600
        c = hours.setdefault(h, {})
        five = str(r["t"] % 3600 // 300)
        keys = [("m", five), ("c", r["client"]), ("n", r["name"]), ("d", domain(r["name"])), ("t", str(r["type"])), ("r", str(r["rcode"])), ("p", r["proto"]), ("o", str(int(r["own"])))]
        if r["rcode"] == 3:
            keys.append(("x", r["name"]))
        elif r["rcode"]:
            keys += [("e", r["name"]), ("f", five)]
        if r["us"] is not None:
            keys.append(("l", str(next((i for i, x in enumerate(LAT) if r["us"] < x * 1000), len(LAT)))))
        for k in keys:
            c[k] = c.get(k, 0) + 1
    db.many("INSERT INTO qhour (hour, kind, k, n) VALUES (%s,%s,%s,%s) ON DUPLICATE KEY UPDATE n=n+VALUES(n)", [(h, a, b, n) for h, c in hours.items() for (a, b), n in c.items()])
    if not s["log"]:
        return
    names = sorted({r["name"] for r in rows})
    ids: dict = {}
    for i in range(0, len(names), 500):
        part = names[i:i + 500]
        db.many("INSERT IGNORE INTO qnames (name) VALUES (%s)", [(n,) for n in part])
        ids |= {x["name"]: x["id"] for x in db.q(f"SELECT id, name FROM qnames WHERE name IN ({','.join(['%s'] * len(part))})", *part)}
    db.many("INSERT INTO qlog (t, us, client, name_id, type, rcode, own, proto, answer) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)",
            [(r["t"], None if r["us"] is None else min(r["us"], 2 ** 31), r["client"], ids[r["name"]], r["type"], r["rcode"], r["own"], r["proto"], r["answer"]) for r in rows])


def pull() -> bool:
    """Reads one part of the file. True when more is waiting."""
    with connect() as db:
        s, st = get(db, "qlog", DEFAULT), get(db, "qlog_state", {"ino": 0, "pos": 0})
    r = agent.call("tap", ino=st["ino"], pos=st["pos"])
    STATE["path"] = r["path"]
    if not r["path"] or not r["ino"]:
        return False
    data = base64.b64decode(r["data"])
    try:
        fr, used = frames(data)
    except LogError:                                             # skip the rest of a damaged file
        fr, used = [], len(data)
    rows = []
    # each thread of BIND has its own queue, so an answer may be written before its query: queries go first
    for f in sorted(fr, key=lambda f: b"\x08\x05" not in f[:120]):
        try:
            if x := parse(f):
                rows.append(x)
        except (LogError, IndexError, struct.error, ValueError, TypeError):
            continue
    if not used and not r["last"]:                               # an unfinished end of an older file
        used = len(data)
    with connect() as db:                                        # the position and the rows are stored together, so nothing is counted twice
        if rows:
            add(db, rows, s)
        if used or r["ino"] != st["ino"] or r["pos"] != st["pos"]:
            put(db, "qlog_state", {"ino": r["ino"], "pos": r["pos"] + used})
    STATE["lag"] = r["left"]
    if rows:
        STATE["last"] = rows[-1]["t"]
    return bool(used and r["left"])


def tidy() -> None:
    """Keeps the database small: old rows go, finished hours keep only the most frequent entries."""
    now = int(time.time())
    with connect() as db:
        s, st = get(db, "qlog", DEFAULT), get(db, "qlog_tidy", {"hour": 0})
    while True:
        with connect() as db:
            n = db.one("SELECT COUNT(*) n FROM (SELECT id FROM qlog WHERE t < %s LIMIT 20000) x", now - s["days"] * 86400)["n"]
            if n:
                db.x("DELETE FROM qlog WHERE t < %s LIMIT 20000", now - s["days"] * 86400)
        if n < 20000:
            break
    with connect() as db:
        r = db.one("SELECT MIN(id) a, MAX(id) b FROM qlog")
        if r["b"] and r["b"] - r["a"] > MAX_ROWS:
            db.x("DELETE FROM qlog WHERE id < %s LIMIT 200000", r["b"] - MAX_ROWS)
        db.x("DELETE FROM qhour WHERE hour < %s", now // 3600 - s["summary"] * 24)
        for h in range(max(st["hour"], now // 3600 - 48), now // 3600 - 1):
            for k in "cndxe":
                low = db.one("SELECT n FROM qhour WHERE hour=%s AND kind=%s ORDER BY n DESC, k LIMIT 1 OFFSET %s", h, k, TOP)
                if low:
                    db.x("DELETE q FROM qhour q LEFT JOIN (SELECT k FROM qhour WHERE hour=%s AND kind=%s ORDER BY n DESC, k LIMIT %s) t ON t.k=q.k "
                         "WHERE q.hour=%s AND q.kind=%s AND t.k IS NULL", h, k, TOP, h, k)
        put(db, "qlog_tidy", {"hour": now // 3600 - 1})
    with connect() as db:
        db.x("DELETE n FROM qnames n LEFT JOIN qlog q ON q.name_id=n.id WHERE q.id IS NULL")


def collector() -> None:
    next_tidy = time.time() + 120
    while True:
        try:
            while pull():
                pass
            STATE["error"] = ""
            if time.time() > next_tidy:
                next_tidy = time.time() + 1800
                tidy()
        except Exception as e:                                   # noqa: BLE001
            if STATE["error"] != str(e)[:300]:
                print("query log:", repr(e), flush=True)
            STATE["error"] = str(e)[:300]
        WAKE.wait(5 if STATE["path"] else 30)
        WAKE.clear()


# ------------------------------------------------------------------- settings

def clean(d: dict) -> dict:
    try:
        o = {"log": bool(d["log"]), "shorten": bool(d["shorten"]), "days": int(d["days"]), "summary": int(d["summary"])}
    except (KeyError, TypeError, ValueError):
        raise LogError("enter whole numbers") from None
    if not 1 <= o["days"] <= 90 or not 1 <= o["summary"] <= 1100:
        raise LogError("the log can be kept 1 to 90 days, summaries 1 to 1100 days")
    return o


def switch(db: DB) -> dict:
    """The state of the collection and the change of named.conf that turns it on or off."""
    f = db.one("SELECT * FROM files WHERE path=%s", cfg.named_conf)
    text = db.render(f)
    st = conffile.parse(text)
    i = next((n for n, s in enumerate(st) if s.key == "options" and s.kids is not None), None)
    if i is None:
        return {"on": False, "foreign": False, "request": None}
    kids = st[i].kids
    have = [n for n, c in enumerate(kids) if c.key in ("dnstap", "dnstap-output")]
    out = next((c for c in kids if c.key == "dnstap-output"), None)
    on = bool(out and out.arg(1) == "file")
    if have:
        ops = [{"op": "delete", "path": [i, n]} for n in sorted(have, reverse=True)]
    else:
        ops = [{"op": "add", "parent": [i], "text": x} for x in ("dnstap { client; }", f'dnstap-output file "{FILE}" size 20m versions 3')]
    return {"on": on, "foreign": bool(have) and not on, "request": {"conf": {f["path"]: {"sha": f["sha"], "ops": ops}}}}


def status(db: DB) -> dict:
    r = db.one("SELECT COUNT(*) n, MIN(t) a FROM qlog")
    size = db.one("SELECT COALESCE(SUM(data_length + index_length), 0) n FROM information_schema.tables WHERE table_schema=DATABASE() AND table_name IN ('qlog','qnames','qhour')")
    return {"settings": get(db, "qlog", DEFAULT), "rows": r["n"], "since": r["a"], "size": int(size["n"]), "error": STATE["error"], "lag": STATE["lag"], "last": STATE["last"] or db.one("SELECT t FROM qlog ORDER BY id DESC LIMIT 1") and db.one("SELECT t FROM qlog ORDER BY id DESC LIMIT 1")["t"] or 0,
            "first": (db.one("SELECT MIN(hour) h FROM qhour")["h"] or 0) * 3600, **switch(db)}


# -------------------------------------------------------------------- reading

def label(kind: str, k: str) -> str:
    if kind == "t":
        return dns.rdatatype.to_text(int(k))
    return dns.rcode.to_text(int(k)) if kind == "r" else k


def summary(db: DB, hours: int) -> dict:
    """Totals of a period. The previous period of the same length is there for comparison."""
    now = int(time.time())
    first = now // 3600 - hours                                  # the started hour is on top of the whole ones
    top = {}
    for k, n in (("c", 15), ("n", 15), ("d", 15), ("x", 15), ("e", 15), ("t", 20), ("r", 10), ("p", 5), ("l", 10), ("o", 2)):
        top[k] = [{"k": label(k, r["k"]), "n": int(r["n"])} for r in db.q("SELECT k, SUM(n) n FROM qhour WHERE hour >= %s AND kind=%s GROUP BY k ORDER BY n DESC, k LIMIT %s", first, k, n)]
    # 288 columns at most: five minutes, an hour or a day
    if hours <= 24:
        rows = db.q("SELECT hour*3600 + k*300 t, kind, n FROM qhour WHERE hour >= %s AND kind IN ('m','f')", first)
        step = 300
    else:
        rows = db.q("SELECT hour*3600 t, kind, SUM(n) n FROM qhour WHERE hour >= %s AND kind IN ('m','f') GROUP BY hour, kind", first)
        step = 3600 if hours <= 24 * 10 else 86400
    pts: dict = {}
    off = time.localtime().tm_gmtoff
    for r in rows:
        t = int(r["t"])
        t = (t + off) // step * step - off if step == 86400 else t // step * step
        pts.setdefault(t, {"m": 0, "f": 0})[r["kind"]] += int(r["n"])
    if pts and step < 86400:                                     # an empty place is zero, not a straight line between neighbours
        for t in range(min(pts), now, step):
            pts.setdefault(t, {"m": 0, "f": 0})
    total = lambda a, b: int(db.one("SELECT COALESCE(SUM(n),0) n FROM qhour WHERE hour >= %s AND hour < %s AND kind='m'", a, b)["n"])
    oldest = db.one("SELECT MIN(hour) h FROM qhour")["h"]
    clients = db.one("SELECT COUNT(DISTINCT k) n FROM qhour WHERE hour >= %s AND kind='c'", first)["n"]
    return {"points": [{"t": t, "n": x["m"], "f": x["f"]} for t, x in sorted(pts.items())], "step": step, "top": top, "total": total(first, now), "clients": clients,
            "before": round(total(first - hours, first) * (now / 3600 - first) / hours) if oldest and oldest <= first - hours else None, "names": who(db), "lat": LAT}


def who(db: DB) -> dict[str, str]:
    """What to call the clients: their DNS name, else the name of the device."""
    v = dhcp.view(db)
    out = {x["ip"]: dhcp.title(d) for d in v["devices"] for x in d["ips"]}
    return {k: s for k, s in {**out, **{ip: n[0]["name"] for ip, n in v["_names"].items()}, "127.0.0.1": "localhost", "::1": "localhost"}.items() if s != k}


def where(db: DB, q: dict) -> tuple[str, list]:
    w, a = ["1"], []
    if c := (q.get("client") or "").strip():
        if "/" in c:
            raise LogError("enter one address")
        w.append("q.client = %s")
        a.append(str(dhcp.addr(c) or c))
    if n := (q.get("name") or "").strip().lower().rstrip("."):
        esc = n.replace("\\", "\\\\").replace("%", r"\%").replace("_", r"\_")
        if q.get("exact"):
            ids = db.q("SELECT id FROM qnames WHERE name=%s", n)
        else:
            ids = db.q("SELECT id FROM qnames WHERE name LIKE %s LIMIT 5000", esc.replace("*", "%") if "*" in n else f"%{esc}%")
        w.append(f"q.name_id IN ({','.join(str(x['id']) for x in ids) or '0'})")
    if t := (q.get("type") or "").strip().upper():
        try:
            w.append("q.type = %s")
            a.append(int(dns.rdatatype.from_text(t)))
        except Exception:                                        # noqa: BLE001
            raise LogError("unknown record type") from None
    r = q.get("rcode") or ""
    if r == "fail":
        w.append("q.rcode NOT IN (0, 3)")
    elif r.isdigit():
        w.append("q.rcode = %s")
        a.append(int(r))
    if q.get("own") in ("0", "1"):
        w.append("q.own = %s")
        a.append(int(q["own"]))
    if (q.get("slow") or "").isdigit():
        w.append("q.us >= %s")
        a.append(int(q["slow"]) * 1000)
    for k, op in (("from", ">="), ("to", "<=")):
        if (q.get(k) or "").isdigit():
            w.append(f"q.t {op} %s")
            a.append(int(q[k]))
    for k, op in (("before", "<"), ("after", ">")):
        if (q.get(k) or "").isdigit():
            w.append(f"q.id {op} %s")
            a.append(int(q[k]))
    return " AND ".join(w), a


def search(db: DB, q: dict, limit: int = 100) -> list[dict]:
    w, a = where(db, q)
    rows = db.q(f"SELECT q.id, q.t, q.us, q.client, n.name, q.type, q.rcode, q.own, q.proto, q.answer FROM (SELECT * FROM qlog q WHERE {w} ORDER BY q.id DESC LIMIT %s) q "
                "JOIN qnames n ON n.id=q.name_id ORDER BY q.id DESC", *a, limit)
    return [{**r, "type": label("t", r["type"]), "rcode": label("r", r["rcode"]), "own": bool(r["own"])} for r in rows]


def detail(db: DB, q: dict) -> dict:
    """The most frequent partners of one client or name in the last 24 hours."""
    w, a = where(db, {k: q.get(k) for k in ("client", "name", "exact")})
    w += " AND q.id >= %s"                                       # rows are stored in the order of time
    a.append((db.one("SELECT id FROM qlog WHERE t >= %s ORDER BY t, id LIMIT 1", int(time.time()) - 86400) or {"id": 1 << 62})["id"])
    t = db.one(f"SELECT COUNT(*) n, SUM(rcode=3) nx, SUM(rcode NOT IN (0,3)) fail, AVG(us) us, MIN(t) a, MAX(t) b FROM qlog q WHERE {w}", *a)
    out = {k: int(t[k] or 0) for k in ("n", "nx", "fail", "us")} | {"first": t["a"], "last": t["b"]}
    if q.get("client"):
        out["names"] = db.q(f"SELECT n.name k, x.n FROM (SELECT q.name_id, COUNT(*) n FROM qlog q WHERE {w} GROUP BY q.name_id ORDER BY n DESC LIMIT 12) x JOIN qnames n ON n.id=x.name_id ORDER BY x.n DESC", *a)
    else:
        out["clients"] = db.q(f"SELECT q.client k, COUNT(*) n FROM qlog q WHERE {w} GROUP BY q.client ORDER BY n DESC LIMIT 12", *a)
    out["types"] = [{"k": label("t", r["k"]), "n": r["n"]} for r in db.q(f"SELECT q.type k, COUNT(*) n FROM qlog q WHERE {w} GROUP BY q.type ORDER BY n DESC LIMIT 8", *a)]
    return json.loads(json.dumps(out, default=int))


def clear(db: DB) -> None:
    for t in ("qlog", "qhour", "qnames"):
        db.x(f"DELETE FROM {t}")
