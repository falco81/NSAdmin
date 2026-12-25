"""The IP plan: networks, VLANs and notes written by people, joined with what routers, DHCP and DNS already know.

Nothing here changes DNS or a router. A network known only to a router is shown too; it is stored once somebody edits it."""
from __future__ import annotations

import ipaddress
import json
from bisect import bisect_left, bisect_right

from . import core, dhcp
from .store import DB

COLORS = ("blue", "gold", "green", "violet", "coral", "pink", "teal")
NET_TEXT = {"name": 100, "customer": 100, "contact": 200, "address": 200, "acl": 100, "speed": 60, "note": 2000}
IP_TEXT = dict(NET_TEXT)
LOOKS = tuple(str(i) for i in range(1, 11))
STATES = ("", "used", "reserved")
WINDOW = 8                                                       # bits of one page, 256 addresses
SECTIONS = 8
SYNCED = {"net": ("name", "vlan", "gateway"), "ip": ("name",), "vlan": ("name",)}   # fields a router fills in until somebody takes them over


class IpamError(Exception):
    pass


def taken(r: dict, kind: str) -> list[str]:
    """Fields of a stored row that a person took over, even to keep them empty. The others follow the router."""
    own = r.get("own")
    return [k for k in SYNCED[kind] if (r[k] if own is None else k in own.split(","))]


def _own(d: dict, x: dict, kind: str) -> str:
    """The same for a form: without a list of fields those that are filled in; a field that is not taken over stores nothing."""
    l = d.get("own")
    if l is not None and (not isinstance(l, list) or any(k not in SYNCED[kind] for k in l)):
        raise IpamError("wrong list of fields")
    own = [k for k in SYNCED[kind] if (x[k] if l is None else k in l)]
    for k in SYNCED[kind]:
        if k not in own:
            x[k] = None if k == "vlan" else ""
    return ",".join(own)


def router_name(lease: dict | None, dev: dict | None) -> str:
    """What the router says about one address. A MAC address is not a name."""
    s = (lease and (lease["host"] or lease["comment"])) or (dev and dev["name"]) or ""
    return "" if s in [x["mac"] for x in (lease, dev) if x] else s


# --------------------------------------------------------------------- reading

def dns_rows(db: DB) -> list[tuple]:
    """Every address in the zones managed here: (address, is it a PTR record, record id, zone id, name)."""
    out = []
    for r in db.q("SELECT r.id, r.name, r.fqdn, r.rtype, r.rdata, z.id zone_id, z.name zone FROM records r JOIN zones z ON z.file_id=r.file_id WHERE r.kind='record' "
                  "AND z.type='master' AND r.rtype IN ('A','AAAA','PTR') ORDER BY z.pos, r.pos"):
        ptr = r["rtype"] == "PTR"
        a = dhcp.from_reverse(r["fqdn"]) if ptr else dhcp.addr(r["rdata"].split()[0])
        if a is None or a.is_loopback:
            continue
        out.append((a, ptr, r["id"], r["zone_id"], (r["rdata"] if ptr else core.shown(r["name"], r["fqdn"], r["zone"])).rstrip(".")))
    return out


def reverse_net(name: str):
    """The network a reverse zone stands for, or None."""
    p = name.lower().split(".")[:-2]
    try:
        if name.lower().endswith(".in-addr.arpa") and 1 <= len(p) <= 3 and all(x.isdigit() for x in p):
            return ipaddress.ip_network(".".join(p[::-1] + ["0"] * (4 - len(p))) + f"/{len(p) * 8}")
        if name.lower().endswith(".ip6.arpa") and 1 <= len(p) <= 31 and all(len(x) == 1 for x in p):
            return ipaddress.ip_network((int("".join(p[::-1]).ljust(32, "0"), 16), len(p) * 4)) if len(p) else None
    except ValueError:
        return None
    return None


def _use(book: dict, a) -> dict:
    return book.setdefault(a, {"a": [], "ptr": [], "dev": None, "lease": None, "plan": None, "router": False})


def addresses(db: DB, v: dict) -> dict:
    """Everything known about single addresses: names, leases, devices and notes."""
    book: dict = {}
    for a, ptr, rid, zid, name in dns_rows(db):
        _use(book, a)["ptr" if ptr else "a"].append(name)
    for l in v["leases"]:
        x = _use(book, dhcp.addr(l["ip"]))
        if not x["lease"] or l["active"]:
            x["lease"] = {k: l[k] for k in ("host", "mac", "static", "active", "online", "comment")}
    for d in v["devices"]:
        for i in d["ips"]:
            if i.get("kind") == "random" and not i["dns"]:
                continue                                         # temporary addresses change every day
            x = _use(book, dhcp.addr(i["ip"]))
            if d["own"]:
                x["router"] = True
            if not x["dev"] or i["online"] and not x["dev"]["online"]:
                x["dev"] = {"mac": d["mac"], "name": dhcp.title(d), "own": d["own"], "online": i["online"], "last": i["last"], "vendor": d["vendor"], "dhcp": "dhcpv6" in i["src"], "static": i["static"]}
    for r in db.q("SELECT * FROM ipam_ips"):
        if a := dhcp.addr(r["ip"]):
            if a in book or r["state"] or any(r[k] for k in IP_TEXT):       # a name kept empty does not make the address used
                _use(book, a)["plan"] = {k: r[k] for k in ("state", *IP_TEXT)} | {"own": taken(r, "ip")}
    return book


def networks(db: DB, v: dict, book: dict) -> list[dict]:
    """Planned networks merged with those of routers, DHCP servers and reverse zones, sorted, parents before children."""
    out: dict = {}

    def at(n, src: str) -> dict:
        x = out.setdefault(n, {"_n": n, "net": str(n), "v": n.version, "lo": int(n[0]), "hi": int(n[-1]), "p": n.prefixlen, "src": [], "planned": False, "vlan": None, "gateway": "",
                               "iface": "", "color": "", **{k: "" for k in NET_TEXT}, "auto": {"name": "", "vlan": None, "gateway": ""}, "own": [], "pools": []})
        if src not in x["src"]:
            x["src"].append(src)
        return x

    def know(x: dict, name="", vlan=None, gateway="") -> None:
        a = x["auto"]
        a["name"], a["vlan"], a["gateway"] = a["name"] or name, a["vlan"] or vlan, a["gateway"] or gateway

    real = lambda n: n and int(n[0]) and not (n.version == 4 and n[0].is_reserved) and not n.is_loopback and not n.is_link_local and not n.is_multicast and (8 <= n.prefixlen <= 31 if n.version == 4 else 16 <= n.prefixlen <= 127)
    mine: dict = {}
    for d in v["devices"]:
        if d["own"]:
            for i in d["ips"]:
                mine.setdefault(i.get("iface", ""), []).append(dhcp.addr(i["ip"]))
    for n, s in v["_segments"]:
        if real(n):
            x = at(n, "router")
            x["iface"] = x["iface"] or s["name"]
            vlan = int(s["vlan"]) if str(s["vlan"] or "").isdigit() else None
            know(x, s["comment"] or s["name"], vlan, next((str(i) for i in mine.get(s["name"], []) if i.version == n.version and i in n), ""))
    for w in v["networks"]:
        n = dhcp.network(w["address"])
        if real(n):
            x = at(n, "dhcp")
            know(x, w["comment"], None, w["gateway"].split(",")[0].strip())
            x["pools"] += [list(r) for r in w["_r"]]
    for r in db.q("SELECT * FROM ipam_nets"):
        x = at(ipaddress.ip_network(r["net"]), "plan")
        x["planned"] = True
        x.update({k: r[k] for k in ("vlan", "gateway", "color", *NET_TEXT)}, updated=r["updated"], user=r["user"], own=taken(r, "net"))
    # a /24 or /64 of the reverse zones and of private addresses in use, unless a network already covers it closely
    known = list(out)
    close = [n for n in known if n.prefixlen > (16 if n.version == 4 else 48)]
    extra = set()
    for r in db.q("SELECT name FROM zones WHERE type='master' AND name LIKE %s", "%.arpa"):
        n = reverse_net(r["name"])
        if n and real(n):
            extra.add(n)
    for a in book:
        n = ipaddress.ip_network((a, 24 if a.version == 4 else 64), strict=False)
        if any(c.version == a.version and a in c for c in close):
            continue
        if real(n) and n.is_private and not (a.version == 6 and n[0] == a and not book[a]["a"]):
            extra.add(n)
    for n in extra:
        if not any(c.version == n.version and c != n and n.subnet_of(c) for c in close):
            at(n, "dns")
    names = {x["vid"]: x["name"] for x in vlans(db, v, [])}
    rows = sorted(out.values(), key=lambda x: (x["v"], x["lo"], x["p"]))
    used = {4: sorted(int(a) for a in book if a.version == 4), 6: sorted(int(a) for a in book if a.version == 6)}
    stack, before = [], {}
    for x in rows:
        while stack and not (stack[-1]["v"] == x["v"] and stack[-1]["hi"] >= x["hi"]):
            stack.pop()
        x["parent"] = stack[-1]["net"] if stack else ""
        x["depth"], x["kids"] = len(stack), 0
        if stack:
            stack[-1]["kids"] += 1
        stack.append(x)
        for k in SYNCED["net"]:
            if k not in x["own"]:
                x[k] = x["auto"][k]
        x["vlan_name"] = names.get(x["vlan"], "")
        x["live"] = "router" in x["src"] or "dhcp" in x["src"]
        x["used"] = count(used[x["v"]], x["lo"], x["hi"])
        x["size"] = max(1, x["hi"] - x["lo"] + 1 - (2 if x["v"] == 4 and x["p"] < 31 else 0)) if x["hi"] - x["lo"] < 2 ** 32 else 0
        if not x["color"]:                                       # neighbours must differ, otherwise the colour stays the same between visits
            i = sum(x["net"].encode()) % len(COLORS)
            last = before.get(x["parent"])
            x["color"] = COLORS[(i + 1) % len(COLORS)] if COLORS[i] == last else COLORS[i]
        before[x["parent"]] = x["color"]
    return rows


def count(l: list[int], lo: int, hi: int) -> int:
    return bisect_right(l, hi) - bisect_left(l, lo)


def public(x: dict | None) -> dict | None:
    return x and {k: v for k, v in x.items() if k not in ("_n", "lo", "hi", "pools")}


def vlans(db: DB, v: dict, nets: list[dict]) -> list[dict]:
    out: dict = {}

    def at(vid: int) -> dict:
        return out.setdefault(vid, {"vid": vid, "name": "", "note": "", "planned": False, "auto": {"name": ""}, "own": [], "routers": [], "nets": []})
    for r in db.q("SELECT * FROM ipam_vlans"):
        at(r["vid"]).update(name=r["name"], note=r["note"], planned=True, own=taken(r, "vlan"))
    for r in v["_vlans"]:
        x = at(r["vid"])
        if r["name"] not in x["routers"]:
            x["routers"].append(r["name"])
        x["auto"]["name"] = x["auto"]["name"] or r["comment"] or r["name"]
    for x in out.values():
        if "name" not in x["own"]:
            x["name"] = x["auto"]["name"]
    for n in nets:
        if n["vlan"]:
            at(n["vlan"])["nets"].append({k: n[k] for k in ("net", "name", "color", "used", "customer")})
    return [out[k] for k in sorted(out)]


# --------------------------------------------------------------------- layout

def cidrs(ver: int, lo: int, hi: int) -> list:
    mk = ipaddress.IPv4Address if ver == 4 else ipaddress.IPv6Address
    return list(ipaddress.summarize_address_range(mk(lo), mk(hi)))


def blocks(nets: list[dict], win) -> list[dict]:
    """Divides a network into its smallest parts: subnets, free blocks, and the rest of a network that is in use as a whole."""
    lo, hi, ver = int(win[0]), int(win[-1]), win.version
    over = [n for n in nets if n["v"] == ver and n["lo"] <= lo and n["hi"] >= hi]
    kids = [n for n in nets if n["v"] == ver and n["lo"] >= lo and n["hi"] <= hi and not (n["lo"] == lo and n["hi"] == hi)]
    out: list = []

    def put(kind: str, owner, n) -> None:
        out.append({"kind": kind, "net": owner, "cidr": str(n), "s": int(n[0]) - lo, "n": n.num_addresses, "p": n.prefixlen})

    def fill(owner, a: int, b: int, below: list[dict]) -> None:
        if not below:
            for n in cidrs(ver, a, b):
                put("net" if owner else "free", owner, n)
            return
        pos = a
        gap = "rest" if owner and owner["live"] else "free"
        i = 0
        while i < len(below):
            k = below[i]
            j = i + 1
            while j < len(below) and below[j]["hi"] <= k["hi"]:
                j += 1
            if k["lo"] > pos:
                for n in cidrs(ver, pos, k["lo"] - 1):
                    put(gap, owner if gap == "rest" else None, n)
            fill(k, k["lo"], k["hi"], below[i + 1:j])
            pos, i = k["hi"] + 1, j
        if pos <= b:
            for n in cidrs(ver, pos, b):
                put(gap, owner if gap == "rest" else None, n)
    top = max(over, key=lambda n: n["p"], default=None)
    if top and not kids and top["kids"] and not top["live"] and (top["lo"], top["hi"]) != (lo, hi):
        top = None                                                # an unused part of a network that is divided elsewhere
    fill(top, lo, hi, kids)
    return out


def cell(ver: int, i: int, a, x: dict | None, b: dict) -> dict:
    n = b["net"]
    c: dict = {"i": i, "ip": str(a), "st": "none" if b["kind"] == "free" else "free"}
    if n:
        if int(a) == n["lo"] and n["p"] < (31 if ver == 4 else 127):
            c["edge"] = "net"
        elif int(a) == n["hi"] and n["p"] < (31 if ver == 4 else 127):
            c["edge"] = "bc"
        if str(a) == n["gateway"] or x and x["router"]:
            c["edge"] = "gw"
        if any(p <= int(a) <= q for p, q in n["pools"]):
            c["pool"] = True
    if x:
        d, l, p = x["dev"], x["lease"], x["plan"]
        names = x["a"] or x["ptr"]
        fixed = l and l["static"] or d and d["dhcp"] and d["static"]
        if names:
            c["st"] = "dns"
        elif d or l:
            c["st"] = "res" if fixed and not (d and d["online"]) else "dev"
        elif p and (p["state"] or any(p[k] for k in IP_TEXT)):
            c["st"] = "dev" if p["state"] == "used" else "res"
        c["name"] = (p and p["name"]) or (names[0] if names else "") or ("" if p and "name" in p["own"] else router_name(l, d))
        c["names"], c["ptr"] = x["a"], x["ptr"]
        if d or l:
            c |= {"mac": d and d["mac"] or l and l["mac"] or "", "online": bool(d and d["online"] or l and l["online"]), "last": d["last"] if d else None, "vendor": d["vendor"] if d else "",
                  "dhcp": ("static" if fixed else "dynamic") if l or d and d["dhcp"] else "", "dev": d["name"] if d else l["host"]}
        if x["router"]:
            c["router"] = True
        if p:
            c["plan"] = p
    return c


def _around(nets: list[dict], keys: dict, sect, tile: int) -> dict:
    """A map of small networks (/24 or /64) inside one section."""
    lo, hi, ver, step = int(sect[0]), int(sect[-1]), sect.version, 2 ** (sect.max_prefixlen - tile)
    near = [n for n in nets if n["v"] == ver and n["lo"] <= hi and n["hi"] >= lo and n["p"] > sect.prefixlen]
    out = []
    mk = ipaddress.IPv4Address if ver == 4 else ipaddress.IPv6Address
    for k in range((hi - lo + 1) // step):
        a = lo + k * step
        b = a + step - 1
        cover = max((n for n in near if n["lo"] <= a and n["hi"] >= b), key=lambda n: n["p"], default=None)
        inner = [n for n in near if n["lo"] >= a and n["hi"] <= b and n is not cover]
        used = count(keys[ver], a, b)
        if not (cover or inner or used):
            continue
        who = cover or (inner[0] if inner else None)
        out.append({"k": k, "net": f"{mk(a)}/{tile}", "used": used, "color": who["color"] if who else "", "name": cover["name"] or cover["customer"] if cover else "", "vlan": who["vlan"] if who else None,
                    "subnets": len(inner), "same": bool(cover and cover["lo"] < a)})
    return {"net": str(sect), "count": (hi - lo + 1) // step, "tile": tile, "tiles": out}


def find(nets: list[dict], text: str):
    """The network somebody asked for; a bare address opens the /24 or /64 around it."""
    n = dhcp.network(text)
    if n is None:
        raise IpamError("enter a network such as 192.0.2.0/24")
    if "/" not in text:
        n = ipaddress.ip_network((n[0], 24 if n.version == 4 else 64), strict=False)
    if n.version == 4 and n.prefixlen < 8 or n.version == 6 and n.prefixlen < 16:
        raise IpamError("the network is too large")
    return n


def show(db: DB, text: str, at: str = "") -> dict:
    """One network drawn whole, as a section of 256 addresses, or as a map of smaller networks."""
    v = dhcp.view(db)
    book = addresses(db, v)
    nets = networks(db, v, book)
    keys = {ver: sorted(int(a) for a in book if a.version == ver) for ver in (4, 6)}
    n = find(nets, text)
    lo, hi, ver, bits = int(n[0]), int(n[-1]), n.version, n.max_prefixlen
    me = next((x for x in nets if x["_n"] == n), None)
    over = [x for x in nets if x["v"] == ver and x["lo"] <= lo and x["hi"] >= hi and x["_n"] != n]
    small, wide = (24, 16) if ver == 4 else (64, 56)
    want = dhcp.addr(at)
    want = want if want is not None and want in n else None
    out = {"net": str(n), "v": ver, "p": n.prefixlen, "known": public(me), "over": [public(x) for x in over], "inside": [public(x) for x in nets if x["v"] == ver and x["lo"] >= lo and x["hi"] <= hi and x["_n"] != n],
           "used": count(keys[ver], lo, hi), "mask": str(n.netmask) if ver == 4 else "", "first": str(n[0]), "last": str(n[-1]), "at": str(want) if want is not None else "", "alone": []}
    zones = [(reverse_net(z["name"]), z) for z in db.q("SELECT id, name FROM zones WHERE type='master' AND name LIKE %s", "%.arpa")]
    best = max(((r, z) for r, z in zones if r and r.version == ver and n.subnet_of(r)), key=lambda x: x[0].prefixlen, default=None)
    out["reverse"] = {"id": best[1]["id"], "name": best[1]["name"]} if best else None
    if n.prefixlen < small:
        top = max(n.prefixlen, wide)
        step = 2 ** (bits - top)
        l = keys[ver]
        have = {(i - lo) // step for i in l[bisect_left(l, lo):bisect_right(l, hi)]} | {(x["lo"] - lo) // step for x in nets if x["v"] == ver and x["lo"] >= lo and x["hi"] <= hi and x["p"] > top}
        have = sorted(have) or [0]
        mk = ipaddress.IPv4Network if ver == 4 else ipaddress.IPv6Network
        out |= {"mode": "range", "sections": [_around(nets, keys, mk((lo + k * step, top)), small) for k in have[:SECTIONS]], "more": max(0, len(have) - SECTIONS)}
        return out
    win = n
    if bits - n.prefixlen > WINDOW:                              # a /64 has sections where something is; addresses that devices made up stand alone
        by: dict = {}
        for i in keys[ver][bisect_left(keys[ver], lo):bisect_right(keys[ver], hi)]:
            by.setdefault(i >> WINDOW, []).append(i)
        for x in nets:
            if x["v"] == ver and x["lo"] >= lo and x["hi"] <= hi and x["p"] > n.prefixlen:
                by.setdefault(x["lo"] >> WINDOW, [])
        keep = {k: l for k, l in by.items() if len(l) != 1 or (k << WINDOW) - lo < 2 ** 32}
        mk = ipaddress.IPv6Address
        whole = {"kind": "net", "net": me or max(over, key=lambda x: x["p"], default=None)}
        out["alone"] = [cell(ver, i, mk(l[0]), book[mk(l[0])], whole) for i, l in enumerate(l for k, l in sorted(by.items()) if k not in keep)]
        keep.setdefault(lo >> WINDOW, [])
        sel = int(want) >> WINDOW if want is not None else max(sorted(keep), key=lambda k: len(keep[k]))
        keep.setdefault(sel, by.get(sel, []))
        win = ipaddress.ip_network((sel << WINDOW, bits - WINDOW))
        out["windows"] = [{"net": f"{mk(k << WINDOW)}/{bits - WINDOW}", "first": str(mk(k << WINDOW)), "used": len(keep[k])} for k in sorted(keep)]
        out["before"] = str(mk((sel - 1) << WINDOW)) if sel > lo >> WINDOW else ""
        out["after"] = str(mk((sel + 1) << WINDOW)) if sel < hi >> WINDOW else ""
    bl = blocks(nets, win)
    cells = []
    for k, b in enumerate(bl):
        for i in range(b["s"], b["s"] + b["n"]):
            a = win[i]
            cells.append(cell(ver, i, a, book.get(a), b) | {"b": k})
        b["used"] = sum(c["st"] not in ("free", "none") for c in cells[b["s"]:])
    sect = n.supernet(new_prefix=wide)
    out |= {"mode": "window", "window": {"net": str(win), "bits": bits - win.prefixlen}, "blocks": [{**b, "net": public(b["net"])} for b in bl], "cells": cells, "around": _around(nets, keys, sect, small),
            "peers": [public(x) for x in nets if x["v"] == ver and x["p"] >= small - 4 and x["p"] <= (30 if ver == 4 else 64) and not (x["kids"] and x["p"] < small)]}
    return out


def overview(db: DB) -> dict:
    v = dhcp.view(db)
    nets = networks(db, v, addresses(db, v))
    return {"nets": [public(n) for n in nets], "vlans": vlans(db, v, nets), "colors": COLORS, "routers": len(v["routers"])}


def refs(db: DB, text: str = "") -> dict:
    """What the fields of the plan offer: VLANs, networks, texts used before, and addresses of one network."""
    v = dhcp.view(db)
    book = addresses(db, v)
    nets = networks(db, v, book)
    known: dict = {}
    seen: dict = {k: {} for k in NET_TEXT if k not in ("name", "note")}
    rows = [*db.q("SELECT * FROM ipam_nets"), *db.q("SELECT * FROM ipam_ips")]
    for r in sorted(rows, key=lambda r: r["updated"]):
        for k, l in seen.items():
            if r[k]:
                l[r[k]] = l.get(r[k], 0) + 1
        if r["customer"]:                                        # the newest filled in value wins
            known.setdefault(r["customer"], {}).update({k: r[k] for k in ("contact", "address") if r[k]})
    out = {"vlans": [{**{k: x[k] for k in ("vid", "name", "routers", "planned")}, "nets": [n["net"] for n in x["nets"]]} for x in vlans(db, v, nets)],
           "nets": [{k: n[k] for k in ("net", "name", "color", "vlan")} for n in nets], "hosts": [], "ends": [],
           **{k: [{"v": s, "n": c, **(known[s] if k == "customer" else {})} for s, c in sorted(l.items(), key=lambda i: i[0].lower())] for k, l in seen.items()}}
    n = dhcp.network(text) if "/" in text else None
    if n:
        mine = sorted((a for a in book if a.version == n.version and a in n), key=lambda a: (not book[a]["router"], int(a)))[:300]
        for a in mine:
            x = book[a]
            who = (x["a"] or x["ptr"] or [""])[0].rstrip(".") or router_name(x["lease"], x["dev"]) or (x["plan"] or {}).get("name", "")
            out["hosts"].append({"ip": str(a), "name": who, "router": x["router"]})
        if n.prefixlen < n.max_prefixlen - 1:
            out["ends"] = [str(n[1])] + ([str(n[-2])] if n.version == 4 and n.num_addresses > 4 else [])
    return out


def free(db: DB, text: str, prefix: int, limit: int = 40) -> list[dict]:
    """Places where a network of this size fits, those without any address in use first."""
    v = dhcp.view(db)
    book = addresses(db, v)
    nets = networks(db, v, book)
    n = find(nets, text)
    if not n.prefixlen < prefix <= n.max_prefixlen:
        raise IpamError("this size does not fit into the network")
    lo, hi, step = int(n[0]), int(n[-1]), 2 ** (n.max_prefixlen - prefix)
    kids = [x for x in nets if x["v"] == n.version and x["lo"] >= lo and x["hi"] <= hi and x["_n"] != n]
    keys = sorted(int(a) for a in book if a.version == n.version)
    mk = ipaddress.IPv4Address if n.version == 4 else ipaddress.IPv6Address
    out, a = [], lo
    while a <= hi and len(out) < limit:
        hit = next((x for x in kids if x["lo"] <= a + step - 1 and x["hi"] >= a), None)
        if hit:
            a = max(a + step, (hit["hi"] + step) // step * step)
            continue
        out.append({"net": f"{mk(a)}/{prefix}", "used": count(keys, a, a + step - 1)})
        a += step
    return sorted(out, key=lambda x: x["used"] > 0)


def subnet_of(nets: list[dict], a) -> dict | None:
    """The smallest network an address belongs to."""
    return max((n for n in nets if n["v"] == a.version and n["lo"] <= int(a) <= n["hi"]), key=lambda n: n["p"], default=None)


def ending(n, text: str):
    """An address from what somebody typed: a whole address, or only its end inside a network."""
    text = str(text or "").strip().lower()
    a = dhcp.addr(text) if "/" not in text and "%" not in text else None
    if n.version == 4:
        if a is not None:
            return a
        p = text.lstrip(".").split(".")
        if len(p) > 3 or not all(x.isascii() and x.isdigit() and len(x) < 4 for x in p):
            return None
        return dhcp.addr(".".join(str(n[0]).split(".")[:4 - len(p)] + [str(int(x)) for x in p]))
    if a is None:
        p = text.lstrip(":").split(":")
        if len(p) > 7 or not all(0 < len(x) < 5 for x in p):
            return None
        a = dhcp.addr(":".join(n[0].exploded.split(":")[:8 - len(p)] + p))
    elif a.version == 6 and a not in n and int(a) >> 64 == 0:
        a = ipaddress.IPv6Address(int(n[0]) >> 64 << 64 | int(a))   # ::1:20 means the end of this network
    return a


def offers(n, nets: list[dict], book: dict) -> list[dict]:
    """Free addresses worth offering: the first one, the one after the last address in use, and in IPv6 the next empty section."""
    lo, hi, ver = int(n[0]), int(n[-1]), n.version
    mk = ipaddress.IPv4Address if ver == 4 else ipaddress.IPv6Address
    keys = {int(a) for a in book if a.version == ver and a in n}
    small = [x for x in nets if x["v"] == ver and x["lo"] <= hi and x["hi"] >= lo]
    pools = [q for x in small for q in x["pools"]]
    skip = {x[k] for x in small for k in ("lo", "hi")} | {int(dhcp.addr(x["gateway"])) for x in small if x["gateway"]} | ({lo, hi} if n.prefixlen < n.max_prefixlen - 1 else set())

    def first(i: int) -> int | None:
        for _ in range(70000):
            if i > hi:
                return None
            r = next((q for p, q in pools if p <= i <= q), None)
            if r is not None:
                i = r + 1
            elif i in keys or i in skip:
                i += 1
            else:
                return i
        return None
    # addresses that devices made up are far away from those given by people
    near = [i for i in keys if not any(p <= i <= q for p, q in pools) and (ver == 4 or i - lo < 2 ** 32)]
    top = max(near, default=lo)
    l = [("first", first(lo)), ("after", first(top + 1))]
    if ver == 6 and hi - lo > 255:
        l.append(("section", first(((top >> WINDOW) + 1) << WINDOW)))
    out: list[dict] = []
    for why, i in l:
        if i is not None and str(mk(i)) not in [x["ip"] for x in out]:
            out.append({"why": why, "ip": str(mk(i))})
    return out


def check(db: DB, net: str, text: str) -> dict:
    """Is an address free? Answers while it is being typed, with free addresses to offer and what is around."""
    v = dhcp.view(db)
    book = addresses(db, v)
    nets = networks(db, v, book)
    n = find(nets, net)
    whole = min(n.prefixlen, 64) if n.version == 6 else min(n.prefixlen // 8, 3) * 8
    base = ipaddress.ip_network((n[0], whole), strict=False)[0]
    out: dict = {"net": str(n), "prefix": ".".join(str(base).split(".")[:whole // 8]) + "." if n.version == 4 else str(base), "offers": offers(n, nets, book), "ip": "", "state": "", "near": []}
    if not str(text or "").strip():
        return out
    a = ending(n, text)
    if a is None or a.is_multicast or a.is_loopback or a.is_unspecified:
        return out | {"state": "bad"}

    def look(b) -> dict:
        x = subnet_of(nets, b)
        return cell(b.version, 0, b, book.get(b), {"kind": "net" if x else "free", "net": x})
    x, c = subnet_of(nets, a), look(a)
    state = "used" if c["st"] not in ("free", "none") or c.get("edge") == "gw" else c["edge"] if c.get("edge") == "net" or c.get("edge") == "bc" and a.version == 4 else "free"
    small, step = (24, 32) if a.version == 4 else (64, 32)
    low = int(a) // step * step
    out["near"] = [{"i": i} | {k: y[k] for k in ("ip", "st", "edge", "pool", "name") if y.get(k)} for i in range(step) for y in (look(type(a)(low + i)),)]
    keep = n if a.version == n.version and a in n else x["_n"] if x else ipaddress.ip_network((a, small), strict=False)
    # a large network is a map of small ones, the address is seen only in the small one
    where = keep if keep.prefixlen >= small else ipaddress.ip_network((a, small), strict=False)
    return out | {"ip": str(a), "state": state, "cell": c, "pool": bool(c.get("pool")), "outside": a not in n if a.version == n.version else True, "within": public(x), "open": str(where)}


# --------------------------------------------------------------------- writing

def _text(d: dict, limits: dict) -> dict:
    out = {}
    for k, m in limits.items():
        s = str(d.get(k) or "").strip()
        s = s if k == "note" else " ".join(s.split())
        if len(s) > m:
            raise IpamError("a text is too long")
        out[k] = s
    return out


def _vid(x) -> int | None:
    if x in (None, ""):
        return None
    if not str(x).strip().isdigit() or not 1 <= int(x) <= 4094:
        raise IpamError("the VLAN number is 1 to 4094")
    return int(x)


def parse(text: str):
    text = str(text or "").strip()
    n = dhcp.network(text)
    if n is None or "/" not in text:
        raise IpamError("enter a network such as 192.0.2.0/24")
    if n.prefixlen < (8 if n.version == 4 else 16):
        raise IpamError("the network is too large")
    return n


def save_net(db: DB, d: dict, user: str) -> str:
    n, old = parse(d.get("net")), str(d.get("old") or "")
    x = _text(d, NET_TEXT) | {"vlan": _vid(d.get("vlan")), "color": str(d.get("color") or "")}
    if x["color"] and x["color"] not in COLORS:
        raise IpamError("choose one of the offered colours")
    g = str(d.get("gateway") or "").strip()
    if g:
        a = dhcp.addr(g)
        if a is None or a not in n:
            raise IpamError("the gateway must be an address of this network")
        g = str(a)
    x["gateway"] = g
    x["own"] = _own(d, x, "net")
    new = d.get("vlan_new")
    if new is not None and (not isinstance(new, str) or len(new) > 100):
        raise IpamError("a text is too long")
    if old != str(n) and db.one("SELECT net FROM ipam_nets WHERE net=%s", str(n)):
        raise IpamError("this network is already in the plan")
    if old and old != str(n):
        db.x("DELETE FROM ipam_nets WHERE net=%s", old)
    cols = list(x)
    db.x(f"INSERT INTO ipam_nets (net, user, {', '.join(cols)}) VALUES (%s,%s,{','.join(['%s'] * len(cols))}) ON DUPLICATE KEY UPDATE user=VALUES(user), updated=UTC_TIMESTAMP(), "
         + ", ".join(f"{c}=VALUES({c})" for c in cols), str(n), user, *x.values())
    if new is not None and x["vlan"] and not db.one("SELECT vid FROM ipam_vlans WHERE vid=%s", x["vlan"]):
        save_vlan(db, {"vid": x["vlan"], "name": new})
    return str(n)


def attach(db: DB, vid: int | None, net: str, auto: int | None, user: str) -> None:
    """Puts a network into a VLAN, or into none. The same VLAN as on the router means that the network follows the router."""
    r = db.one("SELECT * FROM ipam_nets WHERE net=%s", net)
    own = [k for k in (taken(r, "net") if r else []) if k != "vlan"] + ([] if vid == auto else ["vlan"])
    db.x("INSERT INTO ipam_nets (net, user, vlan, own) VALUES (%s,%s,%s,%s) ON DUPLICATE KEY UPDATE user=VALUES(user), updated=UTC_TIMESTAMP(), vlan=VALUES(vlan), own=VALUES(own)",
         net, user, None if vid == auto else vid, ",".join(k for k in SYNCED["net"] if k in own))


def remove(db: DB, text: str, inside: bool) -> int:
    """Forgets a planned network, or all planned networks inside it."""
    n = parse(text)
    gone = [r["net"] for r in db.q("SELECT net FROM ipam_nets") if (m := ipaddress.ip_network(r["net"])).version == n.version and (m != n and m.subnet_of(n) if inside else m == n)]
    db.many("DELETE FROM ipam_nets WHERE net=%s", [(g,) for g in gone])
    return len(gone)


def split(db: DB, text: str, prefix: int, user: str) -> int:
    """Divides a network into parts of the same size; parts that are already planned stay as they are."""
    n = parse(text)
    if not n.prefixlen < prefix <= n.max_prefixlen or prefix - n.prefixlen > 8:
        raise IpamError("a network can be divided into 2 to 256 parts")
    have = {r["net"] for r in db.q("SELECT net FROM ipam_nets")}
    rows = [(str(m), user, COLORS[i % len(COLORS)]) for i, m in enumerate(n.subnets(new_prefix=prefix)) if str(m) not in have]
    db.many("INSERT INTO ipam_nets (net, user, color) VALUES (%s,%s,%s)", rows)
    return len(rows)


def save_ip(db: DB, d: dict, user: str) -> str:
    a = dhcp.addr(str(d.get("ip") or ""))
    if a is None:
        raise IpamError("enter one address")
    x, st = _text(d, IP_TEXT), str(d.get("state") or "")
    if st not in STATES:
        raise IpamError("choose the state of the address")
    x["own"] = _own(d, x, "ip")
    if not st and not any(x.values()):
        db.x("DELETE FROM ipam_ips WHERE ip=%s", str(a))
        return str(a)
    x["state"] = st
    cols = list(x)
    db.x(f"INSERT INTO ipam_ips (ip, user, {', '.join(cols)}) VALUES (%s,%s,{','.join(['%s'] * len(cols))}) ON DUPLICATE KEY UPDATE user=VALUES(user), updated=UTC_TIMESTAMP(), "
         + ", ".join(f"{c}=VALUES({c})" for c in cols), str(a), user, *x.values())
    return str(a)


def save_vlan(db: DB, d: dict, user: str = "") -> int:
    """Networks belong to the VLAN itself: they follow a new number, and a VLAN that is gone does not stay behind in them."""
    vid, old = _vid(d.get("vid")), _vid(d.get("old"))
    if not vid:
        raise IpamError("the VLAN number is 1 to 4094")
    if d.get("delete"):
        db.x("DELETE FROM ipam_vlans WHERE vid=%s", vid)
        if not any(r["vid"] == vid for r in dhcp.view(db)["_vlans"]):
            for r in db.q("SELECT * FROM ipam_nets"):
                if r["vlan"] == vid:                             # what the router says is valid again
                    db.x("UPDATE ipam_nets SET vlan=NULL, own=%s WHERE net=%s", ",".join(k for k in taken(r, "net") if k != "vlan"), r["net"])
        return vid
    want = d.get("nets")
    if want is not None and not (isinstance(want, list) and all(isinstance(n, str) for n in want)):
        raise IpamError("wrong list of fields")
    x = _text(d, {"name": 100, "note": 2000})
    x["own"] = _own(d, x, "vlan")
    if old != vid and db.one("SELECT vid FROM ipam_vlans WHERE vid=%s", vid):
        raise IpamError("this VLAN is already in the plan")
    if old and old != vid:
        db.x("DELETE FROM ipam_vlans WHERE vid=%s", old)
        for r in db.q("SELECT * FROM ipam_nets"):
            if r["vlan"] == old:
                db.x("UPDATE ipam_nets SET vlan=%s, own=%s WHERE net=%s", vid, ",".join(taken(r, "net")), r["net"])
    db.x("INSERT INTO ipam_vlans (vid, name, note, own) VALUES (%s,%s,%s,%s) ON DUPLICATE KEY UPDATE name=VALUES(name), note=VALUES(note), own=VALUES(own)", vid, x["name"], x["note"], x["own"])
    if want is not None:
        v = dhcp.view(db)
        for n in networks(db, v, addresses(db, v)):
            if (n["vlan"] == vid) != (n["net"] in want):
                attach(db, vid if n["net"] in want else None, n["net"], n["auto"]["vlan"], user)
    return vid


def look(db: DB) -> str:
    """The look of the plan, one for the whole application."""
    if r := db.one("SELECT v FROM settings WHERE k='ipam'"):
        return str(json.loads(r["v"]).get("look") or "1")
    # up to version 1.9.3 everybody had their own; the first administrator who chose one decides
    for u in db.q("SELECT prefs FROM users ORDER BY role='admin' DESC, last_login DESC"):
        if (k := json.loads(u["prefs"] or "{}").get("ipam")) in LOOKS:
            return save_look(db, k)
    return "1"


def save_look(db: DB, k) -> str:
    if str(k) not in LOOKS:
        raise IpamError("choose one of the offered looks")
    db.x("REPLACE INTO settings (k, v) VALUES ('ipam',%s)", json.dumps({"look": str(k)}))
    return str(k)


HEAD = ["Address", "Network", "State", "Name", "MAC", "VLAN", "Network name", "Customer", "Contact address", "Technical contact", "ACL list", "Speed", "Note"]


def table(db: DB, text: str) -> list[list]:
    """Rows for a spreadsheet: network, gateway and broadcast addresses and everything in use."""
    v = dhcp.view(db)
    book = addresses(db, v)
    nets = networks(db, v, book)
    n = find(nets, text) if text else None
    rows: dict = {}
    for x in nets:
        for a, role in ((x["lo"], "network"), (x["hi"], "broadcast" if x["v"] == 4 else "last")):
            if not x["kids"] and x["p"] < (31 if x["v"] == 4 else 127):
                rows.setdefault((x["v"], a), role)
        if x["gateway"]:
            rows[(x["v"], int(dhcp.addr(x["gateway"])))] = "gateway"
    for a in book:
        rows.setdefault((a.version, int(a)), "")
    out = []
    for (ver, i), role in sorted(rows.items()):
        a = ipaddress.IPv4Address(i) if ver == 4 else ipaddress.IPv6Address(i)
        if n is not None and a not in n:
            continue
        x = subnet_of(nets, a) or {"net": "", "vlan": None, **{k: "" for k in NET_TEXT}}
        b = {"kind": "net", "net": None}
        c = cell(ver, 0, a, book.get(a), b)
        p = c.get("plan") or {}
        pick = lambda k: p.get(k) or x[k]
        out.append([str(a), x["net"], role or {"dns": "DNS", "dev": "device", "res": "reserved"}.get(c["st"], ""), c.get("name", ""), c.get("mac", ""), x["vlan"] or "", x["name"], pick("customer"), pick("address"),
                    pick("contact"), pick("acl"), pick("speed"), p.get("note", "")])
    return out
