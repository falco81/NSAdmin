"""Network data from MikroTik routers (DHCP, ARP, IPv6 neighbours, LLDP, router DNS) compared with DNS. Never changes anything by itself."""
from __future__ import annotations

import ipaddress
import json
import os
import re
import threading
import time
import unicodedata
from datetime import datetime, timedelta, timezone

from cryptography.fernet import Fernet, InvalidToken

from .routeros import Client, RouterError, Untrusted, collect
from .store import DB, connect
from .zonefile import dotted

KEY_FILE = os.environ.get("AERIE_KEY", "/var/lib/aerie/secret.key")
LOCK = threading.Lock()


def _fernet() -> Fernet:
    """Passwords are stored encrypted; the key stays outside the database and its backups."""
    with LOCK:
        try:
            with open(KEY_FILE, "rb") as f:
                return Fernet(f.read())
        except FileNotFoundError:
            k = Fernet.generate_key()
            fd = os.open(KEY_FILE, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(k)
            return Fernet(k)


def seal(p: str) -> str:
    return _fernet().encrypt(p.encode()).decode()


def unseal(s: str) -> str:
    try:
        return _fernet().decrypt(s.encode()).decode()
    except InvalidToken:
        raise RouterError("the stored password cannot be read, enter it again") from None


def client(r: dict) -> Client:
    return Client(r["host"], r["port"], r["mode"], r["username"], unseal(r["secret"]), r["fingerprint"])


def refresh(rid: int) -> str:
    """Reads one router. Returns an error text or an empty string; old data stays when it fails."""
    with connect() as db:
        r = db.one("SELECT * FROM routers WHERE id=%s", rid)
    if not r:
        return ""
    try:
        with client(r) as c:
            data, err = collect(c), ""
    except Untrusted as e:
        data, err = None, str(e)
    except RouterError as e:
        data, err = None, str(e)
    with connect() as db:
        if data is None:
            db.x("UPDATE routers SET last_try=UTC_TIMESTAMP(), error=%s WHERE id=%s", err[:500], rid)
        else:
            res = (data["resource"] or [{}])[0]
            db.x("UPDATE routers SET last_try=UTC_TIMESTAMP(), last_ok=UTC_TIMESTAMP(), since=COALESCE(since, UTC_TIMESTAMP()), error='', identity=%s, version=%s, data=%s WHERE id=%s",
                 (data["identity"] or [{}])[0].get("name", "")[:100], f"{res.get('board-name', '')} {res.get('version', '')}".strip()[:100],
                 json.dumps(data, ensure_ascii=False), rid)
            db.many("INSERT INTO sightings (ip, mac) VALUES (%s,%s) ON DUPLICATE KEY UPDATE last=UTC_TIMESTAMP()", sorted(sighted(data)))
            db.x("DELETE FROM sightings WHERE last < UTC_TIMESTAMP() - INTERVAL IF(ip LIKE %s, 60, 400) DAY", "%:%")
    return err


def poller() -> None:
    while True:
        try:
            with connect() as db:
                due = db.q("SELECT id FROM routers WHERE enabled AND every>0 AND (last_try IS NULL OR last_try <= UTC_TIMESTAMP() - INTERVAL every*60-5 SECOND)")
            for r in due:
                refresh(r["id"])
        except Exception as e:                                  # noqa: BLE001
            print("mikrotik:", e, flush=True)
        time.sleep(20)


# --------------------------------------------------------------- comparison

LIVE = ("reachable",)                                           # "delay" and "probe" only mean that somebody asks, for example a scan


def yes(v) -> bool:
    return v in ("true", "yes", True)


def off(x: dict) -> bool:
    return yes(x.get("disabled")) or yes(x.get("invalid"))


def addr(s: str):
    """IPv4/IPv6 host address without prefix length and interface, or None."""
    try:
        return ipaddress.ip_address((s or "").split("/")[0].split("%")[0].strip())
    except ValueError:
        return None


def network(s: str):
    try:
        return ipaddress.ip_network((s or "").strip(), strict=False)
    except ValueError:
        return None


def from_reverse(fqdn: str):
    """The address a full reverse name stands for, or None."""
    p = fqdn.lower().rstrip(".").split(".")
    if p[-2:] == ["in-addr", "arpa"] and len(p) == 6:
        return addr(".".join(p[3::-1]))
    if p[-2:] == ["ip6", "arpa"] and len(p) == 34:
        h = "".join(p[31::-1])
        return addr(":".join(h[i:i + 4] for i in range(0, 32, 4)))
    return None


def segments(v: dict, net) -> list[dict]:
    """Router interfaces (VLANs) whose network covers this one or lies inside it, the closest match first."""
    out = []
    for c, s in sorted((x for x in v["_segments"] if x[0].version == net.version and x[0].overlaps(net)), key=lambda x: abs(x[0].prefixlen - net.prefixlen)):
        if s["name"] and s not in out:
            out.append(s)
    return out


def net64(i) -> str:
    return str(ipaddress.IPv6Address(int(i) >> 64 << 64))


def mac(s: str) -> str:
    s = (s or "").upper()
    return s if re.fullmatch(r"([0-9A-F]{2}:){5}[0-9A-F]{2}", s) and s != "00:00:00:00:00:00" else ""


def duid_mac(d: str) -> str:
    """The hardware address inside DUID-LLT and DUID-LL."""
    h = re.sub(r"^0x|[^0-9a-f]", "", (d or "").lower())
    m = re.match(r"^(?:0?0010001.{8}|0?0030001)([0-9a-f]{12})$", h)
    return ":".join(m[1][i:i + 2] for i in range(0, 12, 2)).upper() if m else ""


def eui_mac(ip) -> str:
    b = ip.packed[8:] if ip.version == 6 else b""
    return ":".join(f"{x:02X}" for x in (b[0] ^ 2, b[1], b[2], b[5], b[6], b[7])) if b[3:5] == b"\xff\xfe" else ""


def seen_arp(a: dict) -> bool:
    return a.get("complete") != "false" and a.get("status") not in ("failed", "incomplete") and not off(a)


def live(status) -> bool:
    return status in LIVE or not status                           # older RouterOS has no status


def sighted(d: dict) -> set[tuple[str, str]]:
    """Address and MAC pairs that were really in use at the time of reading."""
    out = set()
    for l in d.get("leases", []):
        if l.get("status") == "bound" and not yes(l.get("disabled")):
            out.add((addr(l.get("active-address") or l.get("address")), mac(l.get("active-mac-address") or l.get("mac-address"))))
    for a in d.get("arp", []):
        if seen_arp(a) and live(a.get("status")) and a.get("dynamic") != "false":
            out.add((addr(a.get("address")), mac(a.get("mac-address"))))
    for n in d.get("neighbors6", []):
        if n.get("status") in LIVE:
            out.add((addr(n.get("address")), mac(n.get("mac-address"))))
    return {(str(i), m) for i, m in out if i and m and not i.is_link_local and not i.is_multicast}


def ascii_(s: str) -> str:
    """Czech letters without accents, so 'žárovka' becomes 'zarovka'."""
    return unicodedata.normalize("NFKD", s or "").encode("ascii", "ignore").decode()


def plain(n: str) -> str:
    return re.sub(r"[^a-z0-9]", "", ascii_(n).lower())


def ranges(s: str) -> list[tuple[int, int]]:
    out = []
    for p in (s or "").split(","):
        a, _, b = p.strip().partition("-")
        try:
            if "/" in a:
                n = ipaddress.ip_network(a, strict=False)
                out.append((int(n[0]), int(n[-1])))
            else:
                out.append((int(ipaddress.IPv4Address(a)), int(ipaddress.IPv4Address(b or a))))
        except ValueError:
            continue
    return [x for x in out if x[0] <= x[1]]


def dns_names(db: DB) -> dict[str, list[dict]]:
    """address -> names from A and AAAA records of the zones managed here."""
    out: dict = {}
    for r in db.q("SELECT r.id, r.name, r.fqdn, r.rtype, r.rdata, z.id zone_id, z.name zone FROM records r JOIN zones z ON z.file_id=r.file_id "
                  "JOIN files c ON c.id=z.conf_file_id WHERE r.kind='record' AND r.rtype IN ('A','AAAA') AND z.type='master' AND c.path NOT LIKE %s "
                  "ORDER BY z.pos, r.pos", "%named.rfc1912.zones"):
        if a := addr(r["rdata"].split()[0]):
            full = r["name"] if r["name"].endswith(".") else f"{r['name']}.{dotted(r['zone'])}"
            out.setdefault(str(a), []).append({"id": r["id"], "zone_id": r["zone_id"], "type": r["rtype"],
                                               "name": (full if full.lower() == r["fqdn"] else r["fqdn"]).rstrip(".")})
    return out


def same_name(host: str, comment: str, names: list[dict]) -> bool:
    """True when the device name or the comment on the router matches one of the DNS names."""
    hosts, com = {plain(short(host)), plain(host.split(".")[0])}, plain(comment)
    words = {plain(w) for w in re.split(r"[\s,;:()/]+", comment)}
    for n in names:
        first = plain(n["name"].split(".")[0])
        if first and (first in hosts or first == com or first in words or len(first) > 3 and first in com):
            return True
    return False


def split(s: str) -> list[str]:
    return [x.strip() for x in re.split(r"[,;]", s or "") if x.strip()]


def view(db: DB) -> dict:
    from . import scan
    names = dns_names(db)
    last = {}
    for s in db.q("SELECT ip, mac, last FROM sightings"):
        last[(s["ip"], s["mac"])] = s["last"]
        last[s["ip"]] = max(last.get(s["ip"], s["last"]), s["last"])
    v = {"routers": [], "leases": [], "networks": [], "bindings": [], "prefixes": [], "router_dns": [], "devices": [], "_names": names, "_connected": [], "_segments": [], "_vlans": [],
         "_since": None, "_last": last}
    dev: dict[str, dict] = {}
    seen = set()

    def device(key: str, m: str = "") -> dict:
        return dev.setdefault(key, {"key": key, "mac": m, "host": "", "comment": "", "identity": "", "model": "", "port": "", "iface": "", "own": False, "probe": "", "title": "", "vendor": "", "services": [], "ips": {}})

    def put(d: dict, ip, src: str, online: bool, **kw) -> dict:
        x = d["ips"].setdefault(str(ip), {"ip": str(ip), "v": ip.version, "src": [], "online": False, "static": False, "dns": names.get(str(ip), [])})
        if src not in x["src"]:
            x["src"].append(src)
        x["online"] |= online
        for k, val in kw.items():
            x[k] = x.get(k) or val
        return x

    for r in db.q("SELECT id, name, identity, version, last_ok, last_try, error, data, every, since FROM routers WHERE enabled ORDER BY id"):
        d = json.loads(r.pop("data") or "null")
        since = r.pop("since")
        v["routers"].append({**r, "loaded": d is not None})
        if not d:
            continue
        if since:
            v["_since"] = max(v["_since"] or since, since)
        g = lambda k: d.get(k) or []                              # data stored by 1.1.0 has fewer menus
        _dhcp4(v, r, d, names, seen)
        for l in v["leases"]:
            if l["router"] == r["id"] and l["mac"]:
                x = device(l["mac"], l["mac"])
                x["host"], x["comment"] = x["host"] or l["host"], x["comment"] or l["comment"]
                put(x, addr(l["ip"]), "dhcp", l["active"], static=l["static"])
        for a in g("arp"):
            i, m = addr(a.get("address")), mac(a.get("mac-address"))
            if i and m and seen_arp(a):
                on = live(a.get("status")) and a.get("dynamic") != "false"
                x = device(m, m)
                x["iface"], x["comment"] = x["iface"] or a.get("interface", ""), x["comment"] or a.get("comment", "")
                put(x, i, "arp", on, fixed=a.get("dynamic") == "false")
        by_ll = {}
        for n in g("neighbors6"):
            i, m = addr(n.get("address")), mac(n.get("mac-address"))
            if not i or not m or i.is_multicast or n.get("status") in ("failed", "incomplete", "noarp"):
                continue
            if i.is_link_local:
                by_ll[str(i)] = m
                continue
            x = device(m, m)
            x["iface"] = x["iface"] or n.get("interface", "")
            put(x, i, "nd", n.get("status") in LIVE)
        for b in g("bindings6"):
            if yes(b.get("disabled")):
                continue
            net = network(b.get("address"))
            host = bool(net and net.prefixlen == 128)
            m = duid_mac(b.get("duid")) or by_ll.get(str(addr(b.get("client-address"))), "") or (eui_mac(addr(b.get("client-address"))) if addr(b.get("client-address")) else "")
            o = {"address": str(net[0]) if host else b.get("address", ""), "prefix": not host, "duid": b.get("duid", ""), "mac": m, "server": b.get("server", ""),
                 "host": b.get("fqdn", "").rstrip("."), "comment": b.get("comment", ""), "static": not yes(b.get("dynamic")), "active": b.get("status") == "bound",
                 "status": b.get("status", ""), "expires": b.get("expires-after", ""), "dns": names.get(str(net[0]), []) if host else [], "router": r["id"]}
            v["bindings"].append(o)
            x = device(m or o["duid"] or o["address"], m)
            x["host"], x["comment"] = x["host"] or o["host"], x["comment"] or o["comment"]
            if host:
                put(x, net[0], "dhcpv6", o["active"], static=o["static"])
        for n in g("neighbors"):
            m = mac(n.get("mac-address"))
            if not m:
                continue
            x = device(m, m)
            x["identity"] = x["identity"] or n.get("identity", "") or n.get("system-description", "")[:80]
            x["model"] = x["model"] or " ".join(dict.fromkeys(w for w in (n.get("platform", ""), n.get("board", "")) if w))
            for k in ("address4", "address", "address6"):
                if (i := addr(n.get(k))) and not i.is_link_local:
                    put(x, i, "lldp", True)
        for h in g("bridge_hosts"):
            m = mac(h.get("mac-address"))
            if m in dev and not yes(h.get("local")) and not off(h):
                dev[m]["port"] = dev[m]["port"] or h.get("on-interface") or h.get("interface", "")
        own = device(f"router-{r['id']}")
        own.update(own=True, host=r["identity"] or r["name"], model=r["version"])
        vlans = {x.get("name"): x.get("vlan-id", "") for x in g("vlans")}
        v["_vlans"] += [{"vid": int(x["vlan-id"]), "name": x.get("name", ""), "comment": x.get("comment", "")} for x in g("vlans") if str(x.get("vlan-id", "")).isdigit() and not off(x)]
        for k in ("addresses", "addresses6"):
            for a in g(k):
                i, net = addr(a.get("address")), network(a.get("address"))
                if not i or off(a) or i.is_link_local or i.is_loopback or i.is_unspecified:
                    continue
                put(own, i, "own", True, static=True, iface=a.get("interface", ""), vlan=vlans.get(a.get("interface"), ""))
                v["_connected"].append((net, a.get("interface", "")))
                v["_segments"].append((net, {"name": a.get("interface", ""), "vlan": vlans.get(a.get("interface"), ""), "comment": a.get("comment", "")}))
        _ipv6_prefixes(v, r, g)
        _router_dns(db, v, r, g, names)
    _scanned(db, v, dev, device, put, last)
    last.update({ip: max(last.get(ip, x["scanned"]), x["scanned"]) for d in dev.values() for ip, x in d["ips"].items() if x.get("scanned")})
    for n in v["networks"] + v["prefixes"]:
        n["segments"] = segments(v, network(n["address"]))
    pools = [x for n in v["networks"] for x in n["_r"]]
    recent = utcnow() - timedelta(minutes=20)
    for d in dev.values():
        ips = sorted(d["ips"].values(), key=lambda x: (x["v"], int(addr(x["ip"]))))
        for x in ips:
            i = addr(x["ip"])
            x["pool"] = x["v"] == 4 and any(a <= int(i) <= b for a, b in pools)
            x["last"] = max((y for y in (last.get((x["ip"], d["mac"])), x.get("scanned")) if y), default=None)
            # a quiet device is "stale" on the router within seconds; one that a scan has found before must answer the latest scan
            at = v["_scans"].get(net64(i) if x["v"] == 6 else x["ip"].rsplit(".", 1)[0]) if x.get("scanned") else None
            x["online"] |= bool(x["last"] and x["last"] > recent and not (at and x["last"] < at))
            if x["v"] == 6:
                iid = int(i) & (2 ** 64 - 1)
                x["kind"] = "dhcpv6" if "dhcpv6" in x["src"] else "own" if d["own"] else "eui64" if eui_mac(i) else "manual" if iid < 2 ** 32 else "random"
        d["ips"] = ips
        d["online"] = any(x["online"] for x in ips)
        d["last"] = max((x["last"] for x in ips if x["last"]), default=None)
        d["vendor"] = scan.vendor(d["mac"])
        d["random_mac"] = bool(d["mac"]) and int(d["mac"][1], 16) & 2 != 0
        d["dns"] = list(dict.fromkeys(n["name"] for x in ips for n in x["dns"]))
        d["name"] = d["dns"][0].split(".")[0] if d["dns"] else title(d)
    v["devices"] = sorted((d for d in dev.values() if d["ips"] or d["identity"]), key=lambda d: (not d["own"], not d["ips"], int(addr(d["ips"][0]["ip"])) if d["ips"] else 0))
    for l in v["leases"]:
        l["online"] = l["active"] or any(x["ip"] == l["ip"] and x["online"] for x in dev.get(l["mac"], {}).get("ips", []))
        l["last"] = last.get((l["ip"], l["mac"]))
    v["leases"].sort(key=lambda l: (l["n"], not l["active"]))
    return v


def title(d: dict) -> str:
    """What to call a device: its own name first, then what the scan found."""
    return d["host"] or d["identity"] or d["comment"] or d["probe"] or d["title"] or d["vendor"] or d["mac"] or (next(iter(d["ips"])) if isinstance(d["ips"], dict) else d["ips"][0]["ip"])


def _scanned(db: DB, v: dict, dev: dict, device, put, last: dict) -> None:
    from . import scan
    """Adds what the active scan found; an address without a MAC joins the device that was last seen on it."""
    hosts, v["_scans"] = scan.rows(db)
    owner: dict = {}
    for d in dev.values():
        for ip in d["ips"]:
            old = owner.get(ip)
            if not old or d["own"] or not old["own"] and (last.get((ip, d["mac"])) or datetime.min) > (last.get((ip, old["mac"])) or datetime.min):
                owner[ip] = d
    for h in hosts:
        o = owner.get(h["ip"])
        d = o if o and (o["own"] or not h["mac"] or o["mac"] == h["mac"]) else device(h["mac"] or "ip-" + h["ip"], h["mac"])
        put(d, addr(h["ip"]), "scan", h["up"], scanned=h["last"], via=h["via"], rtt=h["rtt"])
        d["probe"], d["title"] = d["probe"] or h["name"], d["title"] or h["title"]
        d["services"] += [p for p in h["ports"] if p not in d["services"]]


def confirmed(r: dict, net) -> dict[str, str]:
    """Address -> MAC pairs of one network that the router has confirmed in the last seconds."""
    with client(r) as c:
        t = c.read("arp" if net.version == 4 else "neighbors6")
    return {str(i): m for x in t if (i := addr(x.get("address"))) and i in net and (m := mac(x.get("mac-address"))) and seen_arp(x) and live(x.get("status"))
            and x.get("dynamic") != "false"}


def _dhcp4(v: dict, r: dict, d: dict, names: dict, seen: set) -> None:
    pools = {p.get("name"): p for p in d["pools"]}
    allr = []
    for s in d["servers"]:
        if yes(s.get("disabled")):
            continue
        todo, done = [s.get("address-pool", "")], set()
        while todo:                                               # a pool may continue in another one
            p = pools.get(todo.pop())
            if p and p["name"] not in done:
                done.add(p["name"])
                allr += ranges(p.get("ranges", ""))
                todo.append(p.get("next-pool", ""))
    mine = []
    for x in d["leases"]:
        i = addr(x.get("active-address") or x.get("address"))
        if not i or i.version != 4 or yes(x.get("disabled")):
            continue
        m = mac(x.get("active-mac-address") or x.get("mac-address"))
        if (i, m) in seen:
            continue
        seen.add((i, m))
        host, com, dns = x.get("host-name", ""), x.get("comment", ""), names.get(str(i), [])
        mine.append({"ip": str(i), "n": int(i), "mac": m, "host": host, "comment": com, "server": x.get("server", ""), "status": x.get("status", ""),
                     "static": not yes(x.get("dynamic")), "active": x.get("status") == "bound", "blocked": yes(x.get("blocked")), "expires": x.get("expires-after", ""),
                     "router": r["id"], "dns": dns, "pool": any(a <= int(i) <= b for a, b in allr),
                     "state": "none" if not dns else "match" if same_name(host, com, dns) else "unknown" if not host and not com else "differs"})
    v["leases"] += mine
    for n in d["networks"]:
        net = network(n.get("address"))
        if not net:
            continue
        lo, hi = int(net[0]), int(net[-1])
        rs = sorted({(max(a, lo), min(b, hi)) for a, b in allr if a <= hi and b >= lo})
        v["networks"].append({"router": r["id"], "address": str(net), "gateway": n.get("gateway", ""), "dns": split(n.get("dns-server")), "domain": n.get("domain", ""),
                              "comment": n.get("comment", ""), "ranges": [[str(ipaddress.IPv4Address(a)), str(ipaddress.IPv4Address(b))] for a, b in rs],
                              "size": sum(b - a + 1 for a, b in rs), "_r": rs, "leases": sum(lo <= l["n"] <= hi for l in mine),
                              "used": len({l["n"] for l in mine if any(a <= l["n"] <= b for a, b in rs)})})


def _ipv6_prefixes(v: dict, r: dict, g) -> None:
    nd = {n.get("interface"): n for n in g("nd") if not yes(n.get("disabled"))}
    srv = {s.get("interface"): s for s in g("servers6") if not off(s)}
    for a in g("addresses6"):
        net = network(a.get("address"))
        if not net or off(a) or net.is_link_local or net.prefixlen > 127:
            continue
        i = a.get("interface", "")
        n = nd.get(i) or nd.get("all") or {}
        s = srv.get(i, {})
        v["prefixes"].append({"router": r["id"], "address": str(net), "interface": i, "comment": a.get("comment", ""), "slaac": yes(a.get("advertise")),
                              "dhcp": s.get("name", ""), "managed": yes(n.get("managed-address-configuration")), "dns": split(n.get("dns") or n.get("dns-servers")),
                              "router_dns": n.get("advertise-dns", "") not in ("", "no", "false")})


def _router_dns(db: DB, v: dict, r: dict, g, names: dict) -> None:
    """Names the router answers itself. They can hide what BIND says from clients that ask the router."""
    conf = (g("dns") or [{}])[0]
    by_name: dict = {}
    for ip, ns in names.items():
        for n in ns:
            by_name.setdefault(n["name"].lower(), []).append((n["type"], ip, n))
    zones = [z["name"].lower() for z in db.q("SELECT name FROM zones WHERE type='master' AND name NOT LIKE %s AND name <> '.'", "localhost%")]
    entries = []
    for e in g("dns_static"):
        if yes(e.get("disabled")):
            continue
        t = e.get("type") or ("FWD" if e.get("forward-to") else "CNAME" if e.get("cname") else "AAAA" if ":" in e.get("address", "") else "A")
        n = e.get("name", "").lower().rstrip(".")
        o = {"name": e.get("name", "") or e.get("regexp", ""), "regexp": bool(e.get("regexp")), "type": t, "value": e.get("address") or e.get("cname") or e.get("forward-to", ""),
             "sub": yes(e.get("match-subdomain")), "dynamic": yes(e.get("dynamic")), "comment": e.get("comment", ""), "state": "other", "bind": []}
        if n and any(n == z or n.endswith("." + z) for z in zones):
            have = by_name.get(n, [])
            o["bind"] = [ip for ty, ip, _ in have if ty == t]
            o["record"] = next(({"id": x["id"], "zone_id": x["zone_id"]} for ty, _, x in have if ty == t), None)
            if t in ("A", "AAAA"):
                o["state"] = "same" if str(addr(o["value"])) in o["bind"] else "conflict" if o["bind"] else "only"
        entries.append(o)
    v["router_dns"].append({"router": r["id"], "name": r["identity"] or r["name"], "servers": split(conf.get("servers")), "dynamic": split(conf.get("dynamic-servers")),
                            "remote": yes(conf.get("allow-remote-requests")), "entries": entries})


def public(v: dict) -> dict:
    drop = lambda o: {k: x for k, x in o.items() if k[0] != "_" and k != "n"}
    return {k: [drop(x) for x in v[k]] for k in ("routers", "leases", "networks", "bindings", "prefixes", "router_dns", "devices")}


def for_map(v: dict) -> dict:
    """Per IPv4 /24: leases, ranges handed out by DHCP and devices seen in ARP."""
    out: dict = {}
    base = lambda n: str(ipaddress.IPv4Address(n)).rsplit(".", 1)[0]
    net = lambda n: out.setdefault(base(n), {"leases": {}, "pools": [], "arp": {}})
    for l in v["leases"]:
        net(l["n"])["leases"].setdefault(l["n"] & 255, {k: l[k] for k in ("host", "mac", "static", "active", "online", "comment", "state")})
    for x in v["networks"]:
        for a, b in x["_r"]:
            for h in range(a >> 8, min(b >> 8, (a >> 8) + 256) + 1):
                p = [a & 255 if h == a >> 8 else 0, b & 255 if h == b >> 8 else 255]
                if p not in net(h << 8)["pools"]:
                    net(h << 8)["pools"].append(p)
    for c, _ in v["_connected"]:
        if c.version == 4 and c.is_private and 16 <= c.prefixlen <= 29:
            net(int(c[0]))
    for n in v["_scans"]:
        if ":" not in n:
            net(int(ipaddress.IPv4Address(n + ".0")))
    for d in v["devices"]:
        for x in d["ips"]:
            if x["v"] == 4 and base(int(addr(x["ip"]))) in out:
                n = int(addr(x["ip"]))
                out[base(n)]["arp"][n & 255] = {"mac": d["mac"], "name": title(d), "online": x["online"], "own": d["own"], "last": x["last"],
                                                "vendor": d["vendor"], "title": d["title"], "services": d["services"]}
    return out


def for_map6(v: dict) -> dict:
    """Per IPv6 /64: devices with a lasting address, the number of temporary ones and the interface."""
    out: dict = {}
    net = lambda i: out.setdefault(net64(i), {"hosts": {}, "temporary": 0})
    for p in v["prefixes"]:
        n = network(p["address"])
        if n.prefixlen >= 64:
            net(n[0])
    for d in v["devices"]:
        for x in d["ips"]:
            if x["v"] == 6:
                i = addr(x["ip"])
                if x["kind"] == "random" and not x["dns"]:
                    net(i)["temporary"] += 1
                else:
                    net(i)["hosts"][i] = {"mac": d["mac"], "name": title(d), "online": x["online"], "own": d["own"], "last": x["last"],
                                         "dhcp": ("static" if x["static"] else "dynamic") if "dhcpv6" in x["src"] else ""}
    return out


def short(host: str) -> str:
    """The name without its domain. A dot may also belong to the name, such as in Switch-2.5G-8: a domain ends with letters only."""
    first, _, rest = host.strip().rstrip(".").partition(".")
    return first if first and re.fullmatch(r"([A-Za-z0-9_-]+\.)*([A-Za-z]{2,}|xn--[A-Za-z0-9-]+)", rest) else host


def host_label(host: str, comment: str) -> str:
    """A usable record name from the device name or a one-word comment."""
    for s in (short(host), comment if " " not in comment.strip() else ""):
        s = re.sub(r"[^A-Za-z0-9-]+", "-", ascii_(s).strip()).strip("-")[:63]
        if s:
            return s
    return ""


STALE_DAYS = 30


def findings(db: DB, v: dict) -> list[dict]:
    """Differences between the network and DNS. They only inform; a record is created only by a person."""
    out = []
    names = v["_names"]

    def add(code, level, value, dns=None, **kw):
        out.append({"code": code, "level": level, "zone": "", "zone_id": dns and dns["zone_id"], "record": dns and dns["id"], "name": dns["name"] if dns else "",
                    "type": "", "value": value, "dhcp": True, **kw})
    lst = lambda ns: ", ".join(dict.fromkeys(x["name"] for x in ns))
    by_ip: dict = {}
    for l in v["leases"]:
        by_ip.setdefault(l["ip"], []).append(l)
    for ls in by_ip.values():
        l = next((x for x in ls if x["active"]), ls[0])
        who = l["host"] or l["comment"] or l["mac"]
        if l["static"]:
            if l["state"] == "none":
                add("dhcp_no_dns", "info", l["ip"], other=who, host=host_label(l["host"], l["comment"]))
            elif l["state"] == "differs":
                add("dhcp_name", "info", l["ip"], l["dns"][0], other=who, target=lst(l["dns"]))
        elif l["active"] and l["state"] == "differs":
            add("dhcp_taken", "warn", l["ip"], l["dns"][0], other=who, target=lst(l["dns"]))
    pools = [x for n in v["networks"] for x in n["_r"]]
    for d in v["devices"]:
        for x in d["ips"]:
            if x["v"] == 4 and x["online"] and not x["dns"] and not d["own"] and x["ip"] not in by_ip and not x["pool"] and addr(x["ip"]).is_private:
                add("ip_unknown", "info", x["ip"], other=title(d), host=host_label(d["host"] or d["probe"], d["comment"]))
    for ip, ns in names.items():
        i, ls = addr(ip), by_ip.get(ip, [])
        if i.version == 4 and any(a <= int(i) <= b for a, b in pools) and not any(l["static"] or l["active"] and l["state"] == "differs" for l in ls):
            add("dhcp_pool", "warn", ip, ns[0], target=lst(ns))

    # who really uses an address; several devices on one address say nothing certain
    user: dict = {}
    for d in v["devices"]:
        for x in d["ips"]:
            user.setdefault(x["ip"], []).append(d)
    v4_of: dict = {}
    for ip, ns in names.items():
        for n in ns:
            if n["type"] == "A" and len(user.get(ip, [])) == 1:
                v4_of.setdefault(n["name"].lower(), []).append(user[ip][0])
    for ip, ns in names.items():
        for n in ns:
            if n["type"] == "AAAA" and len(user.get(ip, [])) == 1 and len({d["key"] for d in v4_of.get(n["name"].lower(), [])}) == 1:
                a, b = v4_of[n["name"].lower()][0], user[ip][0]
                if a is not b and a["mac"] and b["mac"]:
                    add("v6_other", "info", ip, n, target=n["name"], other=title(b), mac=b["mac"])
    all6 = {n["name"].lower() for ns in names.values() for n in ns if n["type"] == "AAAA"}
    for d in v["devices"]:
        a = [n for x in d["ips"] if x["v"] == 4 for n in x["dns"]]
        if d["own"] or not a or any(n["name"].lower() in all6 for n in a):
            continue
        good = [x for x in d["ips"] if x["v"] == 6 and not x["dns"] and (x["online"] and x["kind"] in ("eui64", "manual") or x["kind"] == "dhcpv6" and x["static"])]
        if good:
            best = min(good, key=lambda x: ("dhcpv6", "manual", "eui64").index(x["kind"]))
            add("v6_missing", "info", best["ip"], a[0], target=a[0]["name"], host=a[0]["name"], rtype="AAAA")
    for b in v["bindings"]:
        if b["static"] and not b["prefix"] and not b["dns"]:
            who = b["host"] or b["comment"] or b["mac"] or b["duid"]
            if not any(f["code"] == "v6_missing" and f["value"] == b["address"] for f in out):
                add("dhcp6_no_dns", "info", b["address"], other=who, host=host_label(b["host"], b["comment"]), rtype="AAAA")

    for r in v["router_dns"]:
        lvl = "warn" if r["remote"] else "info"
        for e in r["entries"]:
            if e["state"] == "conflict":
                add("mt_conflict", lvl, e["name"], e["record"] and {**e["record"], "name": e["name"]}, target=e["value"], other=", ".join(e["bind"]), router=r["name"])
            elif e["state"] == "only" and not e["dynamic"]:
                add("mt_only", "info", e["name"], target=e["value"], router=r["name"], host=e["name"], ip=e["value"], rtype=e["type"])

    inside = lambda i: i.is_private or str(i) in names or any(i in c for c, _ in v["_connected"] if c.version == i.version)
    for n in v["networks"] + v["prefixes"]:
        ips = [i for i in map(addr, n["dns"]) if i]
        pub = [str(i) for i in ips if not inside(i)]
        if pub and len(pub) < len(ips):
            add("dns_mixed", "warn", n["address"], other=", ".join(pub), target=", ".join(str(i) for i in ips if str(i) not in pub))

    zones = [dotted(z["name"]) for z in db.q("SELECT name FROM zones")]
    done = set()
    for c, _ in v["_connected"]:
        if c in done or c.version == 4 and (not c.is_private or not 8 <= c.prefixlen <= 29) or c.version == 6 and not 32 <= c.prefixlen <= 126:
            continue
        done.add(c)
        rev = c[0].reverse_pointer + "."
        lab = rev.split(".")
        keep = lab[32 - min(c.prefixlen, 124) // 4:] if c.version == 6 else lab[4 - min(c.prefixlen, 24) // 8:]
        own = ".".join(keep)
        if not any(own == z or own.endswith("." + z) or z.endswith("." + own) for z in zones if z.endswith(".arpa.")):
            add("net_no_reverse", "info", str(c), target=own.rstrip("."))

    # a network that is scanned regularly counts as watched, with or without a router
    scanned = db.one("SELECT MIN(first) f FROM scan_hosts")["f"]
    v["_since"] = min((x for x in (v["_since"], scanned) if x), default=None)
    watched = [c for c, _ in v["_connected"]] + [network(n + ("/64" if ":" in n else ".0/24")) for n, at in v["_scans"].items() if at > utcnow() - timedelta(days=2)]
    if v["_since"] and (utcnow() - v["_since"]).days >= STALE_DAYS:
        limit = utcnow() - timedelta(days=STALE_DAYS)
        own = {x["ip"] for d in v["devices"] if d["own"] for x in d["ips"]}
        for ip, ns in names.items():
            i, at = addr(ip), v["_last"].get(ip)
            if ip in own or not any(i in c for c in watched if c.version == i.version) or at and at > limit or any(x["online"] for d in user.get(ip, []) for x in d["ips"] if x["ip"] == ip):
                continue
            add("dns_stale", "info", ip, ns[0], target=lst(ns), last=at)
    return out


def utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)
