"""Active scan of own networks: which addresses are really in use, and by what. Runs unprivileged and never changes DNS.

Order for each network: ping, TCP for the silent ones, neighbour tables (this server and MikroTik), then names and services.
"""
from __future__ import annotations

import asyncio
import collections
import html
import ipaddress
import os
import re
import select
import socket
import struct
import threading
import time
from datetime import datetime, timedelta

import dns.flags
import dns.message
import dns.rdatatype
import dns.reversename

from . import dhcp
from .backup import get, put
from .store import connect

DEFAULT = {"enabled": False, "every": 60, "skip": [], "tcp": True, "identify": True, "six": True, "keep": 30}
EVERY = (15, 30, 60, 180, 360, 720, 1440)
KEEP = (7, 14, 30, 90, 180, 400)                                # days until a device that no longer answers is forgotten
PROBE = (443, 80, 22, 445, 8080, 62078)                          # one of these reveals most devices that ignore ping
PORTS = {21: "FTP", 22: "SSH", 23: "Telnet", 53: "DNS", 80: "HTTP", 139: "NetBIOS", 443: "HTTPS", 445: "SMB", 554: "RTSP", 631: "IPP", 1883: "MQTT", 3306: "MySQL", 3389: "RDP",
         5000: "5000", 5432: "PostgreSQL", 5900: "VNC", 6053: "ESPHome", 8006: "Proxmox", 8080: "HTTP 8080", 8123: "Home Assistant", 8291: "WinBox", 8443: "HTTPS 8443", 9090: "9090",
         32400: "Plex", 62078: "iOS"}
STATE = {"running": False, "net": "", "done": 0, "total": 0, "found": 0, "error": ""}
STOP, LOCK = threading.Event(), threading.Lock()


class ScanError(ValueError):
    pass


# -------------------------------------------------------------------- probes

def ping(targets: list[str], rounds: int = 2, gap: float = .004, wait: float = 1.2) -> dict[str, float]:
    """ICMP echo through an unprivileged socket. Returns the round trip in milliseconds of every address that answered."""
    out: dict[str, float] = {}
    for fam in (socket.AF_INET, socket.AF_INET6):
        todo = [t for t in targets if (":" in t) == (fam == socket.AF_INET6)]
        if not todo:
            continue
        v6 = fam == socket.AF_INET6
        try:
            s = socket.socket(fam, socket.SOCK_DGRAM, socket.IPPROTO_ICMPV6 if v6 else socket.IPPROTO_ICMP)
        except PermissionError:
            raise ScanError("ping is not allowed on this server") from None
        except OSError:
            continue                                             # no IPv6 here
        with s:
            s.setblocking(False)
            token, sent = os.urandom(8), {}
            wanted = set(todo)

            def receive(until: float) -> None:
                while (left := until - time.monotonic()) > 0 and select.select([s], [], [], left)[0]:
                    try:
                        data, a = s.recvfrom(2048)
                    except OSError:
                        continue
                    ip = a[0].split("%")[0]
                    if ip in wanted and ip not in out and data[:1] == (b"\x81" if v6 else b"\0") and data[8:16] == token:
                        out[ip] = round((time.monotonic() - sent[ip]) * 1000, 1)

            for r in range(rounds):
                for t in todo:
                    if STOP.is_set():
                        return out
                    if t in out:
                        continue
                    sent[t] = time.monotonic()
                    try:
                        s.sendto(struct.pack("!BBHHH", 128 if v6 else 8, 0, 0, 0, r + 1) + token, (t, 0))
                    except OSError:
                        pass                                     # unreachable, or the buffer is full: the next round tries again
                    receive(time.monotonic() + gap)
                if len(out) == len(todo):
                    break
                receive(time.monotonic() + wait)
    return out


async def _connect(ip: str, port: int, timeout: float) -> str:
    try:
        _, w = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout)
    except ConnectionRefusedError:
        return "refused"
    except (OSError, TimeoutError):
        return ""
    w.transport.abort()
    return "open"


def tcp(pairs: list[tuple[str, int]], timeout: float = 1.0, at_once: int = 160) -> dict[tuple[str, int], str]:
    """Opens and closes connections, sends nothing. A refusal also proves that the device is there."""
    async def run():
        sem, out = asyncio.Semaphore(at_once), {}

        async def one(p):
            async with sem:
                if not STOP.is_set() and (r := await _connect(*p, timeout)):
                    out[p] = r
        await asyncio.gather(*(one(p) for p in pairs))
        return out
    return asyncio.run(run())


def neighbours() -> dict[str, tuple[str, int]]:
    """The kernel's ARP and IPv6 neighbour tables: address -> (MAC, state). States: 2 reachable, 8 delay, 16 probe."""
    out: dict = {}
    try:
        s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0)
    except OSError:
        return out
    with s:
        s.settimeout(2)
        for fam in (socket.AF_INET, socket.AF_INET6):
            s.send(struct.pack("=IHHII", 28, 30, 0x301, 1, 0) + struct.pack("=BxxxiHBB", fam, 0, 0, 0, 0))
            done = False
            while not done:
                try:
                    b = s.recv(1 << 17)
                except OSError:
                    break
                p = 0
                while p + 16 <= len(b):
                    n, t = struct.unpack_from("=IH", b, p)
                    if n < 16 or t in (2, 3):                     # error or end
                        done = True
                        break
                    if t == 28:
                        state, q, ip, m = struct.unpack_from("=H", b, p + 24)[0], p + 28, None, ""
                        while q + 4 <= p + n:
                            ln, at = struct.unpack_from("=HH", b, q)
                            if ln < 4:
                                break
                            v = b[q + 4:q + ln]
                            if at == 1 and len(v) in (4, 16):
                                ip = str(ipaddress.ip_address(v))
                            elif at == 2 and len(v) == 6:
                                m = v.hex(":").upper()
                            q += (ln + 3) & ~3
                        if ip:
                            out[ip] = (dhcp.mac(m), state)
                    p += (n + 3) & ~3
    return out


def clean(s: str, n: int = 80) -> str:
    """Text from devices is shown to people, so only plain printable characters stay."""
    return re.sub(r"\s+", " ", "".join(c if c.isprintable() else " " for c in s)).strip()[:n]


def ask(targets: list[str], port: int, query, answer, wait: float = 1.5) -> dict[str, str]:
    """One UDP question to every address; `answer` turns a reply into a name."""
    out: dict[str, str] = {}
    for fam in (socket.AF_INET, socket.AF_INET6):
        todo = {t for t in targets if (":" in t) == (fam == socket.AF_INET6)}
        if not todo:
            continue
        try:
            s = socket.socket(fam, socket.SOCK_DGRAM)
        except OSError:
            continue
        with s:
            s.setblocking(False)
            for t in todo:
                try:
                    s.sendto(query(t), (t, port))
                except OSError:
                    pass
            end = time.monotonic() + wait
            while (left := end - time.monotonic()) > 0 and select.select([s], [], [], left)[0]:
                try:
                    data, a = s.recvfrom(4096)
                    ip = a[0].split("%")[0]
                    if ip in todo and a[1] == port and (n := clean(answer(data))):
                        out.setdefault(ip, n)
                except Exception:                                 # noqa: BLE001  a malformed reply is only ignored
                    continue
    return out


def _netbios(d: bytes) -> str:
    """The unique workstation name from a node status reply."""
    n = d[56]
    for i in range(n):
        e = d[57 + i * 18:75 + i * 18]
        if len(e) == 18 and e[15] == 0 and not e[16] & 0x80:
            return e[:15].decode("ascii", "replace").strip()
    return ""


def _mdns(d: bytes) -> str:
    for rr in dns.message.from_wire(d, ignore_trailing=True).answer:
        if rr.rdtype == dns.rdatatype.PTR:
            return re.sub(r"\.local\.?$", "", rr[0].target.to_text())
    return ""


def names(targets: list[str]) -> dict[str, str]:
    nb = struct.pack("!HHHHHH", 0x4145, 0, 1, 0, 0, 0) + b"\x20CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\0" + struct.pack("!HH", 0x21, 1)

    def ptr(ip):
        q = dns.message.make_query(dns.reversename.from_address(ip), "PTR")
        q.flags = 0
        return q.to_wire()
    out = ask([t for t in targets if ":" not in t], 137, lambda _: nb, _netbios)
    return {**out, **ask(targets, 5353, ptr, _mdns)}


def titles(targets: list[tuple[str, int]]) -> dict[str, str]:
    """The title of the web page on a device. Only the first page, no redirects, at most 16 kB."""
    async def one(ip, port, out, sem):
        async with sem:
            w = None
            try:
                async with asyncio.timeout(3):
                    r, w = await asyncio.open_connection(ip, port)
                    w.write(f"GET / HTTP/1.0\r\nHost: {f'[{ip}]' if ':' in ip else ip}\r\nUser-Agent: Aerie\r\nConnection: close\r\n\r\n".encode())
                    b = b""
                    while len(b) < 16384 and b"</title" not in b.lower() and (c := await r.read(4096)):
                        b += c
                if m := re.search(rb"<title[^>]*>(.*?)</title", b, re.S | re.I):
                    if t := clean(html.unescape(m[1].decode("utf-8", "replace"))):
                        if not re.match(r"(30\d|40\d|50\d)\b|(document )?moved|redirect", t, re.I):
                            out.setdefault(ip, t)
            except (OSError, TimeoutError, ValueError):
                pass
            finally:
                if w:
                    w.transport.abort()

    async def run():
        out, sem = {}, asyncio.Semaphore(40)
        await asyncio.gather(*(one(ip, p, out, sem) for ip, p in targets))
        return out
    return asyncio.run(run())


VENDORS: dict[str, str] = {}


def vendor(mac: str) -> str:
    """The manufacturer from the IEEE list of the hwdata package."""
    if not mac or int(mac[1], 16) & 2:                            # random addresses belong to nobody
        return ""
    if not VENDORS:
        VENDORS[""] = ""
        for p in ("/usr/share/hwdata/oui.txt", "/usr/share/ieee-data/oui.txt"):
            try:
                with open(p, encoding="utf-8", errors="replace") as f:
                    for l in f:
                        if l[6:].lstrip().startswith("(base 16)"):
                            VENDORS[l[:6]] = clean(l.split(")", 1)[1], 60)
                break
            except OSError:
                continue
    v = VENDORS.get(mac.replace(":", "")[:6], "")
    return re.sub(r"[,.]?\s*\b(Inc|Ltd|LLC|Corp|Corporation|Co|GmbH|Limited|Technologies|International|Electronics|s\.r\.o|B\.V|AG|SIA)\b\.?(?=[\s,.]|$)", "", v, flags=re.I).strip(" ,.") or v


# ------------------------------------------------------------------- one network

def survey(targets: list[str], opt: dict, router=None) -> dict[str, dict]:
    """Which of the addresses are in use. `router` returns address -> MAC pairs that MikroTik has just confirmed."""
    res: dict[str, dict] = collections.defaultdict(lambda: {"via": [], "rtt": None, "mac": "", "ports": []})
    start = time.monotonic()
    for ip, ms in ping(targets).items():
        res[ip]["via"].append("ping")
        res[ip]["rtt"] = ms
    silent = [t for t in targets if t not in res]
    if opt["tcp"] and silent and not STOP.is_set():
        hits = tcp([(ip, p) for ip in silent for p in PROBE])
        by: dict = collections.defaultdict(dict)
        for (ip, p), r in hits.items():
            by[ip][p] = r
        # a firewall that answers for everybody (reset, captive portal, proxy) proves nothing
        faked = set()
        if len(silent) >= 16:
            for p in PROBE:
                for kind in ("open", "refused"):
                    if sum(x.get(p) == kind for x in by.values()) > .6 * len(silent):
                        faked.add((p, kind))
        for ip, x in by.items():
            if any((p, r) not in faked for p, r in x.items()):
                res[ip]["via"].append("tcp")
    # ARP and neighbour discovery cannot be refused by a firewall on the device; old entries need a few seconds to be confirmed
    want = set(targets)
    while True:
        near = {ip: x for ip, x in neighbours().items() if ip in want}
        if STOP.is_set() or time.monotonic() - start > 10 or not any(st in (8, 16) and ip not in res for ip, (_, st) in near.items()):
            break
        time.sleep(.5)
    evidence = {ip: m for ip, (m, st) in near.items() if m and st == 2}
    known = {ip: m for ip, (m, _) in near.items() if m}
    if router:
        for ip, m in router().items():
            if ip in want and m:
                evidence.setdefault(ip, m)
                known.setdefault(ip, m)
    many = collections.Counter(m for ip, m in evidence.items() if ip not in res)
    for ip, m in evidence.items():
        if ip not in res and many[m] <= 8:                        # one MAC for a whole range is proxy ARP
            res[ip]["via"].append("arp")
    for ip in res:
        res[ip]["mac"] = known.get(ip, "")
    if opt["identify"] and res and not STOP.is_set():
        for (ip, p), r in tcp([(ip, p) for ip in res for p in PORTS], .8).items():
            if r == "open":
                res[ip]["ports"].append(p)
        n = names(list(res))
        web = [(ip, p) for ip in res for p in (80, 8080, 5000, 9090) if p in res[ip]["ports"]]
        t = titles(web) if not STOP.is_set() else {}
        for ip, x in res.items():
            x["name"], x["title"] = n.get(ip, ""), t.get(ip, "")
            x["ports"].sort()
    return dict(res)


# -------------------------------------------------------------- networks to scan

LAN = [ipaddress.ip_network(x) for x in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")]


def networks(v: dict, reverse: set[str] = frozenset()) -> dict[str, list[str]]:
    """Own networks and their addresses. IPv4 only from private ranges, by /24. IPv6 only networks that DNS manages (or private ones):
    known addresses and ::1 to ::ff. Where the router has a smaller subnet, its neighbours belong to somebody else and stay untouched."""
    local = lambda i: any(i in n for n in LAN if n.version == i.version)
    cover = [c for c, _ in v["_connected"]]
    known: dict[str, set] = collections.defaultdict(set)
    key = lambda i: str(i).rsplit(".", 1)[0] if i.version == 4 else dhcp.net64(i)
    for ip in [*v["_names"], *reverse]:
        i = dhcp.addr(ip)
        if local(i) or i.version == 6 and i.is_global:
            known[key(i)].add(i)
    for c in cover:
        if local(c[0]) and c.prefixlen >= (20 if c.version == 4 else 64):
            for s in c.subnets(new_prefix=24) if c.version == 4 and c.prefixlen < 24 else [c]:
                known[key(s[0])]                                 # the key alone makes the network known
    week = dhcp.utcnow() - timedelta(days=7)
    out: dict[str, list[str]] = {}
    for n, ips in known.items():
        six = ":" in n
        whole = dhcp.network(n + ("/64" if six else ".0/24"))
        mine = [c for c in cover if c.version == whole.version and c.overlaps(whole)]
        parts = mine if mine and all(c.prefixlen > whole.prefixlen for c in mine) else [whole]
        edge = {x for c in (mine or [whole]) for x in (c[0], c[-1]) if c.version == 4 and c.prefixlen < 31}
        pick = {whole[k] for k in range(1 if six else 0, 256)}
        pick = {i for i in pick if any(i in c for c in parts)} - edge | ips
        if six:
            pick |= {i for d in v["devices"] for x in d["ips"] if (i := dhcp.addr(x["ip"])) in whole and any(i in c for c in parts) and (x["online"] or x["last"] and x["last"] > week)}
        out[n] = [str(i) for i in sorted(pick)]
    return dict(sorted(out.items(), key=lambda x: (":" in x[0], x[0])))


def reverse_nets(db) -> set[str]:
    """One address of every /24 and /64 that has its own reverse zone."""
    out = set()
    for z in db.q("SELECT name FROM zones WHERE type='master' AND name LIKE %s", "%.arpa"):
        p = z["name"].lower().split(".")[:-2]
        if z["name"].lower().endswith(".in-addr.arpa") and len(p) == 3 and all(x.isdigit() for x in p):
            out.add(".".join(p[::-1]) + ".1")
        elif z["name"].lower().endswith(".ip6.arpa") and len(p) == 16:
            out.add(str(ipaddress.IPv6Address(int("".join(p[::-1]), 16) << 64 | 1)))
    return out


def router_arp(net: str, v: dict):
    """A reader of the ARP or neighbour table of routers connected to this network."""
    n = dhcp.network(net + ("/64" if ":" in net else ".0/24"))
    if not any(c.version == n.version and c.overlaps(n) for c, _ in v["_connected"]):
        return None

    def read() -> dict[str, str]:
        out: dict = {}
        with connect() as db:
            rows = db.q("SELECT * FROM routers WHERE enabled")
        for r in rows:
            try:
                out |= dhcp.confirmed(r, n)
            except (dhcp.RouterError, dhcp.Untrusted) as e:
                print("scan:", r["name"], e, flush=True)
        return out
    return read


def settings(d: dict, known: list[str]) -> dict:
    try:
        o = {"enabled": bool(d["enabled"]), "every": int(d["every"]), "keep": int(d.get("keep", DEFAULT["keep"])), "skip": [str(x) for x in d["skip"] if x in known], **{k: bool(d[k]) for k in ("tcp", "identify", "six")}}
    except (KeyError, TypeError, ValueError):
        raise ScanError("enter whole numbers") from None
    if o["every"] not in EVERY:
        raise ScanError("choose how often to scan")
    if o["keep"] not in KEEP:
        raise ScanError("choose how long to remember devices")
    return o


def _drop(db, where: str, *args) -> None:
    """Removes addresses from the memory of scans. When they were last seen stays known, the check of unused names needs it."""
    db.x("INSERT IGNORE INTO sightings (ip, mac, first, last) SELECT ip, mac, first, last FROM scan_hosts WHERE " + where, *args)
    db.x("DELETE FROM scan_hosts WHERE " + where, *args)


def expire(db) -> None:
    """Forgets devices that have not answered for the chosen time; IPv6 addresses change often, so 60 days at most."""
    keep = int(get(db, "scan", DEFAULT)["keep"])
    _drop(db, "last < UTC_TIMESTAMP() - INTERVAL IF(ip LIKE %s, %s, %s) DAY", "%:%", min(keep, 60), keep)


def forget(db, ip: str) -> None:
    """Forgets one address that only a scan knows and that does not answer now."""
    found = [x for d in dhcp.view(db)["devices"] for x in d["ips"] if x["ip"] == ip]
    if not any("scan" in x["src"] for x in found):
        raise ScanError("no scan remembers this address")
    if any(x["online"] or x["src"] != ["scan"] for x in found):
        raise ScanError("this address is in use or the router knows it")
    _drop(db, "ip=%s", ip)


def store(db, net: str, res: dict[str, dict], started: datetime) -> None:
    db.many("INSERT INTO scan_hosts (ip, net, mac, via, ports, name, title, rtt, first, last) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) ON DUPLICATE KEY UPDATE "
            "net=VALUES(net), mac=IF(VALUES(mac)='', mac, VALUES(mac)), via=VALUES(via), ports=VALUES(ports), "
            # a device that does not tell its name every time keeps it, unless another one took the address
            "name=IF(VALUES(name)='' AND VALUES(mac) IN ('', mac), name, VALUES(name)), title=IF(VALUES(title)='' AND VALUES(mac) IN ('', mac), title, VALUES(title)), "
            "rtt=VALUES(rtt), last=VALUES(last)",
            [(ip, net, x["mac"], ",".join(x["via"]), ",".join(map(str, x["ports"])), x.get("name", ""), x.get("title", ""), x["rtt"], started, started) for ip, x in res.items()])
    db.many("INSERT INTO sightings (ip, mac) VALUES (%s,%s) ON DUPLICATE KEY UPDATE last=UTC_TIMESTAMP()", sorted((ip, x["mac"]) for ip, x in res.items() if x["mac"]))
    db.x("REPLACE INTO scan_nets (net, at, up) VALUES (%s,%s,%s)", net, started, len(res))


def run(only: list[str] | None = None) -> None:
    """Scans networks one after another; only one scan runs at a time."""
    if not LOCK.acquire(blocking=False):
        raise ScanError("a scan is already running")
    STOP.clear()
    STATE.update(running=True, net="", done=0, total=0, found=0, error="")
    try:
        with connect() as db:
            opt = get(db, "scan", DEFAULT)
            v = dhcp.view(db)
            nets = networks(v, reverse_nets(db))
        todo = [n for n in nets if (n in only if only is not None else n not in opt["skip"] and (opt["six"] or ":" not in n))]
        STATE["total"] = len(todo)
        for n in todo:
            if STOP.is_set():
                break
            STATE["net"] = n
            started = dhcp.utcnow().replace(microsecond=0)
            res = survey(nets[n], opt, router_arp(n, v))
            if STOP.is_set():
                break                                            # an incomplete result would show devices as gone
            with connect() as db:
                store(db, n, res, started)
            STATE["done"] += 1
            STATE["found"] += len(res)
        with connect() as db:
            expire(db)
    except Exception as e:                                       # noqa: BLE001
        STATE["error"] = str(e)[:300]
        print("scan:", repr(e), flush=True)
    finally:
        STATE.update(running=False, net="")
        LOCK.release()


def start(only: list[str] | None = None) -> None:
    if STATE["running"]:
        raise ScanError("a scan is already running")
    STATE["running"] = True
    threading.Thread(target=run, args=(only,), daemon=True, name="scan").start()


def status(db) -> dict:
    v = dhcp.view(db)
    at = {r["net"]: r for r in db.q("SELECT * FROM scan_nets")}
    s = get(db, "scan", DEFAULT)
    return {"settings": s, "every": EVERY, "keep": KEEP, "progress": dict(STATE), "nets": [
        {"net": n, "at": at[n]["at"] if n in at else None, "up": at[n]["up"] if n in at else 0, "segments": dhcp.segments(v, dhcp.network(n + ("/64" if ":" in n else ".0/24")))}
        for n in networks(v, reverse_nets(db))]}


def scheduler() -> None:
    swept = 0.0
    while True:
        try:
            with connect() as db:
                if time.time() - swept > 3600:                   # also when nobody scans any more
                    expire(db)
                    swept = time.time()
                s, last = get(db, "scan", DEFAULT), get(db, "scan_state", {"started": 0})["started"]
                due = s["enabled"] and not STATE["running"] and time.time() - last >= s["every"] * 60 - 5
                if due:
                    put(db, "scan_state", {"started": time.time()})
            if due:
                run()
        except Exception as e:                                  # noqa: BLE001
            print("scan:", e, flush=True)
        time.sleep(20)


def rows(db) -> tuple[list[dict], dict]:
    """Everything the scans know, with `up` for addresses that answered in the latest scan of their network."""
    nets = {r["net"]: r["at"] for r in db.q("SELECT net, at FROM scan_nets")}
    fresh = dhcp.utcnow() - timedelta(minutes=90)
    out = db.q("SELECT * FROM scan_hosts")
    for r in out:
        at = nets.get(r["net"])
        r["up"] = bool(at and r["last"] >= at and at > fresh)
        r["ports"] = [PORTS.get(int(p), p) for p in r["ports"].split(",") if p]
        r["via"] = r["via"].split(",")
    return out, nets

