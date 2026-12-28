import sys, glob, os, re, difflib
sys.path.insert(0, os.path.dirname(__file__) + "/..")
from datetime import date
from aerie.zonefile import Zone, split_logical, next_serial, ZoneError
from aerie import conffile as cf
from aerie import dhcp
R = os.environ.get("SAMPLE", os.path.dirname(os.path.abspath(__file__)) + "/sample")
ZN = {z["file"]: z["name"] for z in cf.zones(open(R + "/etc/named.conf").read()) if z["file"]}
def rd(p): return open(p, newline="").read()
def diff(a, b): return [l for l in difflib.unified_diff(a.splitlines(), b.splitlines(), lineterm="", n=0) if l[:3] not in ("---", "+++") and l[:2] != "@@"]
def load(f):
    z = Zone(rd(f"{R}/var/named/{f}"), ZN[f])
    for k, i in enumerate(z.items, 1): i.id = k
    return z

def test_lossless():
    for f in ZN:
        if f == "named.ca": continue
        t = rd(f"{R}/var/named/{f}"); z = Zone(t, ZN[f])
        assert z.text() == t and not [i for i in z.items if i.kind == "invalid"], f
        assert z.serial.isdigit()
    for f in filter(os.path.isfile, glob.glob(R + "/etc/named*")):
        if f.endswith("chroot.files"): continue
        t = rd(f); assert "".join(c for c, _ in cf.chunks(t)) == t, f

def test_add_a():
    z = load("example.net.zone"); o = z.text()
    z.apply([{"op": "add", "name": "newbox", "rtype": "A", "rdata": "192.168.10.28"}])
    d = diff(o, z.text()); assert d == ["+newbox\t\t\t\tIN\tA\t192.168.10.28"], d
    ls = z.text().splitlines(); k = ls.index(d[0][1:]); assert ls[k-1].startswith("ha\t"), ls[k-1]

def test_update_keeps_alignment():
    z = load("example.net.zone"); o = z.text()
    i = next(i for i in z.records() if i.name == "nas")
    z.apply([{"op": "update", "id": i.id, "name": "storage-server", "rdata": "192.168.10.77", "comment": "main NAS, 2nd floor ěš"}])
    assert diff(o, z.text()) == ["-nas\t\t\t\tIN\tA\t192.168.10.21", "+storage-server\t\t\tIN\tA\t192.168.10.77 ; main NAS, 2nd floor ěš"]

def test_soa_multiline():
    z = load("example.net.zone"); o = z.text(); s = z.soa
    p = s.rdata.split(); p[3] = "4h"
    z.apply([{"op": "update", "id": s.id, "rdata": " ".join(p)}])
    assert diff(o, z.text()) == ["-\t\t3h         ; refresh", "+\t\t4h         ; refresh"]
    assert z.bump_serial(date(2026, 12, 22)) == "2026122202"

def test_no_newline_at_end():
    z = load("172.16.20.0.rev"); o = z.text(); assert not o.endswith("\n")
    z.apply([{"op": "add", "name": "255", "rtype": "PTR", "rdata": "x.example.net."}])
    assert z.text().splitlines()[-1] == "255\t\t\tIN\tPTR\tx.example.net."
    z = load("172.16.20.0.rev"); z.apply([{"op": "add", "name": "200", "rtype": "PTR", "rdata": "x.example.net."}])
    assert z.text().splitlines()[-2].startswith("200\t") and z.text().splitlines()[-3].startswith("153")

def test_ip6_style():
    z = load("2001_db8_a_0.rev"); o = z.text()
    z.apply([{"op": "add", "name": "0.2.0.0.0.0.0.0.0.0.0.0.0.0.0.0", "rtype": "PTR", "rdata": "new.example.net."}])
    d = diff(o, z.text()); assert len(d) == 1 and d[0].startswith("+0.2.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.a.") and "ip6.arpa.       IN" in d[0], d

def test_inherited_owner():
    t = "$TTL 1h\n@ IN SOA a. b. ( 1 2 3 4 5 )\n  NS a.\nwww  A 1.2.3.4\n     AAAA ::1\n     TXT \"a;b\" \"c\"\nx A 1.1.1.1\n$ORIGIN sub\ny A 2.2.2.2\n"
    def mk():
        z = Zone(t, "ex.org")
        for k, i in enumerate(z.items, 1): i.id = k
        return z
    z = mk(); assert [i.fqdn for i in z.records()][-1] == "y.sub.ex.org."
    w = next(i for i in z.records() if i.name == "www"); z.apply([{"op": "delete", "id": w.id}])
    assert "www  AAAA ::1\n     TXT" in z.text(), z.text()
    z = mk(); w = next(i for i in z.records() if i.name == "www"); z.apply([{"op": "add", "name": "www", "rtype": "MX", "rdata": "10 x"}, {"op":"update","id":w.id,"name":"web"}])
    r = [(i.fqdn, i.rtype) for i in z.records()]
    assert ("www.ex.org.", "AAAA") in r and ("web.ex.org.", "A") in r and ("www.ex.org.", "MX") in r and ("x.ex.org.", "A") in r, z.text()

def test_quotes_reject():
    z = load("example.net.zone")
    for bad in ["v=DKIM1; p=x", '"abc', "a\nb IN A 1.1.1.1 ; x", ""]:
        try: z.apply([{"op": "add", "name": "t", "rtype": "TXT", "rdata": bad}])
        except ZoneError: continue
        assert bad.startswith("a\n") is False
    n = len(Zone(z.text(), "example.net").items); assert n == len(z.items)

def test_injection_newline():
    z = load("example.net.zone"); n = len(z.items)
    z.apply([{"op": "add", "name": "t", "rtype": "TXT", "rdata": "a\nevil IN A 6.6.6.6"}])
    assert len(Zone(z.text(), "example.net").items) == n + 1

def test_serial():
    assert next_serial("2026122201", date(2026,12,22)) == "2026122202"
    assert next_serial("2026122105", date(2026,12,22)) == "2026122201"
    assert next_serial("7", date(2026,12,22)) == "2026122201"
    assert next_serial("4000000000", date(2026,12,22)) == "4000000001"

def test_conf_ops():
    t = rd(R + "/etc/named.conf"); st = cf.parse(t)
    oi = next(k for k, s in enumerate(st) if s.key == "options")
    ri = next(k for k, s in enumerate(st[oi].kids) if s.key == "recursion")
    assert diff(t, cf.op_set(t, [oi, ri], "recursion no")) == ["-\trecursion yes;", "+\trecursion no;"]
    assert diff(t, cf.op_add(t, [oi], "max-cache-size 256m")) == ["+\tmax-cache-size 256m;"]
    zi = next(k for k, s in enumerate(st) if s.key == "zone" and s.arg() == "lab.example")
    d = diff(t, cf.op_delete(t, [zi])); assert len(d) == 6 and all(x[0] == "-" for x in d), d
    d = diff(t, cf.op_add(t, [], 'zone "a.b" IN {\n               type forward;\n}')); assert all(x[0] == "+" for x in d) and len(d) == 4, d
    fi = next(k for k, s in enumerate(st) if s.key == "zone" and s.arg() == "example.net")
    assert diff(t, cf.op_add(t, [fi], "also-notify { 192.168.10.253; }")) == ["+               also-notify { 192.168.10.253; };"]
    k = next(k for k, s in enumerate(st[fi].kids) if s.key == "allow-transfer")
    assert "{ 192.168.10.253; 10.0.0.1; }" in cf.op_add(t, [fi, k], "10.0.0.1")
    for bad in ["a; b", "a {", "}", ""]:
        try: cf.op_set(t, [oi, ri], bad); assert 0, bad
        except cf.ConfError: pass

def test_device_names():
    for host, want in {"Switch-2.5G-8-PoE": "Switch-2-5G-8-PoE", "pc": "pc", "pc.lan": "pc", "pc.home.example.net": "pc", "pc.example.net.": "pc", "phone-14.2": "phone-14-2",
                       "a.xn--p1ai": "a", ".": "", "My TV": "My-TV", "v1.2.example.net": "v1"}.items():
        assert dhcp.host_label(host, "") == want, (host, dhcp.host_label(host, ""))
    for name in ("Switch-2-5G-8-PoE.example.net", "Switch-2.example.net"):
        assert dhcp.same_name("Switch-2.5G-8-PoE", "", [{"name": name}]), name
    assert not dhcp.same_name("Switch-2.5G-8-PoE", "", [{"name": "other.example.net"}])

if __name__ == "__main__":
    for n, f in list(globals().items()):
        if n.startswith("test_"): f(); print("ok", n)
