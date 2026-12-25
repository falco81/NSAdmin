"""The IP plan: merging of sources, division into blocks, free space and input checks. No database is needed."""
import ipaddress, os, sys
from datetime import datetime
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from aerie import ipam
from aerie.ipam import COLORS, IpamError


class Db:
    """Keeps the three tables of the plan and a few records and zones."""
    def __init__(self):
        self.nets, self.ips, self.vl, self.rec, self.rev = {}, {}, {}, [], []

    def q(self, sql, *a):
        if "FROM records" in sql: return self.rec
        if "FROM zones" in sql: return [{"id": i, "name": n} for i, n in enumerate(self.rev, 1)]
        if "FROM ipam_nets" in sql: return [r for r in self.nets.values() if not a or r["net"] == a[0]]
        if "FROM ipam_ips" in sql: return list(self.ips.values())
        if "FROM ipam_vlans" in sql: return [r for r in self.vl.values() if not a or r["vid"] == a[0]]
        raise AssertionError(sql)

    def one(self, sql, *a):
        return next(iter(self.q(sql, *a)), None)

    def x(self, sql, *a):
        if sql.startswith("UPDATE ipam_nets SET vlan="):
            r = self.nets[a[-1]]; r["vlan"], r["own"] = (None, a[0]) if "NULL" in sql else a[:2]; return
        t, k = {"ipam_nets": (self.nets, "net"), "ipam_ips": (self.ips, "ip"), "ipam_vlans": (self.vl, "vid")}[sql.split()[2]]
        if sql.startswith("DELETE"):
            t.pop(a[0], None)
        else:
            cols = [c.strip() for c in sql.split("(")[1].split(")")[0].split(",")]
            blank = {"note": "", "updated": datetime(2026, 1, 1), **({"vlan": None, "gateway": "", "color": "", "user": "", **{c: "" for c in ipam.NET_TEXT}} if k != "vid" else {})}
            t[a[0]] = {**blank, **t.get(a[0], {}), **dict(zip(cols, a))}

    def many(self, sql, rows):
        for r in rows: self.x(sql, *r)


def view(**k):
    return {"routers": [], "leases": [], "devices": [], "networks": [], "_segments": [], "_vlans": [], "_scans": {}, **k}


def name(n, ip, zone="example.net"):
    return {"id": 1, "zone_id": 1, "zone": zone, "name": n, "fqdn": f"{n}.{zone}.", "rtype": "AAAA" if ":" in ip else "A", "rdata": ip}


def refused(f, *a):
    try: f(*a)
    except IpamError as e: return str(e)
    raise AssertionError("accepted")


db, v = Db(), view()
ipam.dhcp.view = lambda _: v
for n in ("10.20.0.0/16", "10.20.30.0/28", "10.20.30.16/28", "10.20.30.32/27", "10.20.30.192/30"):
    assert ipam.save_net(db, {"net": n, "name": n, "gateway": str(ipaddress.ip_network(n)[1]) if n != "10.20.0.0/16" else ""}, "jan") == n
db.rec = [name("fw", "10.20.30.2"), name("lost", "10.20.30.100"), name("far", "9.9.9.9")]
db.rev = ["30.20.10.in-addr.arpa", "0.in-addr.arpa", "127.in-addr.arpa", "255.in-addr.arpa"]   # the last three are in every BIND

# the /24 of the reverse zone joins the planned networks; a foreign public address does not
o = ipam.overview(db); m = {n["net"]: n for n in o["nets"]}
assert "10.20.30.0/24" in m and not [n for n in m if n.startswith(("9.", "0.", "127.", "255."))], list(m)
assert m["10.20.30.0/24"]["parent"] == "10.20.0.0/16" and m["10.20.30.16/28"]["parent"] == "10.20.30.0/24" and m["10.20.30.0/24"]["used"] == 2 and m["10.20.30.0/28"]["size"] == 14

# blocks cover the network without holes and overlaps and are aligned, which the pictures rely on
def whole(r):
    pos = 0
    for b in r["blocks"]:
        assert b["s"] == pos and b["s"] % b["n"] == 0, b
        pos += b["n"]
    assert pos == 2 ** r["window"]["bits"] == len(r["cells"]); return r
r = whole(ipam.show(db, "10.20.30.0/24")); c = r["cells"]
assert [b["cidr"].split(".")[-1] for b in r["blocks"]] == ["0/28", "16/28", "32/27", "64/26", "128/26", "192/30", "196/30", "200/29", "208/28", "224/27"]
assert [c[i].get("edge") for i in (0, 1, 2, 15, 16, 31, 63, 64, 192, 193, 195, 255)] == ["net", "gw", None, "bc", "net", "bc", "bc", None, "net", "gw", "bc", None]
assert c[2]["st"] == "dns" and c[2]["name"] == "fw.example.net" and c[3]["st"] == "free" and c[70]["st"] == "none" and c[100]["st"] == "dns" and r["blocks"][3]["used"] == 1 and r["reverse"]["id"] == 1
r = whole(ipam.show(db, "10.20.30.16/28")); assert len(r["blocks"]) == 1 and r["cells"][15]["edge"] == "bc" and [x["net"] for x in r["over"]] == ["10.20.0.0/16", "10.20.30.0/24"]
r = whole(ipam.show(db, "10.20.99.0/24")); assert r["blocks"][0]["kind"] == "free"
r = ipam.show(db, "10.20.0.0/16"); assert r["mode"] == "range" and [x["k"] for x in r["sections"][0]["tiles"]] == [30] and r["sections"][0]["tiles"][0]["subnets"] == 4
assert ipam.show(db, "10.20.30.7")["net"] == "10.20.30.0/24"

# a network that a router uses as a whole keeps its rest; a lease and a range are recognised
v = view(_segments=[(ipaddress.ip_network("10.9.0.0/24"), {"name": "vlan90", "vlan": "90", "comment": "Office"})], _vlans=[{"vid": 90, "name": "vlan90", "comment": ""}, {"vid": 91, "name": "spare", "comment": ""}],
         networks=[{"address": "10.9.0.0/24", "comment": "", "gateway": "10.9.0.1", "_r": [(int(ipaddress.ip_address("10.9.0.100")), int(ipaddress.ip_address("10.9.0.199")))]}],
         leases=[{"ip": "10.9.0.101", "host": "laptop", "mac": "02:00:00:00:00:01", "static": False, "active": True, "online": True, "comment": ""}, {"ip": "10.9.0.7", "host": "", "mac": "02:00:00:00:00:02", "static": True, "active": False, "online": False, "comment": "printer"}])
ipam.save_net(db, {"net": "10.9.0.16/28", "name": "Cameras"}, "jan")
r = whole(ipam.show(db, "10.9.0.0/24")); c = r["cells"]
assert r["known"]["name"] == "Office" and r["known"]["vlan"] == 90 and r["known"]["gateway"] == "10.9.0.1" and {b["kind"] for b in r["blocks"]} == {"net", "rest"}
assert (c[0]["edge"], c[1]["edge"], c[255]["edge"], c[16]["edge"]) == ("net", "gw", "bc", "net") and c[101]["st"] == "dev" and c[101]["pool"] and c[7]["st"] == "res" and c[7]["name"] == "printer" and "pool" not in c[99]
o = ipam.overview(db); assert [x["vid"] for x in o["vlans"]] == [90, 91] and o["vlans"][0]["nets"][0]["net"] == "10.9.0.0/24"
v["devices"] = [{"key": "k", "mac": "02:00:00:00:00:09", "host": "", "comment": "", "identity": "", "probe": "", "model": "", "title": "", "vendor": "", "own": False, "ips": [{"ip": "10.9.0.60", "online": True, "static": False, "src": ["arp"], "dns": [], "last": None}]}]
c = ipam.show(db, "10.9.0.0/24")["cells"][60]; assert c["name"] == "" and c["mac"] == "02:00:00:00:00:09" and c["st"] == "dev"
# what a person wrote wins over the router
ipam.save_net(db, {"net": "10.9.0.0/24", "name": "Main office", "vlan": "95"}, "jan"); x = ipam.show(db, "10.9.0.0/24")["known"]
assert (x["name"], x["vlan"], x["auto"]["vlan"], x["gateway"]) == ("Main office", 95, 90, "10.9.0.1")

# fields follow the router until taken over, may be kept empty, and can be given back; rows of older versions have no list
known = lambda: ipam.show(db, "10.9.0.0/24")["known"]
db.nets["10.9.0.0/24"]["own"] = None; x = known(); assert x["own"] == ["name", "vlan"] and x["name"] == "Main office" and x["gateway"] == "10.9.0.1"
ipam.save_net(db, {"net": "10.9.0.0/24", "old": "10.9.0.0/24", "name": "", "vlan": "", "own": ["name", "vlan"], "customer": "Firm"}, "jan"); x = known(); assert (x["name"], x["vlan"], x["gateway"], x["customer"]) == ("", None, "10.9.0.1", "Firm")
v["_segments"][0][1]["comment"] = "Renamed"; assert known()["name"] == "" and known()["auto"]["name"] == "Renamed"
ipam.save_net(db, {"net": "10.9.0.0/24", "old": "10.9.0.0/24", "name": "ignored", "own": [], "customer": "Firm"}, "jan"); x = known(); assert (x["name"], x["vlan"], x["own"], x["customer"]) == ("Renamed", 90, [], "Firm")
one = lambda i: ipam.show(db, "10.9.0.0/24")["cells"][i]
ipam.save_ip(db, {"ip": "10.9.0.101", "name": "", "own": ["name"]}, "jan"); assert one(101)["name"] == "" and one(101)["st"] == "dev"; ipam.save_ip(db, {"ip": "10.9.0.101", "own": []}, "jan"); assert one(101)["name"] == "laptop" and not db.ips
ipam.save_ip(db, {"ip": "10.9.0.200", "name": "", "own": ["name"]}, "jan"); assert one(200)["st"] == "free"; before = ipam.show(db, "10.9.0.0/24")["used"]; ipam.save_ip(db, {"ip": "10.9.0.200", "own": []}, "jan"); assert ipam.show(db, "10.9.0.0/24")["used"] == before
vl = lambda: ipam.overview(db)["vlans"][0]
ipam.save_vlan(db, {"vid": 90, "name": "", "note": "n", "own": ["name"]}); assert vl()["name"] == "" and vl()["auto"]["name"] == "vlan90"; ipam.save_vlan(db, {"vid": 90, "old": 90, "name": "x", "own": []}); assert vl()["name"] == "vlan90"; ipam.save_vlan(db, {"vid": 90, "delete": True})
refused(ipam.save_net, db, {"net": "10.9.0.0/24", "old": "10.9.0.0/24", "own": ["user"]}, "jan")

# IPv6: sections of 256 addresses, blocks inside them, addresses standing alone, no broadcast on small links
v = view()
db.rec += [name("a", "2001:db8:20:4::12"), name("b", "2001:db8:20:4::13"), name("alone", "2001:db8:20:4:21a:4aff:fe12:3456")]; db.rev.append("4.0.0.0.0.2.0.0.8.b.d.0.1.0.0.2.ip6.arpa")
ipam.save_net(db, {"net": "2001:db8:20:4::10/124", "name": "Servers"}, "jan"); ipam.save_net(db, {"net": "2001:db8:20:4::20/127"}, "jan")
r = whole(ipam.show(db, "2001:db8:20:4::/64")); c = r["cells"]
assert r["window"]["net"] == "2001:db8:20:4::/120" and c[0x10]["edge"] == "net" and c[0x1f]["edge"] == "bc" and "edge" not in c[0x20] and [x["name"] for x in r["alone"]] == ["alone.example.net"] and r["before"] == "" and r["after"] == "2001:db8:20:4::100"
r = whole(ipam.show(db, "2001:db8:20:4::/64", "2001:db8:20:4:21a:4aff:fe12:3456")); assert r["cells"][0x56]["st"] == "dns" and r["at"] and not r["cells"][0].get("edge")
r = ipam.show(db, "2001:db8:20::/48"); assert r["mode"] == "range" and r["sections"][0]["tile"] == 64 and [t["k"] for t in r["sections"][0]["tiles"]] == [4]
for n in ("0.0.0.0/8", "2001:db8::/16"): ipam.show(db, n)

# free space, division and removal
f = ipam.free(db, "10.20.30.0/24", 26); assert [x["net"] for x in f] == ["10.20.30.128/26", "10.20.30.64/26"] and f[1]["used"] == 1, f
assert [x["net"] for x in ipam.free(db, "10.20.30.0/24", 30)][:2] == ["10.20.30.64/30", "10.20.30.68/30"] and len(ipam.free(db, "10.20.0.0/16", 24)) == 40
assert ipam.free(db, "2001:db8:20::/48", 64)[0]["net"] == "2001:db8:20::/64"
assert ipam.split(db, "10.30.0.0/24", 26, "jan") == 4 and ipam.split(db, "10.30.0.0/24", 26, "jan") == 0 and ipam.remove(db, "10.30.0.0/24", True) == 4 and ipam.remove(db, "10.20.30.0/28", False) == 1
assert db.nets.get("10.20.0.0/16")

# adding one address: only its end is typed
C = lambda n, x="": ipam.check(db, n, x)
n4, n6 = ipaddress.ip_network("10.20.30.0/24"), ipaddress.ip_network("2001:db8:20:4::/64")
for x, y in {"20": "10.20.30.20", ".7": "10.20.30.7", "31.5": "10.20.31.5", "10.20.30.9": "10.20.30.9", "300": None, "a": None, "1.": None, "": None, "10.0.0.0/8": None}.items(): r = ipam.ending(n4, x); assert (r and str(r)) == y, (x, r)
for x, y in {"20": "2001:db8:20:4::20", "1:20": "2001:db8:20:4::1:20", "::1:20": "2001:db8:20:4::1:20", ":9": "2001:db8:20:4::9", "a:b:c:d": "2001:db8:20:4:a:b:c:d", "2001:db8:20:4::ff": "2001:db8:20:4::ff", "FFFF": "2001:db8:20:4::ffff", "12345": None, "x": None, "1:": None}.items(): r = ipam.ending(n6, x); assert (r and str(r)) == y, (x, r)
assert str(ipam.ending(ipaddress.ip_network("2001:db8::30/125"), "35")) == "2001:db8::35"
r = C("10.20.30.0/24"); assert r["prefix"] == "10.20.30." and r["state"] == "" and [(o["why"], o["ip"]) for o in r["offers"]] == [("first", "10.20.30.1"), ("after", "10.20.30.101")], r["offers"]
assert [C("10.20.30.0/24", x)["state"] for x in ("2", "3", "16", "31", "17", "zz")] == ["used", "free", "net", "bc", "used", "bad"]
r = C("10.20.30.0/24", "100"); assert r["cell"]["name"] == "lost.example.net" and len(r["near"]) == 32 and r["near"][4]["ip"] == "10.20.30.100" and r["open"] == "10.20.30.0/24" and not r["outside"]
r = C("10.20.30.16/28", "3"); assert r["outside"] and r["state"] == "free" and C("10.20.0.0/16", "77.5")["open"] == "10.20.77.0/24"
r = C("2001:db8:20:4::/64", "1:20"); assert r["prefix"] == "2001:db8:20:4::" and r["state"] == "free" and r["ip"] == "2001:db8:20:4::1:20" and {o["why"]: o["ip"] for o in r["offers"]}["section"] == "2001:db8:20:4::100", r["offers"]
assert C("2001:db8:20:4::/64", "12")["state"] == "used" and C("2001:db8:20:4::/64", "0")["state"] == "net" and C("2001:db8:20:4::/64", "ffff:ffff:ffff:ffff")["state"] == "free"
v = view(networks=[{"address": "10.9.0.0/24", "comment": "", "gateway": "10.9.0.1", "_r": [(int(ipaddress.ip_address("10.9.0.2")), int(ipaddress.ip_address("10.9.0.199")))]}])
r = C("10.9.0.0/24", "50"); assert r["pool"] and r["state"] == "free" and r["offers"][0]["ip"] == "10.9.0.200", r["offers"]
v = view()

# the look is one for everybody; the choice an administrator made in an older version is taken over
class Look:
    def __init__(self, *prefs): self.v, self.users = None, [{"prefs": p} for p in prefs]
    def one(self, sql): return self.v and {"v": self.v}
    def q(self, sql): return self.users
    def x(self, sql, v): self.v = v
l = Look("{}", '{"ipam": "99"}', '{"ipam": "4"}', '{"ipam": "7"}'); assert ipam.look(l) == "4" and l.v; l.users = []; assert ipam.look(l) == "4" and ipam.save_look(l, 10) == ipam.look(l) == "10"
assert ipam.look(Look("{}")) == "1" and refused(ipam.save_look, l, "11")

# input
bad = [{"net": "10.0.0.0"}, {"net": "x/24"}, {"net": "10.0.0.0/4"}, {"net": "10.1.0.0/24", "gateway": "10.2.0.1"}, {"net": "10.1.0.0/24", "vlan": "5000"}, {"net": "10.1.0.0/24", "color": "url(x)"}, {"net": "10.1.0.0/24", "name": "x" * 101}, {"net": "10.20.0.0/16"}]
for d in bad: refused(ipam.save_net, db, d, "jan")
assert ipam.save_net(db, {"net": "10.1.0.77/24"}, "jan") == "10.1.0.0/24" and ipam.save_net(db, {"net": "10.1.0.0/25", "old": "10.1.0.0/24"}, "jan") == "10.1.0.0/25" and "10.1.0.0/24" not in db.nets
refused(ipam.split, db, "10.0.0.0/8", 24, "jan"); refused(ipam.free, db, "10.20.30.0/24", 24); refused(ipam.save_ip, db, {"ip": "x"}, "jan"); refused(ipam.save_ip, db, {"ip": "10.1.0.1", "state": "x"}, "jan")
ipam.save_ip(db, {"ip": "10.1.0.5", "state": "reserved", "name": "For the new printer"}, "jan"); assert ipam.show(db, "10.1.0.0/25")["cells"][5]["st"] == "res"
t = ipam.table(db, "10.1.0.0/25"); assert [(x[0], x[2]) for x in t] == [("10.1.0.0", "network"), ("10.1.0.5", "reserved"), ("10.1.0.127", "broadcast")] and all(len(x) == len(ipam.HEAD) for x in t)
ipam.save_ip(db, {"ip": "10.1.0.5"}, "jan"); assert not db.ips
assert ipam.save_vlan(db, {"vid": "120", "name": "Guests"}) == 120; refused(ipam.save_vlan, db, {"vid": 120}); ipam.save_vlan(db, {"vid": 121, "old": 120, "name": "Guests"}); assert list(db.vl) == [121]

# a VLAN and its networks are linked, not only written with the same number
db, v = Db(), view(_vlans=[{"vid": 40, "name": "vlan40", "comment": "Office"}], _segments=[(ipaddress.ip_network("10.4.0.0/24"), {"name": "vlan40", "vlan": "40", "comment": "Office"})])
N = lambda: {n["net"]: n for n in ipam.overview(db)["nets"]}
ipam.save_net(db, {"net": "10.7.0.0/24", "vlan": "70", "vlan_new": "Guests"}, "jan"); assert db.vl[70]["name"] == "Guests" and N()["10.7.0.0/24"]["vlan_name"] == "Guests"
ipam.save_net(db, {"net": "10.7.1.0/24", "vlan": "70", "vlan_new": "Other"}, "jan"); assert db.vl[70]["name"] == "Guests"
ipam.save_vlan(db, {"vid": 71, "old": 70, "name": "Guests"}, "jan"); assert {N()[n]["vlan"] for n in ("10.7.0.0/24", "10.7.1.0/24")} == {71} and N()["10.4.0.0/24"]["vlan"] == 40
ipam.save_vlan(db, {"vid": 71, "old": 71, "name": "Guests", "nets": ["10.7.0.0/24", "10.4.0.0/24"]}, "jan"); m = N(); assert [m[n]["vlan"] for n in ("10.4.0.0/24", "10.7.0.0/24", "10.7.1.0/24")] == [71, 71, None] and m["10.4.0.0/24"]["name"] == "Office"
ipam.save_vlan(db, {"vid": 71, "delete": True}, "jan"); m = N(); assert [m[n]["vlan"] for n in ("10.4.0.0/24", "10.7.0.0/24")] == [40, None] and m["10.4.0.0/24"]["own"] == [], "the router is valid again"
ipam.save_vlan(db, {"vid": 40, "old": 40, "nets": []}, "jan"); assert N()["10.4.0.0/24"]["vlan"] is None and N()["10.4.0.0/24"]["own"] == ["vlan"]
ipam.save_vlan(db, {"vid": 40, "old": 40, "nets": ["10.4.0.0/24"]}, "jan"); assert N()["10.4.0.0/24"]["vlan"] == 40 and not N()["10.4.0.0/24"]["own"]
ipam.save_vlan(db, {"vid": 40, "delete": True}, "jan"); assert N()["10.4.0.0/24"]["vlan"] == 40, "it is still on the router"
refused(ipam.save_vlan, db, {"vid": 40, "nets": "x"}); refused(ipam.save_net, db, {"net": "10.7.2.0/24", "vlan": 72, "vlan_new": "x" * 101}, "jan")
ipam.save_net(db, {"net": "10.7.0.0/24", "old": "10.7.0.0/24", "customer": "Acme", "contact": "noc@example.net"}, "jan"); ipam.save_ip(db, {"ip": "10.7.0.9", "name": "box", "customer": "Acme"}, "jan")
r = ipam.refs(db, "10.7.0.0/24"); assert r["customer"] == [{"v": "Acme", "n": 2, "contact": "noc@example.net"}] and r["hosts"] == [{"ip": "10.7.0.9", "name": "box", "router": False}] and r["ends"] == ["10.7.0.1", "10.7.0.254"] and [x["vid"] for x in r["vlans"]] == [40], r
assert ipam.refs(db, "nonsense/")["hosts"] == []
assert len(set(COLORS)) == 7
print("IPAM TEST OK")
