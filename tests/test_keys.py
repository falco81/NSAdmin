"""TSIG permissions in named.conf and names in files written by BIND. No database is needed."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from aerie import conffile, keys
from aerie.zonefile import Zone
fails, Z = 0, "example.net"
CONF = 'zone "example.net" IN {\n\ttype primary;\n\tfile "e.zone";%s\n};\n'


def ok(name, v, info=""):
    global fails
    fails += not v
    print("ok  " if v else "FAIL", name, "" if v else info)


def edit(t, n, w):
    return keys.edit_zone(t, [0], Z, n, w)


def refused(f, *a):
    try:
        f(*a)
    except keys.KeyError_:
        return True


t = edit(CONF % "\n\tallow-update { none; };", "a", {"kind": "all"})
ok("whole zone", 'allow-update { key "a"; };' in t and conffile.has_dynamic(conffile.zones(t)[0]["options"]), t)
ok("again changes nothing", edit(t, "A", {"kind": "all"}).count("key") == 1)
t = edit(t, "b", {"kind": "txt", "names": ["www", "@", "*.x"]})
ok("limited key keeps the other one", 'grant "a" zonesub ANY;' in t and "allow-update" not in t and all(f"_acme-challenge.{x}example.net. TXT;" in t for x in ("www.", "", "x.")), t)
t = edit(t, "c", {"kind": "names", "names": ["home"], "types": ["A"], "below": True})
ok("names", 'grant "c" subdomain home.example.net. A;' in t, t)
t = edit(edit(t, "a", None), "b", None)
ok("taken away", "grant" in t and '"a"' not in t and '"b"' not in t, t)
ok("last one closes the zone", "allow-update { none; };" in edit(t, "c", None) and "update-policy" not in edit(t, "c", None))
ok("nothing set before", 'allow-update { key "a"; };' in edit(CONF % "", "a", {"kind": "all"}))
addr = CONF % "\n\tallow-update { 192.0.2.1; };"
ok("addresses stay", "192.0.2.1;" in edit(addr, "a", {"kind": "all"}) and "192.0.2.1;" in edit(edit(addr, "a", {"kind": "all"}), "a", None))
ok("addresses block a limited key", refused(edit, addr, "a", {"kind": "txt"}))
ok("name outside the zone", refused(edit, addr, "a", {"kind": "names", "names": ["www.example.org."]}))
ok("injection", refused(edit, CONF % "", "a", {"kind": "names", "names": ["x; };"]}) and refused(keys.statement, {"name": 'a" {', "alg": "hmac-sha256", "secret": "A" * 44}))
ok("weak secret", refused(keys.statement, {"name": "a", "alg": "hmac-sha256", "secret": "YWJj"}))

z = Zone("$ORIGIN .\n$TTL 3600\nexample.net\tIN SOA\tns.example.net. a.example.net. 1 1 1 1 1\n\t\t\tNS\tns.example.net.\n$ORIGIN sub.example.net.\nx\t\t\tA\t192.0.2.2\ny\t\t\tCNAME\tx\n", Z)
for k, i in enumerate(z.items, 1):
    i.id = k
y = next(i for i in z.items if i.rtype == "CNAME")
ok("value below $ORIGIN", y.public(z.zone)["rdata"] == "x.sub.example.net.", y)
z.apply([{"op": "update", "id": y.id, "rdata": "x.sub.example.net.", "ttl": "60"}, {"op": "add", "name": "z.sub", "rtype": "CNAME", "rdata": "www"}])
v = {i.fqdn: i.value(z.zone) for i in z.items if i.rtype == "CNAME"}
ok("edited there", v == {"y.sub.example.net.": "x.sub.example.net.", "z.sub.example.net.": "www.example.net."} and "CNAME\tx\n" in z.text(), z.text())
print("KEYS", "FAILED" if fails else "OK")
sys.exit(bool(fails))
