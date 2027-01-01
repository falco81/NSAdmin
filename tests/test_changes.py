"""Descriptions of changes and taking them back. No database is needed."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from aerie import changes as c, conffile
from aerie.zonefile import Zone
fails, Z = 0, "example.net"
HEAD = "$TTL 1h\n@ IN SOA ns admin 2024010101 1h 15m 4w 1h\n@ IN NS ns\n"
OLD = HEAD + "ns IN A 192.0.2.1\nold IN A 192.0.2.2\nwww IN A 192.0.2.3 ; web\nmail IN A 192.0.2.4\n"
NEW = HEAD.replace("0101 ", "0102 ") + "ns IN A 192.0.2.1\nwww IN A 192.0.2.33 ; web\nmail 300 IN A 192.0.2.4\nnew IN CNAME www\n"


def ok(name, v, info=""):
    global fails
    fails += not v
    print("ok  " if v else "FAIL", name, "" if v else info)


def doc(t):
    z = Zone(t, Z)
    for n, i in enumerate(z.items, 1):
        i.id = n
    return z


def back(old, new, cur, take=None):
    notes, z = [], doc(cur)
    ps = c.compare(c.rows(doc(old)), c.rows(doc(new)))
    z.apply(c.undo_zone(z, ps if take is None else [ps[n] for n in take], notes))
    return z, notes


def has(z):
    return {(i.fqdn.split(".")[0], i.rtype, i.value(Z), i.ttl) for i in z.items if i.kind == "record" and i.rtype not in ("SOA", "NS")}


d = c.zone_detail(OLD, NEW, Z)
ops = {(i["op"], i["fqdn"].split(".")[0]): i for i in d["items"]}
ok("what changed", set(ops) == {("del", "old"), ("mod", "www"), ("mod", "mail"), ("new", "new")}, d)
ok("values before", ops["mod", "www"]["was"] == {"rdata": "192.0.2.3"} and ops["mod", "mail"]["was"] == {"ttl": ""}, ops)
ok("serial", d["serial"] == ["2024010101", "2024010102"])
ok("only the serial", c.zone_detail(OLD, OLD.replace("0101 ", "0109 "), Z)["items"] == [] and "layout" not in c.zone_detail(OLD, OLD.replace("0101 ", "0109 "), Z))
ok("only layout", c.zone_detail(OLD, OLD.replace("\nold", "\n; x\nold"), Z).get("layout"))
ok("explicit default TTL is no change", c.zone_detail(OLD, OLD.replace("old IN", "old 3600 IN"), Z)["items"] == [])
ok("moved name", [(i["op"], i["was"]["fqdn"]) for i in c.zone_detail(OLD, OLD.replace("old IN", "older IN"), Z)["items"]] == [("mod", "old.example.net.")])
ok("PTR has an address", c.zone_detail(HEAD, HEAD + "5 IN PTR host.example.net.\n", "2.0.192.in-addr.arpa")["items"][0]["ip"] == "192.0.2.5")
ok("SOA timer", c.zone_detail(OLD, OLD.replace("1h 15m", "2h 15m"), Z)["items"][0]["rtype"] == "SOA")
ok("new and removed zone", c.zone_detail(None, OLD, Z) == {"first": 6} and c.zone_detail(OLD, None, Z) == {"last": 6})

z, n = back(OLD, NEW, NEW)
ok("undo everything", has(z) == has(doc(OLD)) and not n, (has(z), n))
LATER = NEW.replace("192.0.2.33", "192.0.2.99") + "later IN A 192.0.2.7\nold IN A 192.0.2.2\n"
z, n = back(OLD, NEW, LATER)
ok("later changes stay", ("www", "A", "192.0.2.99", "") in has(z) and ("later", "A", "192.0.2.7", "") in has(z) and not any(x[0] == "new" for x in has(z)), has(z))
ok("and are named", sorted(x["code"] for x in n) == ["changed", "exists"], n)
k = [i["op"] for i in d["items"]].index("del")
z, n = back(OLD, NEW, NEW, [k])
ok("one record", has(z) - has(doc(NEW)) == {("old", "A", "192.0.2.2", "")} and has(doc(NEW)) <= has(z), has(z))
z, n = back(OLD, OLD.replace("1h 15m", "2h 15m"), OLD.replace("1h 15m", "2h 15m").replace("0101 ", "0155 "))
ok("SOA keeps the present serial", z.serial == "2024010155" and " 1h 15m " in " ".join(z.text().split()), z.text())
ok("higher serial wins", Zone(c.raised(OLD, Z, "2024010177"), Z).serial == "2024010177" and c.raised(OLD, Z, "5") == OLD)

A = 'options {\n\trecursion no;\n\tallow-query { any; };\n};\nkey "k" {\n\talgorithm hmac-sha256;\n\tsecret "c2VjcmV0";\n};\nzone "a.example" {\n\ttype master;\n\tfile "a";\n};\n'
B = A.replace("recursion no", "recursion yes").replace('zone "a.example" {\n\ttype master;\n\tfile "a";\n};\n', "").replace("c2VjcmV0", "b3RoZXI=") + 'zone "b.example" {\n\ttype master;\n\tfile "b";\n};\n'
d = c.conf_detail(A, B)
ok("statements", [(i["op"], i["key"]) for i in d["items"]] == [("mod", "recursion"), ("mod", "key"), ("del", "zone"), ("new", "zone")] and d["items"][0]["where"] == ["options"], d)
ok("no secrets in the description", "c2VjcmV0" not in str(d) and "b3RoZXI" not in str(d), d)
flat = lambda t: sorted(" ".join(t[s.s:s.e].split()) for s in conffile.parse(t))
n = []
ok("undo statements", flat(c.undo_conf(B, A, B, n)) == flat(A) and not n, c.undo_conf(B, A, B, []))
n, cur = [], B.replace("recursion yes", "recursion maybe") + 'zone "c.example" {\n\ttype master;\n\tfile "c";\n};\n'
t = c.undo_conf(cur, A, B, n)
ok("later statements stay", '"c.example"' in t and "maybe" in t and '"a.example"' in t and '"b.example"' not in t and [x["code"] for x in n] == ["changed"], (t, n))
t = c.undo_conf(B, A, B, [], {2})
ok("one statement", '"a.example"' in t and '"b.example"' in t and "recursion yes" in t, t)
ok("broken file does not stop the history", c.conf_detail(A, "zone {") == {"items": [], "layout": True})
print("CHANGES", "FAILED" if fails else "OK")
sys.exit(bool(fails))
