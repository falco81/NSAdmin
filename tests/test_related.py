"""Which records are offered together with a deleted one. No database is needed."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from aerie import related
fails, Z, R4, R6 = 0, "example.net", "2.0.192.in-addr.arpa", "8.b.d.0.1.0.0.2.ip6.arpa"
rev6 = "1" + ".0" * 23 + "." + R6
rows = [{"id": i, "zone_id": 1 if z == Z else 2, "zone": z, "name": n, "fqdn": f, "rtype": t, "rdata": d, "comment": ""} for i, (z, n, f, t, d) in enumerate([
    (Z, "@", "example.net.", "SOA", "ns admin 1 1 1 1 1"), (Z, "@", "example.net.", "NS", "host.example.net."), (Z, "@", "example.net.", "MX", "10 Host"), (Z, "@", "example.net.", "TXT", '"x"'),
    (Z, "Host", "Host.example.net.", "A", "192.0.2.5"), (Z, "host", "host.example.net.", "AAAA", "2001:DB8:0::1"), (Z, "host", "host.example.net.", "TXT", '"y"'), (Z, "www", "www.example.net.", "CNAME", "host"),
    (Z, "_acme-challenge.host", "_acme-challenge.host.example.net.", "TXT", '"z"'), (Z, "_sip._tcp", "_sip._tcp.example.net.", "SRV", "1 1 5060 host"), (Z, "other", "other.example.net.", "A", "192.0.2.5"),
    (R4, "5", f"5.{R4}.", "PTR", "host.example.net."), (R4, "5", f"5.{R4}.", "PTR", "other.example.net."), (R6, rev6[:-len(R6) - 1], rev6 + ".", "PTR", "host.example.net."), (Z, "h2.sub", "h2.sub.example.net.", "A", "192.0.2.9")], 1)]


def ok(name, v, info=""):
    global fails
    fails += not v
    print("ok  " if v else "FAIL", name, "" if v else info)


def got(*ids):
    return {r["id"]: (r["why"], r["on"], r["parent"]) for r in related.find(rows, [rows[i - 1] for i in ids])}


g = got(5)
ok("address", g == {12: ("reverse", True, None), 6: ("same", False, None), 14: ("reverse", True, 6), 7: ("same", False, None), 9: ("under", False, None), 2: ("points", False, None), 3: ("points", False, None), 8: ("points", False, None), 10: ("points", False, None),
                    11: ("address", False, None), 13: ("reverse", True, 11)}, g)
g = got(5, 6, 7)
ok("whole name", g[12] == g[14] == ("reverse", True, None) and not {5, 6, 7} & set(g), g)
g = got(12)
ok("reverse record", g[5] == ("forward", False, None) and g[6] == ("forward", False, 5) and g[14] == ("reverse", True, 6) and g[8] == ("forward", False, 5) and g[11] == ("address", False, None) and g[13] == ("reverse", True, 11), g)
g = got(7)
ok("text only", g[5] == ("same", False, None) and g[12] == ("reverse", True, 5) and g[11][0] == "address" and 8 not in g, g)
g = got(8)
ok("alias leads to its target", g[5] == ("target", False, None) and g[12] == ("reverse", True, 5) and g[6] == ("target", False, 5), g)
g = got(11)
ok("other names keep their own records together", g[13] == ("reverse", True, None) and g[5] == ("address", False, None) and g[12] == ("reverse", True, 5) and g[14] == ("reverse", True, 6) and {g[i] for i in (7, 8, 9, 10)} == {("address", False, 5)}, g)
ok("only the exact reverse record is suggested", [k for k, v in g.items() if v[1] and v[2] is None] == [13], g)
ok("top of the zone", got(4) == {}, got(4))
ok("nothing else", got(15) == {})
stray = {**rows[11], "id": 98, "rdata": "nobody.example.net."}
ok("a second reverse record of the address", [(r["why"], r["on"]) for r in related.find(rows + [stray], [rows[4]]) if r["id"] == 98] == [("address", False)])
twice = related.find(rows + [{**rows[4], "id": 99}], [rows[4]])
ok("the same address written twice", [r["on"] for r in twice if r["id"] == 12] == [False] and any(r["id"] == 99 for r in twice), twice)
ok("unpublished", [r["id"] for r in related.find(rows, [{"id": None, "zone": Z, "fqdn": "h2.sub.example.net", "rtype": "TXT", "rdata": '"q"'}])] == [15])
ok("broken values", related.find([{**rows[0], "id": 200, "rtype": "SRV", "rdata": ""}], [{"id": None, "zone": Z, "fqdn": "a.example.net", "rtype": "A", "rdata": ""}]) == [])
more = rows + [{**rows[10], "id": 101, "rtype": "AAAA", "rdata": "2001:db8::2"}, {**rows[13], "id": 102, "name": "2", "fqdn": "2" + ".0" * 23 + "." + R6 + ".", "rdata": "old.example.net."},
               {**rows[14], "id": 103, "rtype": "AAAA", "rdata": "2001:db8::2"}]
g = {r["id"]: (r["why"], r["on"], r["parent"]) for r in related.find(more, [rows[4]])}
ok("everything on the second address of another name", g[101] == ("address", False, 11) and g[102] == g[103] == ("address", False, 101), g)
m = related.merged(rows, {"1": [{"op": "delete", "id": 11}, {"op": "update", "id": 8, "name": "web", "rtype": "CNAME", "rdata": "h2.sub"}, {"op": "add", "key": "n1", "name": "fresh", "rtype": "A", "rdata": "192.0.2.5"}]})
g = {r["id"]: r for r in related.find(m, [rows[4]])}
ok("the draft counts", 11 not in g and 8 not in g and g["n1"]["key"] == "n1" and g["n1"]["fqdn"] == "fresh.example.net." and g[13]["why"] == "address", g)
print("RELATED", "FAILED" if fails else "OK")
sys.exit(bool(fails))
