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
ok("address", g == {12: ("reverse", True, None), 6: ("same", False, None), 14: ("reverse", True, 6), 7: ("same", False, None), 9: ("under", False, None), 2: ("points", False, None), 3: ("points", False, None), 8: ("points", False, None), 10: ("points", False, None)}, g)
ok("reverse of another name stays", 13 not in g and 11 not in g)
g = got(5, 6, 7)
ok("whole name", g[12] == g[14] == ("reverse", True, None) and not {5, 6, 7} & set(g), g)
ok("reverse record", got(12) == {5: ("forward", False, None)}, got(12))
ok("text only", got(7).keys() == {5, 6, 9, 12, 14} and got(7)[12] == ("reverse", True, 5), got(7))
ok("alias", got(8) == {}, got(8))
ok("top of the zone", got(4) == {}, got(4))
ok("nothing else", got(15) == {})
rows.append({**rows[4], "id": 99})
ok("the same address written twice", 12 not in [r["id"] for r in related.find(rows, [rows[4]]) if r["parent"] is None], related.find(rows, [rows[4]]))
ok("unpublished", [r["id"] for r in related.find(rows, [{"id": None, "zone": Z, "fqdn": "h2.sub.example.net", "rtype": "TXT", "rdata": '"q"'}])] == [15])
ok("broken values", related.find([{**rows[0], "id": 200, "rtype": "SRV", "rdata": ""}], [{"id": None, "zone": Z, "fqdn": "a.example.net", "rtype": "A", "rdata": ""}]) == [])
print("RELATED", "FAILED" if fails else "OK")
sys.exit(bool(fails))
