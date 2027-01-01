"""Public domains at Webglobe against a stand-in server. No database and no internet are needed."""
import copy, os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from aerie import changes, cloud, webglobe as w
from aerie.zonefile import Zone, ZoneError
from fake_webglobe import Fake, start
for k in ("http_proxy", "HTTP_PROXY", "all_proxy", "ALL_PROXY"):
    os.environ.pop(k, None)
fails, Z = 0, "example.net"


def ok(name, v, info=""):
    global fails
    fails += not v
    print("ok  " if v else "FAIL", name, "" if v else info)


def refuses(f, *a, **k):
    try:
        f(*a, **k)
    except (w.CloudError, ZoneError) as e:
        return str(e)
    return ""


F = Fake(); C = w.Client(F.url, "me@example.net", "token", "good-token")
ok("domains", [d["name"] for d in C.domains()] == ["example.com", "example.net", "example.org"])
ok("no zone", "no DNS records" in refuses(C.zone, 103))
ok("wrong password", "refused the sign-in" in refuses(w.Client(F.url, "me@example.net", "password", "bad").domains))
F.code = 24; ok("one-time code", "one-time code" in refuses(w.Client(F.url, "me@example.net", "password", "good-password").domains)); F.code = 0
F.tokens.clear(); n = F.logins; C.domains(); ok("expired token", F.logins == n + 1)
ok("addresses", all(refuses(w.clean_url, u) for u in ("http://api.example.net", "ftp://x", "https://a:b@x", "https://x?y", "x")) and w.clean_url("") == w.URL)

data = C.zone(101); R = cloud.records(data, Z); by = {r["id"]: r for r in R}
ok("values", by[6]["rdata"] == "10 mail.example.net." and by[10]["rdata"] == "5 10 5060 mail.example.net." and by[8]["rdata"] == '"v=spf1 mx -all"' and by[9]["rdata"].count('" "') == 1, by[9])
ok("locked", {i for i, r in by.items() if r["locked"]} == {1, 2, 13})
txt = cloud.text(R, Z); doc = Zone(txt, Z)
ok("zone text", len(doc.records()) == 13 and cloud.text(cloud.records({**data, "records": data["records"][::-1]}, Z), Z) == txt, txt)
for t, v, want in (("TXT", '"a\\"b" "c"', ('a"bc', 0)), ("MX", "20 mail", ("mail.example.net.", 20)), ("SRV", "1 2 3 mail", ("1 2 3 mail.example.net.", 1)), ("AAAA", "2001:DB8:0::1", ("2001:db8::1", 0)), ("CAA", '0 issue "ca.test"', ('0 issue "ca.test"', 0)), ("TLSA", "3 1 1 AB CD", ("3 1 1 abcd", 0))):
    ok("written " + t, w.encode(t, v, Z, False, data["records"]) == want, w.encode(t, v, Z, False, data["records"]))
ok("their style", w.encode("TXT", '"x"', Z, False, [{"type": "TXT", "data": '"q"'}]) == ('"x"', 0) and w.encode("SRV", "1 2 3 m", Z, False, [{"type": "SRV", "data": "1 2 m."}]) == ("2 3 m.example.net.", 1) and w.encode("CNAME", "a.b.", Z, True, []) == ("a.b", 0))
ok("names without a dot", w.bare([{"type": "CNAME", "data": "a.example.org"}], "x 60 IN CNAME a.example.org.") and not w.bare([{"type": "CNAME", "data": "a.example.org"}], "x CNAME a.example.org.example.net."))
ok("wrong values", all(refuses(w.canon, *x, Z) for x in (("A", "1.2.3"), ("A", "::1"), ("MX", "mail"), ("CNAME", "a b"), ("CNAME", "a..b"), ("TLSA", "3 1 1 xyz"), ("LOC", "x"), ("CAA", "0 issue"))))


def base(i):
    r = cloud.public({r["id"]: r for r in cloud.records(C.zone(101), Z)}[i])
    return {"id": r["id"], "base": {k: r[k] for k in ("fqdn", "rtype", "rdata", "ttl")}}


def put(i, **k):
    r = base(i)
    b = r["base"]
    return r | {"op": "update", "name": changes.relative(b["fqdn"], Z), **{x: b[x] for x in ("rtype", "rdata", "ttl")}} | k


def codes(*ops):
    p = cloud.plan(C.zone(101), Z, list(ops))
    return {s["code"] for s in p["stop"]}, {s["code"] for s in p["warn"]}, [s["do"] for s in p["steps"]]


add = lambda n, t, v, ttl="": {"op": "add", "name": n, "rtype": t, "rdata": v, "ttl": ttl}
ok("name server of the domain", codes({"op": "delete", **base(1)})[0] == {"ns"} and codes(add("@", "NS", "x."))[0] == {"ns"} and codes(add("sub", "NS", "ns.test."))[0] == set())
ok("unknown type", codes({"op": "delete", **base(13)})[0] == {"type"} and codes(add("x", "LOC", "x"))[0] == {"type"})
ok("CNAME", codes(add("www", "A", "203.0.114.1"))[0] == {"cname"} and codes(add("@", "CNAME", "a."))[0] == {"apex"} and codes({"op": "delete", **base(5)}, add("www", "A", "203.0.114.1"))[::2] == (set(), ["delete", "add"]))
ok("twice", codes(add("@", "A", "203.0.114.10"))[0] == {"twice"})
ok("warnings", codes(add("x", "A", "192.168.1.5"), add("y", "CNAME", "nobody"))[1] == {"private", "nowhere"})
ok("other domain", "does not belong" in refuses(cloud.plan, C.zone(101), Z, [add("a.example.org.", "A", "203.0.114.1")]))
ok("no base", refuses(cloud.plan, C.zone(101), Z, [{"op": "delete", "id": "w3"}]))
ok("same value again", codes({"op": "delete", **base(12)}, add("old", "A", "203.0.114.30", "60"))[2] == ["set"] and codes({"op": "delete", **base(12)}, add("old", "A", "203.0.114.30"))[2] == [])
ok("nothing to do", codes(put(12))[2] == [] and codes(put(12, ttl="10m"))[2] == [] and codes(put(12, ttl="20m"))[2] == ["set"])
x = put(12, rdata="203.0.114.31"); F.zones[101]["records"][11]["data"] = "203.0.114.99"
ok("changed there meanwhile", codes(x)[0] == {"moved"}); F.zones = start()

F.zones[101]["records"][3]["data"] = "2001:db8:1:4:0:0:0:57"; r = next(r for r in cloud.records(C.zone(101), Z) if r["id"] == 4)
ok("a long IPv6 address is shown short", cloud.public(r)["rdata"] == "2001:db8:1:4::57" and "0:0:0:57" in cloud.text([r], Z))
short = {"fqdn": r["fqdn"], "rtype": "AAAA", "rdata": "2001:db8:1:4::57", "ttl": r["ttl"]}
ok("another spelling is no change", codes({"op": "update", "id": "w4", "name": "@", "rtype": "AAAA", "rdata": "2001:DB8:1:4::57", "ttl": r["ttl"], "base": short}) == (set(), set(), []) and codes({"op": "delete", "id": "w4", "base": short})[2] == ["delete"]); F.zones = start()

# publishing, with the database replaced by a variable
saved = []


class Db:
    conn = type("c", (), {"commit": lambda s: None})()
    def x(self, *a): pass


def zrow(db, zid): return {"id": 1, "name": Z, "domain_id": 101, "data": C.zone(101), "pending": None}
def keep(db, z, d, user, source, message=""): saved.append((d, user, source)); return len(saved)


cloud.zone_row, cloud.sync, cloud.store, cloud.client, cloud.time.sleep = zrow, (lambda db, z: z.update(zrow(db, 1))), keep, (lambda db: C), (lambda n: None)
def now(): return sorted((r["name"], r["type"], r["data"], r["ttl"], r["aux"]) for r in F.zones[101]["records"])


big = lambda: [put(8, rdata='"v=spf1 -all"'), {"op": "delete", **base(5)}, add("www", "A", "203.0.114.50"), add("_acme-challenge", "TXT", '"Token"', "120"), {"op": "delete", **base(12)}, put(9, ttl="300"), put(7, name="post")]
before, dk = now(), F.zones[101]["records"][8]["data"]
r = cloud.publish(Db(), "c1", big(), "me")
ok("published", r["change"] == 1 and not r["differs"] and ("www", "A", "203.0.114.50", 3600, 0) in now() and ("_acme-challenge", "TXT", "Token", 120, 0) in now() and ("post", "A", "203.0.114.20", 3600, 0) in now() and not any(x[0] == "old" for x in now()), (r, now()))
ok("an untouched value is sent letter by letter", next(l[2]["data"] for l in F.log if l[:2] == ["PUT", "9"]) == dk)
ok("only single records", all(len(l) == (2 if l[0] == "POST" else 3) for l in F.log) and F.log[0][:2] == ["DELETE", "5"], F.log)
for how in ("refuse", "lost"):
    for k in range(1, 8):
        F.zones, saved[:] = start(), []
        o = big(); F.fail = [k, how]; m = refuses(cloud.publish, Db(), "c1", o, "me")
        ok(f"{how} at step {k} leaves the domain as it was", now() == before and m.startswith("nothing was changed"), (m, set(now()) ^ set(before)))
F.zones = start(); o = big(); F.zones[101]["records"][7]["data"] = "v=spf1 a -all"; same = now()
ok("a conflict writes nothing", "cannot be published" in refuses(cloud.publish, Db(), "c1", o, "me") and now() == same)
# a change of a large part of the domain
F.zones = start(); same = now(); F.fail = None; many = [{"op": "delete", **base(i)} for i in (3, 4, 5, 6, 7)]; b = cloud.bulk(cloud.plan(C.zone(101), Z, many))
ok("a small change needs no confirmation", cloud.bulk(cloud.plan(C.zone(101), Z, many[:1])) is None)
ok("a large one is refused without it", all("not confirmed" in refuses(cloud.publish, Db(), "c1", many, "me", sure=x) for x in (None, {"name": Z}, {"name": "example.org", "code": b["code"]}, {"name": Z, "code": "x"}, "yes")) and now() == same)
F.zones[101]["records"][11]["data"] = "203.0.114.99"; F.zones[101]["records"].append({**F.zones[101]["records"][11], "id": 77, "name": "more"}); same = now()
ok("the confirmation belongs to one state", "not confirmed" in refuses(cloud.publish, Db(), "c1", many, "me", sure={"name": Z, "code": b["code"]}) and now() == same)
F.zones = start(); ok("confirmed", cloud.publish(Db(), "c1", many, "me", sure={"name": " Example.NET ", "code": b["code"]})["change"] and len(now()) == len(start()[101]["records"]) - 5)
print("ALL OK" if not fails else f"{fails} FAILED"); sys.exit(bool(fails))
