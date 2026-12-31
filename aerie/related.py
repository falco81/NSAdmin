"""Records that belong to the ones being deleted, so that nothing is left behind by mistake."""
from __future__ import annotations
from . import dhcp

TARGET = {"CNAME": 0, "DNAME": 0, "NS": 0, "PTR": 0, "MX": 1, "AFSDB": 1, "KX": 1, "RT": 1, "HTTPS": 1, "SVCB": 1, "SRV": 3, "NAPTR": 5}
HOST = ("A", "AAAA", "CNAME")                                    # a name with one of these can be a target


def low(s: str) -> str:
    return s.lower().rstrip(".") + "."


def ip_of(r: dict) -> str:
    try:
        return str(dhcp.addr(r["rdata"].split()[0])) if r["rtype"] in ("A", "AAAA") else ""
    except IndexError:
        return ""


def target(r: dict, zone: str) -> str:
    p = r["rdata"].split()
    i = TARGET.get(r["rtype"], 99)
    return "" if i >= len(p) else low(p[i]) if p[i].endswith(".") else low(p[i] + "." + zone.rstrip("."))


def find(rows: list[dict], items: list[dict]) -> list[dict]:
    """`rows` are all records that can be edited, `items` the deleted ones (id is missing for an unpublished one).

    why: reverse = PTR of a deleted address, forward = address of a deleted PTR, same = the same name, under = _service.name, points = its value is a deleted name.
    `of` is the deleted name; `parent` the record a reverse one goes with; `on` = suggested."""
    gone, rows = {i["id"] for i in items if i.get("id")}, list({r["id"]: r for r in rows}.values())
    apex = {low(r["zone"]) for r in rows}
    left = [{**r, "fq": low(r["fqdn"]), "ip": ip_of(r), "to": target(r, r["zone"])} for r in rows if r["id"] not in gone and r["rtype"] != "SOA"]
    ptr: dict[tuple, list] = {}
    for r in left:
        if r["rtype"] == "PTR" and (a := dhcp.from_reverse(r["fqdn"])):
            ptr.setdefault((str(a), r["to"]), []).append(r)
    out: dict[int, dict] = {}

    def add(r, why, of, on=False, parent=None):
        if r["id"] not in out:
            out[r["id"]] = {k: r[k] for k in ("id", "zone_id", "zone", "name", "fqdn", "rtype", "rdata", "comment")} | {"why": why, "of": of, "on": on, "parent": parent}

    kept = {(r["fq"], r["ip"]) for r in left if r["ip"]}
    for i in items:
        fq, ip = low(i["fqdn"]), ip_of(i)
        if ip and (fq, ip) not in kept:
            for r in ptr.get((ip, fq), []):
                add(r, "reverse", fq, True)
    names, hosts, back = {}, set(), set()
    for i in items:
        fq = low(i["fqdn"])
        if i["rtype"] == "PTR":
            if (a := dhcp.from_reverse(i["fqdn"])):
                back.add((target(i, i["zone"]), str(a)))
        else:
            names[fq] = True
            if i["rtype"] in HOST:
                hosts.add(fq)
    for r in left:
        if (r["fq"], r["ip"]) in back:
            add(r, "forward", r["fq"])
        elif r["fq"] in names and r["fq"] not in apex:
            add(r, "same", r["fq"])
            for p in ptr.get((r["ip"], r["fq"]), []) if r["ip"] else []:
                add(p, "reverse", r["fq"], True, r["id"])
    for r in left:
        p = r["fq"].split(".")
        n = next((k for k, x in enumerate(p) if not x.startswith("_")), 0)
        base = ".".join(p[n:])
        if n and base in names and base not in apex:
            add(r, "under", base)
        elif r["to"] in hosts:
            add(r, "points", r["to"])
    return list(out.values())
