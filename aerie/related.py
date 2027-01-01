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


def merged(rows: list[dict], draft: dict) -> list[dict]:
    """Published records with the unpublished changes applied. An added record has its `key` from the draft as the id."""
    by, zones = {r["id"]: r for r in rows}, {str(r["zone_id"]): (r["zone_id"], r["zone"]) for r in rows}
    for zid, ops in draft.items():
        zone_id, zone = zones.get(str(zid), (None, None))
        for o in ops if zone else []:
            if o.get("op") == "delete":
                by.pop(o.get("id"), None)
                continue
            n, z, old = str(o.get("name") or "@"), zone.rstrip(".") + ".", by.get(o.get("id"), {})
            new = {"id": o.get("id") or o["key"], "key": None if o.get("id") else o["key"], "zone_id": zone_id, "zone": zone, "name": n, "fqdn": z if n == "@" else n if n.endswith(".") else f"{n}.{z}"}
            by[new["id"]] = old | new | {k: str(o.get(k) or "") for k in ("rtype", "rdata", "comment")}
    return list(by.values())


def find(rows: list[dict], items: list[dict]) -> list[dict]:
    """`rows` are all records that can be edited, `items` the deleted ones.

    why: reverse = PTR of a deleted address, forward = address of a deleted PTR, same = the same name, address = other names and PTR records of the same address,
    under = _service.name, points = its value is a deleted name, target = where a deleted record points.
    `of` is the name it belongs to; `parent` the offered record under which this one is shown; `on` = suggested (with a parent only when the parent goes too).
    Nothing that is connected is left out, only the reverse record of the very same name and address is suggested."""
    gone = {i["id"] for i in items if i.get("id")}
    apex = {low(r["zone"]) for r in rows}
    left = [{**r, "fq": low(r["fqdn"]), "ip": ip_of(r), "to": target(r, r["zone"])} for r in {r["id"]: r for r in rows}.values() if r["id"] not in gone and r["rtype"] != "SOA"]
    by: dict[str, dict[str, list]] = {k: {} for k in ("name", "ip", "ptr", "to", "under")}
    for r in left:
        p = r["fq"].split(".")
        n = next((k for k, x in enumerate(p) if not x.startswith("_")), 0)
        back = dhcp.from_reverse(r["fqdn"]) if r["rtype"] == "PTR" else None
        for k, v in (("name", r["fq"]), ("ip", r["ip"]), ("to", r["to"]), ("ptr", str(back) if back else ""), ("under", ".".join(p[n:]) if n else "")):
            if v:
                by[k].setdefault(v, []).append(r)
    out: dict = {}

    def add(r, why, of, on=False, parent=None) -> bool:
        if r["id"] in out:
            return False
        out[r["id"]] = {k: r.get(k) for k in ("id", "key", "zone_id", "zone", "name", "fqdn", "rtype", "rdata", "comment")} | {"why": why, "of": of, "on": on, "parent": parent}
        return True

    later = []                                                    # added last, so that they stay under their own name when it is listed too

    def reverse(ip, fq, parent=None, on=True):
        for r in by["ptr"].get(ip, []):
            if r["to"] == fq:
                add(r, "reverse", fq, on, parent)

    def branch(r, why):
        """Another name together with everything that belongs to it."""
        fq = r["fq"]
        if not add(r, why, fq):
            return
        reverse(r["ip"], fq, r["id"])
        if fq in apex:
            return
        for x in by["name"].get(fq, []):
            if add(x, why, fq, parent=r["id"]) and x["ip"]:
                reverse(x["ip"], fq, x["id"])
                for y in by["ptr"].get(x["ip"], []) + by["ip"].get(x["ip"], []):
                    if y["fq"] != fq and y["to"] != fq:           # others on the second address of that name
                        later.append((y, why, y["to"] or y["fq"], x["id"]))
        for x in by["under"].get(fq, []) + by["to"].get(fq, []):
            add(x, why, fq, parent=r["id"])

    names, ips, backs = {}, {}, []                                # a dict keeps the order
    for i in items:
        fq, ip = low(i["fqdn"]), ip_of(i)
        if i["rtype"] == "PTR":
            if a := dhcp.from_reverse(i["fqdn"]):
                backs.append((target(i, i["zone"]), str(a)))
            continue
        names[fq] = names.get(fq, False) or i["rtype"] in HOST
        if ip:
            ips[ip] = True
            reverse(ip, fq, on=not any(x["ip"] == ip for x in by["name"].get(fq, [])))
    for fq, host in names.items():
        for r in by["name"].get(fq, []):
            if fq not in apex or host and r["rtype"] in HOST:     # the top of a zone holds records of the whole zone
                add(r, "same", fq)
                if r["ip"]:
                    ips[r["ip"]] = True
                    reverse(r["ip"], fq, r["id"])
    for fq, host in names.items():
        for r in by["under"].get(fq, []) if fq not in apex else []:
            add(r, "under", fq)
        for r in by["to"].get(fq, []) if host else []:
            add(r, "points", fq)
    for fq, ip in backs:
        ips[ip] = True
        for r in by["ip"].get(ip, []):
            if r["fq"] == fq:
                branch(r, "forward")
    for ip in ips:
        for r in by["ip"].get(ip, []):
            branch(r, "address")
        for r in by["ptr"].get(ip, []):
            add(r, "address", r["to"])
    for i in items:
        if i["rtype"] != "PTR":
            for r in by["name"].get(target(i, i["zone"]), []):
                if r["rtype"] in HOST:
                    branch(r, "target")
    for r, why, of, parent in later:
        add(r, why, of, parent=parent)
    return list(out.values())
