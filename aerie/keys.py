"""TSIG keys: who may change a zone by dynamic updates (RFC 2136), written as allow-update or update-policy."""
from __future__ import annotations

import base64
import binascii
import re

import dns.exception
import dns.query
import dns.rcode
import dns.tsig
import dns.tsigkeyring
import dns.update

from . import conffile
from .config import cfg
from .store import DB
from .zonefile import absolute, dotted

ALGS = ("hmac-sha256", "hmac-sha384", "hmac-sha512")
NAME = re.compile(r"[A-Za-z0-9_](?:[A-Za-z0-9_.-]{0,118}[A-Za-z0-9_])?")
HOST = re.compile(r"(?:\*\.)?[A-Za-z0-9_](?:[A-Za-z0-9_.-]*[A-Za-z0-9_])?\.?|@")
ACME = "_acme-challenge."


class KeyError_(ValueError):
    pass


def low(s: str) -> str:
    return s.lower().rstrip(".")


def confs(db: DB) -> list[tuple[dict, str, list]]:
    out = []
    for f in db.files().values():
        if f["kind"] == "conf":
            t = db.render(f)
            try:
                out.append((f, t, conffile.parse(t)))
            except conffile.ConfError:
                pass
    return out


def words(st) -> list[str]:
    return [conffile.unq(w) for w in st.words]


def members(st) -> list[str]:
    """Names of keys in an address list such as { 192.0.2.1; key "x"; }."""
    out = []
    for k in st.kids or []:
        w = words(k)
        out += [w[i + 1] for i in range(len(w) - 1) if w[i] == "key"] + members(k)
    return out


def scope(grants: list[list[str]], zone: str) -> dict:
    """Describes `grant` rules of one key in the words of the web interface."""
    z, kinds, names, types, below = dotted(zone), set(), [], [], False
    for g in grants:
        rule = low(g[2]) if len(g) > 2 else ""
        if rule == "zonesub":
            ty = [x.upper() for x in g[3:]]
            kinds.add("all" if not ty or ty == ["ANY"] else "txt" if ty == ["TXT"] else "other")
        elif rule in ("name", "subdomain") and len(g) > 3:
            n, ty = low(g[3]), [x.upper() for x in g[4:]]
            if rule == "name" and ty == ["TXT"] and n.startswith(ACME):
                kinds.add("txt")
                names.append(short(n[len(ACME):], z))
            else:
                kinds.add("names")
                names.append(short(n, z))
                below |= rule == "subdomain"
                types += [x for x in ty if x not in types]
        else:
            kinds.add("other")
    return {"kind": kinds.pop() if len(kinds) == 1 else "other", "names": names, "types": types, "below": below, "rules": [" ".join(g) for g in grants]}


def short(name: str, zone: str) -> str:
    n, z = low(name), low(zone)
    return "@" if n == z else n[:-len(z) - 1] if n.endswith("." + z) else n


def overview(db: DB) -> dict:
    """Keys, zones that take updates, and everything else the keys are used for. Secrets are not included."""
    ids = {(low(z["name"]), z["view"]): z for z in db.q("SELECT id, name, view, type FROM zones")}
    keys, uses, zones = [], {}, []

    def use(name, **kw):
        uses.setdefault(low(name), []).append(kw)

    def walk(f, stmts, view, where):
        for st in stmts:
            w, k = words(st), st.key
            if k == "key" and len(w) > 1 and st.kids is not None and not where:
                o = {x.key: x.arg(1) for x in st.kids}
                keys.append({"name": w[1], "alg": low(o.get("algorithm", "")), "view": view, "path": f["path"], "writable": bool(f["writable"])})
            elif k == "view":
                walk(f, st.kids or [], w[1] if len(w) > 1 else "", "")
            elif k == "zone" and st.kids is not None:
                zone(f, st, view)
            elif k in ("server", "controls", "statistics-channels") or w[:1] == ["inet"]:
                for x in [st, *(st.kids or [])]:
                    xs = words(x) + [conffile.unq(t) for t in x.tail]
                    for i, t in enumerate(xs):
                        if t == "keys":
                            for n in [xs[i + 1]] if i + 1 < len(xs) else [y for q in (x.kids or []) for y in words(q)]:
                                use(n, kind=k, label=" ".join(w[:2]))
            elif st.kids:
                for n in members(st):
                    use(n, kind=k, label=where or view or "")
                walk(f, [x for x in st.kids if x.kids], view, where or k)

    def zone(f, st, view):
        z = ids.get((low(st.arg(1)), view))
        if not z:
            return
        o = {x.key: x for x in st.kids}
        for x in st.kids:
            if x.key not in ("allow-update", "update-policy") and x.kids:
                for n in members(x):
                    use(n, kind=x.key, label=z["name"])
        if z["type"] != "master":
            return
        au, up = o.get("allow-update"), o.get("update-policy")
        plain = [" ".join(words(x)) for x in au.kids if x.key != "key" and words(x) != ["none"]] if au and au.kids else []
        got = {n: [] for n in (members(au) if au and not up else [])}
        foreign = []
        for g in up.kids if up and up.kids else []:
            w = words(g)
            (got.setdefault(w[1], []).append(w) if w[0] == "grant" and len(w) > 2 else foreign.append(" ".join(w)))
        for n, g in got.items():
            use(n, kind="update", zone_id=z["id"], zone=z["name"], view=view, scope=scope(g, z["name"]) if g else {"kind": "all", "names": [], "types": [], "below": False, "rules": []})
        zones.append({"id": z["id"], "name": z["name"], "view": view, "dynamic": bool(plain or got or foreign or up), "addresses": plain, "local": bool(up and up.kids is None),
                      "foreign": foreign, "writable": bool(f["writable"])})

    for f, _, stmts in confs(db):
        walk(f, stmts, "", "")
    for k in keys:
        u = uses.get(low(k["name"]), [])
        k["zones"], k["other"] = [x for x in u if x["kind"] == "update"], [x for x in u if x["kind"] != "update"]
    return {"keys": keys, "zones": zones}


def located(db: DB, name: str, view: str = "") -> tuple[dict, list[int], object, str]:
    for f, t, stmts in confs(db):
        lists = [([], stmts)] if not view else [([i], s.kids or []) for i, s in enumerate(stmts) if s.key == "view" and s.arg(1) == view]
        for path, l in lists:
            for i, s in enumerate(l):
                if s.key == "key" and s.kids is not None and low(s.arg(1)) == low(name):
                    return f, path + [i], s, t
    raise KeyError_("the key does not exist")


def secret(db: DB, name: str, view: str = "") -> dict:
    _, _, st, _ = located(db, name, view)
    o = {x.key: x.arg(1) for x in st.kids}
    return {"name": st.arg(1), "alg": low(o.get("algorithm", "")), "secret": o.get("secret", "")}


def statement(d: dict) -> str:
    name, alg, sec = str(d["name"]).strip(), d.get("alg"), str(d.get("secret") or "")
    if not NAME.fullmatch(name) or ".." in name:
        raise KeyError_("the name of a key may contain letters, digits, dots, dashes and underscores")
    if alg not in ALGS:
        raise KeyError_("unsupported algorithm")
    try:
        if len(base64.b64decode(sec, validate=True)) < 16:
            raise ValueError
    except (ValueError, binascii.Error):
        raise KeyError_("the secret must be at least 16 bytes in base64") from None
    return f'key "{name}" {{\n\talgorithm {alg};\n\tsecret "{sec}";\n}};'


def rules(name: str, zone: str, s: dict) -> list[str]:
    """`grant` statements for the chosen scope."""
    kind, z = s.get("kind"), dotted(zone)
    hosts = [str(x).strip() for x in s.get("names") or []]
    for h in hosts:
        if not HOST.fullmatch(h) or ".." in h:
            raise KeyError_(f"{h[:80]}: this is not a name")
        fq = absolute(h, z)
        if fq != z and not fq.endswith("." + z):
            raise KeyError_(f"{h[:80]}: the name is not in {zone}")
    if kind == "all":
        return [f'grant "{name}" zonesub ANY;']
    if kind == "txt":
        return [f'grant "{name}" name {ACME}{absolute(h.removeprefix("*."), z)} TXT;' for h in hosts] or [f'grant "{name}" zonesub TXT;']
    if kind == "names":
        types = [str(x).upper() for x in s.get("types") or ["A", "AAAA"]]
        if not hosts:
            raise KeyError_("enter at least one name")
        if any(not re.fullmatch(r"[A-Z][A-Z0-9-]{0,15}", x) for x in types):
            raise KeyError_("unknown record type")
        return [f'grant "{name}" {"subdomain" if s.get("below") else "name"} {absolute(h, z)} {" ".join(types)};' for h in hosts]
    raise KeyError_("choose what the key may change")


def edit_zone(text: str, path: list[int], zone: str, name: str, want: dict | None) -> str:
    """Gives `name` the scope `want` in one zone, or takes everything away from it."""
    st = conffile.find(conffile.parse(text), path)
    at = {x.key: i for i, x in enumerate(st.kids)}
    au, up = (st.kids[at[k]] if k in at else None for k in ("allow-update", "update-policy"))
    if up is not None and up.kids is None:
        raise KeyError_(f"{zone} uses update-policy local, change it in the settings of the zone first")
    src = lambda x: text[x.s:x.e]                               # noqa: E731
    old = [src(x) for x in au.kids if words(x) != ["none"] and not (x.key == "key" and low(x.arg(1)) == low(name))] if au and au.kids else []
    had = [x for x in au.kids if x.key == "key" and low(x.arg(1)) != low(name)] if au and au.kids else []
    grants = [src(x) for x in up.kids if not (x.key == "grant" and low(x.arg(1)) == low(name))] if up is not None else []
    if up is not None or want and want.get("kind") != "all":
        if up is None and len(old) > len(had):
            raise KeyError_(f"{zone} also takes updates from addresses without a key. Remove them in the settings of the zone, or let the key change the whole zone")
        if up is None:
            grants = [f'grant "{x.arg(1)}" zonesub ANY;' for x in had]
        grants += rules(name, zone, want) if want else []
        new = ("update-policy", "update-policy {\n" + "".join(f"\t{g}\n" for g in grants) + "};") if grants else ("allow-update", "allow-update { none; };")
    else:
        if want:
            old.append(f'key "{name}";')
        new = ("allow-update", "allow-update { " + " ".join(old or ["none;"]) + " };")
    put = at.get(new[0], at.get("allow-update", at.get("update-policy")))
    drop = [i for k, i in at.items() if k in ("allow-update", "update-policy") and i != put]
    if put is None:
        text = conffile.op_add(text, path, new[1])
    else:
        ind = conffile.indent_of(text, st.kids[put].s)
        text = conffile.op_set(text, path + [put], new[1].replace("\n", "\n" + ind))
    for i in sorted(drop, reverse=True):
        text = conffile.op_delete(text, path + [i])
    return text


def request(db: DB, d: dict) -> dict:
    """Turns an action into a request for core.publish."""
    act, name, view = d.get("action"), str(d.get("name") or "").strip(), str(d.get("view") or "")
    texts = {f["path"]: t for f, t, _ in confs(db)}
    old = dict(texts)
    over = overview(db)
    if act == "create":
        stmt = statement(d)
        if any(low(k["name"]) == low(name) for k in over["keys"]):
            raise KeyError_("a key with this name already exists")
    else:
        f, path, st, _ = located(db, name, view)
        name = st.arg(1)
        if act == "replace":
            texts[f["path"]] = conffile.op_set(texts[f["path"]], path, statement({**d, "name": name}))
        elif act == "delete":
            k = next(k for k in over["keys"] if low(k["name"]) == low(name) and k["view"] == view)
            if k["other"]:
                raise KeyError_("the key is also used elsewhere: " + ", ".join(sorted({f"{x['kind']} {x['label']}".strip() for x in k["other"]})))
            texts[f["path"]] = conffile.op_delete(texts[f["path"]], path)
        elif act not in ("grant", "revoke"):
            raise KeyError_("unknown action")
    want = {}
    if act in ("create", "grant"):
        want = {int(g["zone_id"]): g["scope"] for g in d.get("grants") or []}
        if act == "grant" and not want:
            raise KeyError_("choose a zone")
    elif act == "revoke":
        want = {int(d["zone_id"]): None}
    elif act == "delete":
        want = {x["zone_id"]: None for x in k["zones"]}
    for zid, s in want.items():
        z = next((z for z in over["zones"] if z["id"] == zid), None)
        if not z:
            raise KeyError_("only a primary zone can take updates")
        row = db.one("SELECT c.path FROM zones z JOIN files c ON c.id=z.conf_file_id WHERE z.id=%s", zid)
        t = texts[row["path"]]
        p = next(x["path"] for x in conffile.zones(t) if low(x["name"]) == low(z["name"]) and x["view"] == z["view"])
        texts[row["path"]] = edit_zone(t, p, z["name"], name, s)
    if act == "create":
        texts[cfg.named_conf] = conffile.op_add(texts[cfg.named_conf], [], stmt)
    files = db.files()
    return {"conf": {p: {"text": t, "sha": files[p]["sha"]} for p, t in texts.items() if t != old[p]}}


def attempt(key: dict, zone: str) -> dict:
    """Sends BIND a signed update without any change in it."""
    try:
        m = dns.update.UpdateMessage(dotted(zone), keyring=dns.tsigkeyring.from_text({key["name"]: key["secret"]}), keyalgorithm=key["alg"])
        r = dns.query.tcp(m, cfg.query_server, timeout=5)
    except dns.tsig.PeerError as e:
        return {"ok": False, "code": type(e).__name__}
    except (dns.exception.DNSException, OSError, ValueError) as e:
        return {"ok": False, "code": "", "error": str(e) or type(e).__name__}
    c = dns.rcode.to_text(r.rcode())
    return {"ok": c == "NOERROR", "code": c}
