"""Lossless zone (master) file model.

A file is split into items whose `raw` strings concatenate back to the exact original text.
Editing one record rewrites only the tokens of that record, so comments, blank lines and tab
alignment written by hand always survive.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field, asdict
from datetime import date

CLASSES = {"IN", "CH", "HS", "CS"}
TTL_RE = re.compile(r"^(?:\d+[smhdwSMHDW]?)+$")
TYPE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9-]*$")


class ZoneError(ValueError):
    pass


@dataclass
class Tok:
    s: int
    e: int
    text: str            # exactly as written, including quotes


@dataclass
class Item:
    raw: str
    kind: str = "blank"  # record | comment | blank | directive | invalid
    name: str = ""       # owner as written ("" when inherited from the previous record)
    fqdn: str = ""       # absolute lowercase owner with trailing dot
    origin: str = ""
    ttl: str = ""
    klass: str = ""
    rtype: str = ""
    rdata: str = ""
    comment: str = ""
    id: int | None = None
    toks: list = field(default_factory=list, repr=False)
    idx: dict = field(default_factory=dict, repr=False)

    @property
    def inherits(self) -> bool:
        return self.kind == "record" and "name" not in self.idx

    def value(self, zone: str) -> str:
        """The value as it reads in the whole zone."""
        return self.rdata if self.origin in ("", zone) else qualify(self.rtype, self.rdata, self.origin)

    def public(self, zone: str = "") -> dict:
        d = asdict(self)
        if zone and self.kind == "record":
            d["rdata"] = self.value(zone)
        d.pop("toks"), d.pop("idx")
        d["inherits"] = self.inherits
        d["multiline"] = self.raw.rstrip("\r\n").count("\n") > 0
        return d


# ------------------------------------------------------------------ scanning

def split_logical(text: str) -> list[str]:
    """Splits text into logical lines (parentheses may span several physical lines)."""
    out, start, i, n = [], 0, 0, len(text)
    depth, quote = 0, False
    while i < n:
        c = text[i]
        if c == "\\":
            i += 2
            continue
        if quote:
            if c == '"' or c == "\n":
                quote = False
                if c == "\n":
                    continue
        elif c == '"':
            quote = True
        elif c == ";":
            j = text.find("\n", i)
            i = n if j < 0 else j
            continue
        elif c == "(":
            depth += 1
        elif c == ")":
            depth = max(0, depth - 1)
        elif c == "\n" and depth == 0:
            out.append(text[start:i + 1])
            start = i + 1
        i += 1
    if start < n:
        out.append(text[start:])
    return out


def tokenize(raw: str) -> tuple[list[Tok], list[tuple[int, int]]]:
    """Returns (tokens, comments); parentheses are skipped, comments are spans without newline."""
    toks, coms, i, n = [], [], 0, len(raw)
    while i < n:
        c = raw[i]
        if c in " \t\r\n()":
            i += 1
        elif c == ";":
            j = raw.find("\n", i)
            j = n if j < 0 else j
            coms.append((i, j - 1 if j > i and raw[j - 1] == "\r" else j))
            i = j
        else:
            s, quote = i, False
            while i < n:
                c = raw[i]
                if c == "\\" and i + 1 < n:
                    i += 2
                    continue
                if quote:
                    if c == "\n":
                        break
                    if c == '"':
                        quote = False
                        # `alpn="h2"` continues a token, `"a""b"` starts a new one
                        if raw[s] == '"':
                            i += 1
                            break
                elif c == '"':
                    if i > s and raw[i - 1] != "=":
                        break
                    quote = True
                elif c in " \t\r\n();":
                    break
                i += 1
            toks.append(Tok(s, min(i, n), raw[s:min(i, n)]))
    return toks, coms


def absolute(name: str, origin: str) -> str:
    if name == "@" or name == "":
        r = origin
    elif name.endswith(".") and not name.endswith("\\."):
        r = name
    else:
        r = name + "." + origin if origin != "." else name + "."
    return r.lower()


def dotted(zone: str) -> str:
    return zone.lower() if zone.endswith(".") else zone.lower() + "."


TARGETS = {"CNAME": (0,), "DNAME": (0,), "NS": (0,), "PTR": (0,), "MX": (1,), "AFSDB": (1,), "KX": (1,), "RT": (1,), "HTTPS": (1,), "SVCB": (1,), "SRV": (3,),
           "NAPTR": (5,), "RP": (0, 1), "SOA": (0, 1)}


def qualify(rtype: str, rdata: str, origin: str) -> str:
    """Writes the names inside a value in full. A short name depends on the $ORIGIN above it, BIND uses many of them in the files it writes."""
    p = rdata.split()
    for i in TARGETS.get(rtype, ()):
        if i < len(p) and not p[i].endswith("."):
            p[i] = origin if p[i] == "@" else p[i] + ("." if origin == "." else "." + origin)
        elif i >= len(p):
            return rdata
    return " ".join(p) if rtype in TARGETS else rdata


def _is_ttl(tok: str) -> bool:
    return bool(TTL_RE.match(tok))


def trailing_comment(raw: str, toks: list[Tok], coms: list[tuple[int, int]]) -> bool:
    """True when the last comment follows the whole record, not just a value inside parentheses."""
    return bool(coms) and coms[-1][0] >= toks[-1].e and ")" not in raw[coms[-1][1]:]


def parse_item(raw: str, origin: str, last: str) -> Item:
    it = Item(raw=raw, origin=origin)
    toks, coms = tokenize(raw)
    it.toks = toks
    if not toks:
        it.kind = "comment" if coms else "blank"
        if coms:
            it.comment = raw[coms[0][0] + 1:coms[0][1]].strip()
        return it
    if raw[0] == "$":
        it.kind, it.name, it.rdata = "directive", toks[0].text.upper(), " ".join(t.text for t in toks[1:])
        return it
    i = 0
    if raw[0] not in " \t(":
        it.idx["name"] = 0
        it.name = toks[0].text
        i = 1
    while i < len(toks):
        t = toks[i].text
        if "klass" not in it.idx and t.upper() in CLASSES:
            it.idx["klass"] = i
            it.klass = t
        elif "ttl" not in it.idx and _is_ttl(t):
            it.idx["ttl"] = i
            it.ttl = t
        else:
            break
        i += 1
    if i >= len(toks) or not TYPE_RE.match(toks[i].text):
        it.kind = "invalid"
        return it
    it.kind = "record"
    it.idx["type"] = i
    it.rtype = toks[i].text.upper()
    it.rdata = " ".join(t.text for t in toks[i + 1:])
    it.fqdn = absolute(it.name, origin) if "name" in it.idx else last
    if trailing_comment(raw, toks, coms):
        it.comment = raw[coms[-1][0] + 1:coms[-1][1]].strip()
    return it


class Zone:
    def __init__(self, text: str, zone: str):
        self.zone = dotted(zone)
        self.items: list[Item] = []
        origin, last = self.zone, self.zone
        for raw in split_logical(text):
            it = parse_item(raw, origin, last)
            self.items.append(it)
            if it.kind == "record":
                last = it.fqdn
            elif it.kind == "directive" and it.name == "$ORIGIN" and it.rdata:
                origin = absolute(it.rdata.split()[0], origin)

    def text(self) -> str:
        return "".join(i.raw for i in self.items)

    def records(self) -> list[Item]:
        return [i for i in self.items if i.kind == "record"]

    @property
    def soa(self) -> Item | None:
        return next((i for i in self.items if i.kind == "record" and i.rtype == "SOA"), None)

    @property
    def serial(self) -> str:
        s = self.soa
        p = s.rdata.split() if s else []
        return p[2] if len(p) > 2 else ""

    def _reparse(self) -> None:
        """Refreshes derived fields after `raw` strings changed, keeping ids."""
        ids = [i.id for i in self.items]
        new = Zone.__new__(Zone)
        new.zone, new.items = self.zone, []
        origin = last = self.zone
        for k, old in enumerate(self.items):
            it = parse_item(old.raw, origin, last)
            it.id = ids[k]
            new.items.append(it)
            if it.kind == "record":
                last = it.fqdn
            elif it.kind == "directive" and it.name == "$ORIGIN" and it.rdata:
                origin = absolute(it.rdata.split()[0], origin)
        self.items = new.items

    # -------------------------------------------------------------- editing

    def bump_serial(self, today: date | None = None) -> str:
        soa = self.soa
        if not soa:
            raise ZoneError("zone has no SOA record")
        old = self.serial
        if not old.isdigit():
            raise ZoneError(f"serial {old!r} is not a number")
        new = next_serial(old, today)
        t = soa.toks[soa.idx["type"] + 3]
        soa.raw = soa.raw[:t.s] + new + soa.raw[t.e:]
        self._reparse()
        return new

    def _by_id(self, item_id: int) -> int:
        for k, i in enumerate(self.items):
            if i.id == item_id:
                return k
        raise ZoneError(f"record #{item_id} no longer exists")

    def apply(self, ops: list[dict]) -> None:
        """Applies add/update/delete operations addressed by item id."""
        want: dict[int, str] = {i.id: i.fqdn for i in self.items if i.kind == "record" and i.id is not None}
        temp = -1
        for op in ops:
            act = op.get("op")
            if act == "add":
                it = self._insert(op)
                if it.id is None:
                    it.id, temp = temp, temp - 1
                want[it.id] = it.fqdn
            elif act == "update":
                k = self._by_id(op["id"])
                it = self.items[k]
                if it.kind == "record" and "raw" not in op:
                    it.raw = self._rewrite(it, op)
                else:
                    raw = str(op.get("raw", it.raw))
                    if len(split_logical(raw if raw.endswith("\n") else raw + "\n")) != 1:
                        raise ZoneError("the edited line must stay a single entry")
                    it.raw = raw if raw.endswith("\n") or not it.raw.endswith("\n") else raw + "\n"
                new = parse_item(it.raw, it.origin, it.fqdn)
                want[it.id] = new.fqdn
                self._fix_owners(want)
            elif act == "delete":
                k = self._by_id(op["id"])
                if self.items[k].rtype == "SOA":
                    raise ZoneError("the SOA record cannot be deleted")
                want.pop(op["id"], None)
                del self.items[k]
                self._fix_owners(want)
            else:
                raise ZoneError(f"unknown operation {act!r}")
            self._reparse()
        for i in self.items:
            if i.id is not None and i.id < 0:
                i.id = None

    def _fix_owners(self, want: dict[int, str]) -> None:
        """Lines that inherited their owner from a removed/renamed line get it written out."""
        self._reparse()
        for k in range(len(self.items)):
            it = self.items[k]
            if it.kind == "record" and it.inherits and it.id in want and it.fqdn != want[it.id]:
                it.raw = self._set_owner(it, self._relative(want[it.id], it.origin))
                self._reparse()

    def _relative(self, fqdn: str, origin: str) -> str:
        if fqdn == origin:
            return "@"
        if fqdn.endswith("." + origin):
            return fqdn[: -len(origin) - 1]
        return fqdn

    @staticmethod
    def _set_owner(it: Item, name: str) -> str:
        if "name" in it.idx:
            t = it.toks[0]
            return replace_aligned(it.raw, t.s, t.e, name)
        first = it.toks[0]
        return replace_aligned(it.raw, 0, 0, name, first.s)

    def _rewrite(self, it: Item, op: dict) -> str:
        raw, cur = it.raw, it

        def again(r: str) -> Item:
            return parse_item(r, it.origin, it.fqdn)

        name = op.get("name")
        if name is not None and absolute(clean_name(name), self.zone) != it.fqdn:
            raw = self._set_owner(cur, self._owner_for(clean_name(name), it.origin))
            cur = again(raw)
        elif name is not None and not it.inherits and name != it.name and it.origin == self.zone:
            raw = self._set_owner(cur, clean_name(name))   # only letter case / notation changed
            cur = again(raw)
        rtype = clean_type(op.get("rtype", it.rtype))
        if rtype != it.rtype:
            t = cur.toks[cur.idx["type"]]
            raw = replace_aligned(raw, t.s, t.e, rtype)
            cur = again(raw)
        rdata = clean_rdata(op.get("rdata", it.rdata))
        if it.origin != self.zone:
            rdata = it.rdata if rdata in (it.rdata, it.value(self.zone)) else qualify(rtype, rdata, self.zone)
        if rdata != it.rdata:
            k = cur.idx["type"] + 1
            old, new = cur.toks[k:], tokenize(rdata)[0]
            if old and len(old) == len(new) and "\n" in raw.rstrip("\r\n"):
                for a, b in reversed(list(zip(old, new))):    # keep layout and inner comments
                    raw = raw[:a.s] + b.text + raw[a.e:]
            elif old:
                end = old[-1].e
                paren = raw.rfind(")", end)
                semi = raw.find(";", end)
                if paren >= 0 and (semi < 0 or paren < semi or "\n" in raw[end:paren]):
                    end = paren + 1
                start = old[0].s
                op_paren = raw.rfind("(", cur.toks[k - 1].e, start)
                raw = raw[: op_paren if op_paren >= 0 else start] + rdata + raw[end:]
            else:
                e = cur.toks[-1].e
                raw = raw[:e] + "\t" + rdata + raw[e:]
            cur = again(raw)
        ttl = clean_ttl(op.get("ttl", it.ttl))
        if ttl != it.ttl:
            if "ttl" in cur.idx:
                t = cur.toks[cur.idx["ttl"]]
                if ttl:
                    raw = replace_aligned(raw, t.s, t.e, ttl)
                else:
                    e = t.e
                    while e < len(raw) and raw[e] in " \t":
                        e += 1
                    raw = raw[:t.s] + raw[e:]
            else:
                at = cur.toks[cur.idx.get("klass", cur.idx["type"])].s
                raw = raw[:at] + ttl + "\t" + raw[at:]
            cur = again(raw)
        com = op.get("comment")
        if com is not None and clean_comment(com) != it.comment:
            com = clean_comment(com)
            coms = tokenize(raw)[1]
            nl = "\r\n" if raw.endswith("\r\n") else "\n" if raw.endswith("\n") else ""
            if trailing_comment(raw, cur.toks, coms):
                s, e = coms[-1]
                raw = raw[:s] + ("; " + com if com else "") + raw[e:]
                if not com:
                    raw = raw.rstrip(" \t\r\n") + nl
            elif com:
                raw = raw[: len(raw) - len(nl)].rstrip(" \t") + " ; " + com + nl
        return raw

    def _owner_for(self, name: str, origin: str) -> str:
        """Writes `name` (relative to the zone) the way this file writes owners."""
        fq = absolute(name, self.zone)
        recs = [i for i in self.records() if not i.inherits and i.rtype not in ("SOA", "NS")]
        abs_style = recs and sum(i.name.endswith(".") for i in recs) * 2 > len(recs)
        if abs_style:
            return fq
        if origin == self.zone:
            return name
        return self._relative(fq, origin) if fq.endswith("." + origin) or fq == origin else fq

    def _columns(self) -> dict:
        """Most common visual columns of class/type/rdata among single line records."""
        votes: dict[str, dict[int, int]] = {"klass": {}, "type": {}, "rdata": {}}
        tabs = 0
        n = 0
        for it in self.records():
            if it.rtype == "SOA" or "\n" in it.raw.rstrip("\r\n"):
                continue
            n += 1
            tabs += "\t" in it.raw
            for key in ("klass", "type"):
                if key in it.idx:
                    c = vcol(it.raw, it.toks[it.idx[key]].s)
                    votes[key][c] = votes[key].get(c, 0) + 1
            k = it.idx["type"] + 1
            if k < len(it.toks):
                c = vcol(it.raw, it.toks[k].s)
                votes["rdata"][c] = votes["rdata"].get(c, 0) + 1
        best = {k: max(v, key=v.get) if v else None for k, v in votes.items()}
        klass = sum(votes["klass"].values()) * 2 >= n if n else True
        return {"klass": best["klass"] or 32, "type": best["type"] or 40, "rdata": best["rdata"] or 48,
                "use_class": klass, "tabs": tabs * 2 >= n if n else True}

    def format_record(self, name: str, ttl: str, rtype: str, rdata: str, comment: str = "") -> str:
        c = self._columns()
        line = name
        if c["use_class"]:
            if ttl:
                line = pad(line, max(8, c["klass"] - 8), c["tabs"]) + ttl
            line = pad(line, c["klass"], c["tabs"]) + "IN"
        elif ttl:
            line = pad(line, max(8, c["type"] - 8), c["tabs"]) + ttl
        line = pad(line, c["type"], c["tabs"]) + rtype
        line = pad(line, c["rdata"], c["tabs"]) + rdata
        if comment:
            line += " ; " + comment
        return line + "\n"

    def _insert(self, op: dict) -> Item:
        if "raw" in op:                                   # comment / blank line / directive
            raw = str(op["raw"]).rstrip("\r\n") + "\n"
            if len(split_logical(raw)) != 1:
                raise ZoneError("insert one line at a time")
        name = rtype = rdata = None
        if "raw" not in op:
            name, rtype = clean_name(op.get("name", "@")), clean_type(op.get("rtype", ""))
            rdata = clean_rdata(op.get("rdata", ""))
        after = op.get("after")
        if after is not None:
            k = self._by_id(after) + 1 if after else 0
        else:
            k = self._place(absolute(name, self.zone), rtype, rdata) if name else len(self.items)
        while k < len(self.items) and self.items[k].inherits:
            k += 1                                        # do not split a group sharing one owner
        origin = self.zone
        for i in self.items[:k]:
            if i.kind == "directive" and i.name == "$ORIGIN" and i.rdata:
                origin = absolute(i.rdata.split()[0], origin)
        if name is not None:
            if origin != self.zone:
                rdata = qualify(rtype, rdata, self.zone)
            raw = self.format_record(self._owner_for(name, origin), clean_ttl(op.get("ttl", "")), rtype, rdata,
                                     clean_comment(op.get("comment", "")))
        if k and not self.items[k - 1].raw.endswith("\n"):
            self.items[k - 1].raw += "\n"
        it = parse_item(raw, origin, self.zone)
        if name is not None and it.kind != "record":
            raise ZoneError("this does not form a valid record")
        self.items.insert(k, it)
        return it

    def _place(self, fqdn: str, rtype: str, rdata: str) -> int:
        """Finds where a person would put the record: next to its owner or its numeric neighbour."""
        same = [k for k, i in enumerate(self.items) if i.kind == "record" and i.fqdn == fqdn and i.rtype != "SOA"]
        if same:
            return same[-1] + 1
        key = _numeric(fqdn, rtype, rdata)
        if key:
            best, bk = None, None
            first = None
            for k, i in enumerate(self.items):
                if i.kind != "record":
                    continue
                n = _numeric(i.fqdn, i.rtype, i.rdata)
                if not n or n[0] != key[0]:
                    continue
                first = k if first is None else first
                if n[1] <= key[1] and (best is None or n[1] >= best):
                    best, bk = n[1], k
            if bk is not None:
                own = self.items[bk].fqdn                 # skip AAAA etc. of the same host
                while bk + 1 < len(self.items) and self.items[bk + 1].kind == "record" and self.items[bk + 1].fqdn == own:
                    bk += 1
                return bk + 1
            if first is not None:
                return first
        k = len(self.items)
        while k and self.items[k - 1].kind == "blank":
            k -= 1
        return k


def _numeric(fqdn: str, rtype: str, rdata: str):
    try:
        if rtype == "PTR":
            lab = fqdn.split(".")
            if fqdn.endswith("in-addr.arpa."):
                return ("p", ".".join(lab[1:])), int(lab[0])
            if fqdn.endswith("ip6.arpa."):
                return ("p6", ".".join(lab[16:])), int("".join(reversed(lab[:16])), 16)
        if rtype == "A":
            a = int(ipaddress.IPv4Address(rdata.split()[0]))
            return ("a", a >> 8), a & 255
        if rtype == "AAAA":
            a = int(ipaddress.IPv6Address(rdata.split()[0]))
            return ("aaaa", a >> 64), a & (2 ** 64 - 1)
    except (ValueError, IndexError):
        pass
    return None


# ------------------------------------------------------------------ text helpers

def vcol(raw: str, pos: int) -> int:
    ls = raw.rfind("\n", 0, pos) + 1
    c = 0
    for ch in raw[ls:pos]:
        c = c + 8 - c % 8 if ch == "\t" else c + 1
    return c


def pad(line: str, col: int, tabs: bool = True) -> str:
    c = vcol(line, len(line))
    if c >= col:
        return line + ("\t" if tabs else " ")
    if tabs and col % 8 == 0:
        while c < col:
            line += "\t"
            c = c + 8 - c % 8
        return line
    return line + " " * (col - c)


def replace_aligned(raw: str, s: int, e: int, new: str, nxt: int | None = None) -> str:
    """Replaces raw[s:e] and re-pads the following whitespace so the next column does not move."""
    j = e
    while j < len(raw) and raw[j] in " \t":
        j += 1
    if nxt is not None:
        j = nxt
    gap = raw[e:j]
    if not gap or j >= len(raw) or raw[j] in "\r\n":
        return raw[:s] + new + raw[e:]
    col = vcol(raw, j)
    return pad(raw[:s] + new, col, "\t" in gap or col % 8 == 0 and len(gap) > 1 and " " not in gap) + raw[j:]


def next_serial(old: str, today: date | None = None) -> str:
    """Same rule as the original /var/named/update: YYYYMMDDnn, otherwise +1."""
    d = (today or date.today()).strftime("%Y%m%d")
    if len(old) <= 10 and int(old[:8] or 0) < int(d) and int(old) < int(d + "01"):
        return d + "01"
    return str((int(old) + 1) % 2 ** 32 or 1)


def clean_name(n: str) -> str:
    n = str(n).strip() or "@"
    if re.search(r'[\s;()"]', re.sub(r"\\.", "", n)) or n.startswith("$"):
        raise ZoneError(f"invalid record name {n!r}")
    if len(n) > 254:
        raise ZoneError("record name is too long")
    return n


def clean_type(t: str) -> str:
    t = str(t).strip().upper()
    if not TYPE_RE.match(t) or t in CLASSES:
        raise ZoneError(f"invalid record type {t!r}")
    return t


def clean_ttl(t: str) -> str:
    t = str(t or "").strip()
    if t and not TTL_RE.match(t):
        raise ZoneError(f"invalid TTL {t!r}")
    return t


def clean_comment(c: str) -> str:
    return re.sub(r"[\r\n]+", " ", str(c or "")).strip()


def clean_rdata(r: str) -> str:
    r = str(r or "").strip()
    toks, coms = tokenize(r)
    if not toks:
        raise ZoneError("record value is empty")
    if coms:
        raise ZoneError('a semicolon must be inside quotes ("...")')
    for t in toks:
        if len(re.findall(r'(?<!\\)"', t.text)) % 2:
            raise ZoneError("unbalanced quotes")
    return " ".join(t.text for t in toks)
