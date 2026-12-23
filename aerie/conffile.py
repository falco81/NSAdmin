"""Lossless named.conf model: a statement tree with exact source spans."""
from __future__ import annotations

import re
from dataclasses import dataclass, field


class ConfError(ValueError):
    pass


@dataclass
class Stmt:
    s: int                       # first token
    e: int                       # just after ';'
    words: list = field(default_factory=list)      # tokens before the first block
    tail: list = field(default_factory=list)       # tokens after the last block
    kids: list | None = None     # statements of the (last) block
    bs: int = -1                 # position just after '{'
    be: int = -1                 # position of '}'
    blocks: int = 0

    @property
    def key(self) -> str:
        return unq(self.words[0]) if self.words else ""

    def arg(self, i: int = 1) -> str:
        return unq(self.words[i]) if len(self.words) > i else ""


def unq(s: str) -> str:
    return re.sub(r"\\(.)", r"\1", s[1:-1]) if len(s) > 1 and s[0] == '"' else s


def lex(text: str):
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if c.isspace():
            i += 1
        elif c == "#" or text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j < 0 else j
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            if j < 0:
                raise ConfError("unterminated comment")
            i = j + 2
        elif c in "{};":
            yield c, i, i + 1
            i += 1
        elif c == '"':
            j = i + 1
            while j < n and text[j] != '"':
                j += 2 if text[j] == "\\" else 1
            if j >= n:
                raise ConfError("unterminated string")
            yield text[i:j + 1], i, j + 1
            i = j + 1
        else:
            j = i
            while j < n and not text[j].isspace() and text[j] not in '{};"#' and not text.startswith(("//", "/*"), j):
                j += 1
            yield text[i:j], i, j
            i = j


def parse(text: str) -> list[Stmt]:
    toks = list(lex(text))
    pos = 0

    def block(top: bool) -> tuple[list[Stmt], int]:
        nonlocal pos
        out: list[Stmt] = []
        cur: Stmt | None = None
        while pos < len(toks):
            t, s, e = toks[pos]
            pos += 1
            if t == ";":
                if cur:
                    cur.e = e
                    out.append(cur)
                    cur = None
                continue
            if t == "}":
                if top or cur:
                    line = text.count("\n", 0, s) + 1
                    raise ConfError(f"line {line}: unexpected '}}'")
                return out, s
            if cur is None:
                cur = Stmt(s, e)
            if t == "{":
                cur.bs = e
                cur.blocks += 1
                cur.kids, cur.be = block(False)
            elif cur.kids is None:
                cur.words.append(t)
            else:
                cur.tail.append(t)
        if not top:
            raise ConfError("missing '}' at the end of the file")
        if cur:
            raise ConfError(f"line {text.count(chr(10), 0, cur.s) + 1}: missing ';'")
        return out, len(text)

    return block(True)[0]


def chunks(text: str) -> list[tuple[str, Stmt | None]]:
    """Top level statements with the trivia in front of them; joined they equal the file."""
    out, at = [], 0
    for st in parse(text):
        e = st.e
        m = re.match(r"[ \t]*(?:(?://|#)[^\n]*)?\r?\n", text[e:])
        if m:
            e += m.end()
        out.append((text[at:e], st))
        at = e
    if at < len(text):
        out.append((text[at:], None))
    return out


def tree(text: str, stmts: list[Stmt] | None = None) -> list[dict]:
    res = []
    for st in parse(text) if stmts is None else stmts:
        d = {"key": st.key, "words": [unq(w) for w in st.words], "text": text[st.s:st.e].rstrip(";").rstrip(),
             "line": text.count("\n", 0, st.s) + 1}
        if st.kids is not None:
            d["kids"] = tree(text, st.kids)
            if st.tail:
                d["tail"] = [unq(w) for w in st.tail]
        res.append(d)
    return res


def find(stmts: list[Stmt], path: list[int]) -> Stmt:
    cur = None
    for p in path:
        if stmts is None or not 0 <= p < len(stmts):
            raise ConfError("the statement no longer exists")
        cur = stmts[p]
        stmts = cur.kids
    if cur is None:
        raise ConfError("empty path")
    return cur


def check_fragment(frag: str) -> str:
    """The text must be exactly one complete statement (with or without the final ';')."""
    frag = frag.strip()
    if not frag:
        raise ConfError("the statement is empty")
    try:
        st = parse(frag)
        if st and not frag.endswith(";"):
            st = parse(frag + ";")
    except ConfError:
        frag2 = frag + ";"
        st = parse(frag2)
        frag = frag2
    if len(st) != 1:
        raise ConfError("enter exactly one statement")
    return text_end(frag, st[0])


def text_end(frag: str, st: Stmt) -> str:
    return frag if frag[st.e - 1:st.e] == ";" else frag + ";"


def indent_of(text: str, pos: int) -> str:
    ls = text.rfind("\n", 0, pos) + 1
    return re.match(r"[ \t]*", text[ls:pos])[0]


def op_set(text: str, path: list[int], frag: str) -> str:
    st = find(parse(text), path)
    return text[:st.s] + check_fragment(frag) + text[st.e:]


def op_delete(text: str, path: list[int]) -> str:
    st = find(parse(text), path)
    s, e = st.s, st.e
    ls = text.rfind("\n", 0, s) + 1
    m = re.match(r"[ \t]*\r?\n?", text[e:])
    if not text[ls:s].strip() and (m.end() and text[e + m.end() - 1:e + m.end()] == "\n" or e + m.end() == len(text)):
        s, e = ls, e + m.end()
        # a removed top level block should not leave two blank lines behind
        if len(path) == 1 and re.search(r"\n[ \t]*\n$", text[:s]) and re.match(r"[ \t]*\r?\n", text[e:]):
            e += re.match(r"[ \t]*\r?\n", text[e:]).end()
    return text[:s] + text[e:]


def op_add(text: str, parent: list[int], frag: str, after: int | None = None) -> str:
    frag = check_fragment(frag)
    top = parse(text)
    if not parent:
        if after is None:
            key = parse(frag)[0].key
            same = [k for k, s in enumerate(top) if s.key == key]
            if same:
                after = same[-1]
            elif top:
                order = ["acl", "key", "tls", "http", "dnssec-policy", "options"]
                if key in order:
                    after = -1
                else:
                    z = [k for k, s in enumerate(top) if s.key not in ("include", "zone")]
                    after = z[-1] if z else len(top) - 1
        if after is None:
            return text + ("" if not text or text.endswith("\n") else "\n") + frag + "\n"
        if after < 0:
            ls = text.rfind("\n", 0, top[0].s) + 1
            return text[:ls] + frag + "\n\n" + text[ls:]
        e = top[after].e
        nl = text.find("\n", e)
        e = len(text) if nl < 0 else nl + 1
        lead = "" if text[:e].endswith("\n") else "\n"
        return text[:e] + lead + "\n" + frag + "\n" + text[e:]
    p = find(top, parent)
    if p.kids is None:
        raise ConfError("this statement cannot contain others")
    body = text[p.bs:p.be]
    if "\n" not in body:                                 # one-line block  { a; b; }
        if p.kids:
            k = p.kids[-1 if after is None else after].e
            return text[:k] + " " + frag + text[k:]
        return text[:p.bs] + " " + frag + " " + text[p.be:]
    if p.kids:
        k = p.kids[-1 if after is None else after]
        ind = indent_of(text, k.s)
        nl = text.find("\n", k.e)
        at = nl + 1 if 0 <= nl < p.be else k.e
        lead = "" if at == nl + 1 else "\n"
    else:
        ind = indent_of(text, p.s) + "\t"
        at, lead = text.rfind("\n", 0, p.be) + 1, ""
    return text[:at] + lead + ind + frag.replace("\n", "\n" + ind) + "\n" + text[at:]


def apply(text: str, ops: list[dict]) -> str:
    for op in ops:
        a = op.get("op")
        if a == "set":
            text = op_set(text, op["path"], op["text"])
        elif a == "delete":
            text = op_delete(text, op["path"])
        elif a == "add":
            text = op_add(text, op.get("parent", []), op["text"], op.get("after"))
        else:
            raise ConfError(f"unknown operation {a!r}")
        parse(text)
    return text


def zones(text: str) -> list[dict]:
    """All zone statements, also inside views, with paths for editing."""
    out = []

    def walk(stmts, path, view):
        for k, s in enumerate(stmts):
            if s.key == "zone" and s.kids is not None:
                opts = {}
                for c in s.kids:
                    opts.setdefault(c.key, text[c.s:c.e].rstrip(";").rstrip()[len(c.words[0]):].strip())
                t = unq(opts.get("type", "")) or ("forward" if "in-view" not in opts else "in-view")
                out.append({"name": s.arg(1), "klass": (s.arg(2) or "IN").upper(), "view": view,
                            "type": {"primary": "master", "secondary": "slave"}.get(t, t),
                            "file": unq(opts.get("file", "")), "options": opts, "path": path + [k]})
            elif s.key == "view" and s.kids is not None:
                walk(s.kids, path + [k], s.arg(1))
    walk(parse(text), [], "")
    return out


def includes(text: str) -> list[str]:
    out = []

    def walk(stmts):
        for s in stmts:
            if s.key == "include" and len(s.words) > 1:
                out.append(s.arg(1))
            elif s.kids:
                walk(s.kids)
    walk(parse(text))
    return out


def option(text: str, name: str) -> str:
    for s in parse(text):
        if s.key == "options" and s.kids:
            for c in s.kids:
                if c.key == name:
                    return c.arg(1)
    return ""


def has_dynamic(opts: dict) -> bool:
    """True when named itself writes to the zone file (updates must be frozen while editing)."""
    au = re.sub(r"[{};\s]", "", opts.get("allow-update", ""))
    return bool(opts.get("update-policy")) or bool(au and au != "none")
