"""Client of the Webglobe API (domena.cz) and the translation of its records to the form used in zone files.

Only single records are ever written. The calls that replace or reset a whole zone are deliberately not here."""
from __future__ import annotations

import http.client
import ipaddress
import json
import re
import time
import urllib.error
import urllib.request
from urllib.parse import urlsplit

from .zonefile import ZoneError, absolute, clean_rdata, dotted, tokenize

URL = "https://api.webglobe.com"
TYPES = ("A", "AAAA", "CNAME", "MX", "NS", "TXT", "SRV", "CAA", "TLSA")
MAX = 16 * 2 ** 20


class CloudError(ValueError):
    """`sure` is False when it is not known whether Webglobe carried the request out."""
    def __init__(self, text: str, code: int = 0, sure: bool = True):
        super().__init__(text)
        self.code, self.sure = code, sure


class AuthError(CloudError):
    pass


LOGIN = {24: "the account asks for a one-time code, use an API token instead of the password",
         1034: "the account asks for a code from a text message, use an API token instead of the password",
         1382: "the account asks for a code from an e-mail, use an API token instead of the password"}


def clean_url(u: str) -> str:
    u = str(u or "").strip().rstrip("/") or URL
    try:
        p = urlsplit(u)
        local = p.hostname in ("127.0.0.1", "localhost", "::1")
        ok = (p.scheme == "https" or p.scheme == "http" and local) and p.hostname and not p.username and not p.query and not p.fragment and (p.port or 1)
    except ValueError:
        ok = False
    if not ok or len(u) > 200:
        raise CloudError("the address of the API must start with https://")
    return u


class _Stay(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a):                              # the token must not travel to another server
        return None


class Client:
    def __init__(self, url: str, login: str, method: str, secret: str, timeout: int = 25):
        self.url, self.login, self.method, self.secret, self.timeout = clean_url(url), login, method, secret, timeout
        self.token, self.until = "", 0.0
        self.open = urllib.request.build_opener(_Stay).open

    def _send(self, method: str, path: str, body=None, auth: bool = True) -> dict:
        h = {"Accept": "application/json", "User-Agent": "aerie"}
        if body is not None:
            h["Content-Type"] = "application/json"
        if auth:
            h["Authorization"] = "Bearer " + self.token
        req = urllib.request.Request(self.url + path, None if body is None else json.dumps(body).encode(), h, method=method)
        try:
            with self.open(req, timeout=self.timeout) as r:
                code, raw = r.status, r.read(MAX + 1)
        except urllib.error.HTTPError as e:
            code, raw = e.code, e.read(MAX)
        except (OSError, http.client.HTTPException) as e:
            why = getattr(e, "reason", e)
            raise CloudError(f"Webglobe cannot be reached: {why}", sure=method == "GET") from None
        try:
            d = json.loads(raw[:MAX])
        except ValueError:
            d = None
        if not isinstance(d, dict):
            if code in (401, 403):
                raise AuthError("Webglobe refused the sign-in", code)
            raise CloudError(f"Webglobe sent an answer that cannot be read: HTTP {code}", code, sure=method == "GET" or 400 <= code < 500)
        if code >= 400 or d.get("success") is False:
            e = d.get("error") if isinstance(d.get("error"), dict) else {}
            msg, num = " ".join(str(e.get("message") or d.get("message") or f"HTTP {code}").split())[:300], e.get("code")
            num = int(num) if str(num or "").isdigit() else 0
            if code in (401, 403):
                raise AuthError(f"Webglobe refused the sign-in: {msg}", num)
            raise CloudError(f"Webglobe answered: {msg}", num, sure=code < 500)
        return d

    def sign_in(self) -> None:
        try:
            d = self._send("POST", "/auth/login", {"login": self.login, "token" if self.method == "token" else "password": self.secret}, False)
        except CloudError as e:
            if e.code in LOGIN:
                raise AuthError(LOGIN[e.code], e.code) from None
            if isinstance(e, AuthError) or str(e).startswith("Webglobe answered"):
                raise AuthError("Webglobe refused the sign-in: " + str(e).partition(": ")[2], e.code) from None
            raise
        t = d.get("data") if isinstance(d.get("data"), dict) else {}
        self.token = str(t.get("token") or "")
        if not re.fullmatch(r"[\x21-\x7e]+", self.token):
            raise AuthError("Webglobe refused the sign-in: no token")
        life = t.get("expires_in")
        self.until = time.monotonic() + max(60, (life if isinstance(life, (int, float)) else 3600) - 120)

    def call(self, method: str, path: str, body=None) -> dict:
        fresh = not self.token or time.monotonic() > self.until
        if fresh:
            self.sign_in()
        try:
            return self._send(method, path, body)
        except AuthError:
            if fresh:
                raise
            self.sign_in()                                       # the token expired, so the request was refused before it did anything
            return self._send(method, path, body)

    # ------------------------------------------------------------ calls
    def domains(self) -> list[dict]:
        d = self.call("GET", "/domains?full=true")
        l = d.get("all")
        if not isinstance(l, list):
            x = d.get("data")
            l = [{"domain_id": k, "domain": v} for k, v in x.items()] if isinstance(x, dict) else []
        out = {}
        for x in l:
            try:
                i, n = int(x["domain_id"]), ascii_name(x["domain"])
            except (KeyError, TypeError, ValueError):
                continue
            out[i] = {"id": i, "name": n, "service": str(x.get("service_description") or "")[:100]}
        return sorted(out.values(), key=lambda x: x["name"])

    def zone(self, domain: int) -> dict:
        """Everything needed about the DNS of one domain."""
        d = self.call("GET", f"/{int(domain)}/dns").get("data")
        if not isinstance(d, dict) or not isinstance(d.get("records"), list):
            raise CloudError("Webglobe has no DNS records for this domain")
        recs = []
        for r in d["records"]:
            try:
                recs.append({"id": int(r["id"]), "name": str(r.get("name") or ""), "type": str(r["type"]).upper(), "ttl": int(r.get("ttl") or 0), "aux": int(r.get("aux") or 0), "data": str(r.get("data") or "")})
            except (KeyError, TypeError, ValueError):
                raise CloudError("Webglobe sent a record that cannot be read") from None
        kinds = [str(x).upper() for x in d.get("enabled_rr_types") or [] if isinstance(x, str)]
        return {"records": recs, "types": [k for k in TYPES if k in kinds] or list(TYPES), "dnssec": d.get("dnssec") or None, "soa": d.get("soa") or None,
                "moving": bool(d.get("transfer_finished")), "bare": bare(recs, str(d.get("export") or ""))}

    def add(self, domain: int, r: dict) -> None:
        self.call("POST", f"/{int(domain)}/dns", body(r))

    def set(self, domain: int, rid: int, r: dict) -> None:
        self.call("PUT", f"/{int(domain)}/dns/{int(rid)}", body(r))

    def delete(self, domain: int, rid: int) -> None:
        self.call("DELETE", f"/{int(domain)}/dns/{int(rid)}")


def body(r: dict) -> dict:
    return {"name": r["name"] or "@", "type": r["type"], "data": r["data"], "aux": r["aux"]} | ({"ttl": r["ttl"]} if r["ttl"] else {})


def ascii_name(n: str) -> str:
    n = str(n).strip().rstrip(".").lower()
    try:
        n = n.encode("idna").decode() if not n.isascii() else n
    except UnicodeError:
        pass
    if not re.fullmatch(r"[a-z0-9_-]+(\.[a-z0-9_-]+)+", n):
        raise ValueError(n)
    return n


# ------------------------------------------------------------ their form <-> zone file

def bare(recs: list[dict], export: str) -> bool:
    """Whether a name without a final dot is absolute there. Normally it is relative to the domain, their own zone file tells."""
    names = [r["data"].split()[-1] for r in recs if r["type"] in ("CNAME", "MX", "NS", "SRV") and r["data"].split()]
    if any(n.endswith(".") for n in names):
        return False
    words = set(export.lower().split())
    return any(n.count(".") and n.lower() + "." in words for n in names)


def quote(s: str) -> str:
    """Text as strings of at most 255 bytes, without cutting a character."""
    parts, cur, n = [], "", 0
    for ch in s:
        k = len(ch.encode("utf-8", "replace"))
        if n + k > 255:
            parts.append(cur)
            cur, n = "", 0
        cur, n = cur + ch, n + k
    return " ".join('"' + re.sub(r'(["\\])', r"\\\1", p) + '"' for p in [*parts, cur])


def unquote(rdata: str) -> str:
    def one(t):
        t = t[1:-1] if len(t) > 1 and t[0] == '"' == t[-1] else t
        return re.sub(r"\\(\d{3}|.)", lambda m: chr(int(m[1])) if len(m[1]) == 3 and int(m[1]) < 256 else m[1], t)
    return "".join(one(t.text) for t in tokenize(rdata)[0])


def _host(n: str, zone: str) -> str:
    n = absolute(n, dotted(zone)).lower()
    if n != "." and (len(n) > 254 or not all(re.fullmatch(r"[a-z0-9_*]([a-z0-9_-]{0,61}[a-z0-9_])?", x) for x in n[:-1].split("."))):
        raise ZoneError(f"invalid host name {n}")
    return n


def _ints(l: list[str], *top: int) -> list[int]:
    if len(l) < len(top) or not all(x.isdigit() and int(x) <= m for x, m in zip(l, top)):
        raise ZoneError("the record value has a wrong form")
    return [int(x) for x in l[:len(top)]]


def canon(rtype: str, rdata: str, zone: str) -> str:
    """One spelling for values that mean the same. Refuses what does not belong to the type."""
    p = [t.text for t in tokenize(clean_rdata(rdata))[0]]
    need = {"A": 1, "AAAA": 1, "CNAME": 1, "NS": 1, "MX": 2, "SRV": 4, "CAA": 3}.get(rtype)
    if need and len(p) != need or rtype == "TLSA" and len(p) < 4:
        raise ZoneError("the record value has a wrong form")
    if rtype in ("A", "AAAA"):
        try:
            return str((ipaddress.IPv4Address if rtype == "A" else ipaddress.IPv6Address)(p[0]))
        except ValueError:
            raise ZoneError(f"invalid address {p[0]}") from None
    if rtype in ("CNAME", "NS"):
        return _host(p[0], zone)
    if rtype == "MX":
        return f"{_ints(p, 65535)[0]} {_host(p[1], zone)}"
    if rtype == "SRV":
        return " ".join(map(str, _ints(p, 65535, 65535, 65535))) + " " + _host(p[3], zone)
    if rtype == "TXT":
        return quote(unquote(" ".join(p)))
    if rtype == "CAA":
        return f"{_ints(p, 255)[0]} {p[1].lower()} {quote(unquote(p[2]))}"
    if rtype == "TLSA":
        h = "".join(p[3:]).lower()
        if not re.fullmatch(r"([0-9a-f]{2})+", h):
            raise ZoneError("the record value has a wrong form")
        return " ".join(map(str, _ints(p, 255, 255, 255))) + " " + h
    raise ZoneError("Webglobe does not support this record type here")


def decode(r: dict, zone: str, is_bare: bool) -> str:
    """Value of their record as it is written in a zone file."""
    data, k = r["data"].strip(), r["type"]
    if k == "TXT":
        if data[:1] == '"':
            try:
                return clean_rdata(data)
            except ZoneError:
                pass
        return quote(r["data"])
    if k in ("CNAME", "NS", "MX", "SRV"):
        p = data.split()
        if p and is_bare and "." in p[-1] and not p[-1].endswith("."):
            p[-1] += "."
        if k == "MX" and len(p) == 1 or k == "SRV" and len(p) == 3:
            p.insert(0, str(r["aux"]))
        return " ".join(p)
    if k == "CAA":
        p = data.split(None, 2)
        return f"{p[0]} {p[1]} {p[2] if p[2][:1] == '"' else quote(p[2])}" if len(p) == 3 else data
    return data


def encode(rtype: str, rdata: str, zone: str, is_bare: bool, like: list[dict]) -> tuple[str, int]:
    """(data, aux) for Webglobe. Written the same way as the records in `like`, which are already there."""
    c, like = canon(rtype, rdata, zone), [r for r in like if r["type"] == rtype and r["data"].strip()]
    if rtype in ("CNAME", "NS", "MX", "SRV"):
        p = c.split()
        if is_bare and p[-1] != ".":
            p[-1] = p[-1][:-1]
        aux = int(p[0]) if rtype in ("MX", "SRV") else 0
        if rtype == "MX" or rtype == "SRV" and like and all(len(r["data"].split()) == 3 for r in like):
            p = p[1:]
        return " ".join(p), aux
    if rtype == "TXT":
        return (c if like and all(r["data"].strip()[0] == '"' for r in like) else unquote(c)), 0
    if rtype == "CAA" and like and not any('"' in r["data"] for r in like):
        a, b, _ = c.split(None, 2)
        return f"{a} {b} {unquote(c.split(None, 2)[2])}", 0
    return c, 0
