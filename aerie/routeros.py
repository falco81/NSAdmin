"""Read-only MikroTik RouterOS client (binary API over TLS, REST over HTTPS, or the plain API).

Only the menus in READ can be asked for and only with `print`, so this code cannot change a router
even if the account it was given could.
"""
from __future__ import annotations

import base64
import hashlib
import http.client
import json
import re
import socket
import ssl

from cryptography import x509

READ = {
    "identity": ("/system/identity", ["name"]),
    "resource": ("/system/resource", ["version", "board-name", "uptime"]),
    "servers": ("/ip/dhcp-server", ["name", "interface", "address-pool", "lease-time", "disabled", "invalid", "comment"]),
    "networks": ("/ip/dhcp-server/network", ["address", "gateway", "dns-server", "domain", "comment"]),
    "pools": ("/ip/pool", ["name", "ranges", "next-pool"]),
    "leases": ("/ip/dhcp-server/lease", ["address", "active-address", "mac-address", "active-mac-address", "client-id", "host-name", "server", "status",
                                          "dynamic", "blocked", "disabled", "expires-after", "last-seen", "comment"]),
    "arp": ("/ip/arp", ["address", "mac-address", "interface", "complete", "status", "dynamic", "disabled", "invalid", "comment"]),
    "vlans": ("/interface/vlan", ["name", "vlan-id", "interface", "comment", "disabled"]),
    "addresses": ("/ip/address", ["address", "network", "interface", "disabled", "invalid", "comment"]),
    "neighbors": ("/ip/neighbor", ["address", "address4", "address6", "mac-address", "identity", "platform", "board", "version", "system-description", "interface"]),
    "bridge_hosts": ("/interface/bridge/host", ["mac-address", "on-interface", "interface", "bridge", "local", "invalid", "disabled"]),
    "dns": ("/ip/dns", ["servers", "dynamic-servers", "allow-remote-requests"]),
    "dns_static": ("/ip/dns/static", ["name", "regexp", "type", "address", "cname", "forward-to", "match-subdomain", "dynamic", "disabled", "comment"]),
    "addresses6": ("/ipv6/address", ["address", "interface", "advertise", "link-local", "disabled", "invalid", "comment"]),
    "neighbors6": ("/ipv6/neighbor", ["address", "mac-address", "interface", "status", "router"]),
    "nd": ("/ipv6/nd", ["interface", "advertise-dns", "dns", "dns-servers", "managed-address-configuration", "other-configuration", "disabled"]),
    "servers6": ("/ipv6/dhcp-server", ["name", "interface", "address-pool", "prefix-pool", "lease-time", "disabled", "invalid", "comment"]),
    "pools6": ("/ipv6/pool", ["name", "prefix", "prefix-length"]),
    "bindings6": ("/ipv6/dhcp-server/binding", ["address", "duid", "ia-type", "server", "status", "expires-after", "last-seen", "client-address", "fqdn", "dynamic", "disabled",
                                                 "comment"]),
    "users": ("/user", ["name", "group"]),
    "groups": ("/user/group", ["name", "policy"]),
}
PORTS = {"api-ssl": 8729, "rest": 443, "api": 8728}
MAX = 32 * 1024 * 1024


class RouterError(Exception):
    pass


class Untrusted(RouterError):
    """The certificate is not the one the administrator confirmed. Nothing was sent to the router."""

    def __init__(self, cert: dict, changed: bool):
        super().__init__("the certificate of the router has changed" if changed else "confirm the certificate of the router")
        self.cert, self.changed = cert, changed


def _describe(der: bytes) -> dict:
    d = {"fingerprint": hashlib.sha256(der).hexdigest()}
    try:
        c = x509.load_der_x509_certificate(der)
        d.update(subject=c.subject.rfc4514_string(), issuer=c.issuer.rfc4514_string(), not_after=c.not_valid_after_utc.isoformat())
    except ValueError:
        pass
    return d


def _context() -> ssl.SSLContext:
    # Trust is decided by the pinned fingerprint: routers normally have self-signed certificates.
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


def _check(sock: ssl.SSLSocket, fingerprint: str) -> dict:
    cert = _describe(sock.getpeercert(True) or b"")
    if cert["fingerprint"] != (fingerprint or "").lower():
        raise Untrusted(cert, bool(fingerprint))
    return cert


class Client:
    def __init__(self, host: str, port: int, mode: str, user: str, password: str, fingerprint: str = "", timeout: float = 10):
        if mode not in PORTS:
            raise RouterError("unknown connection type")
        self.host, self.port, self.mode, self.user, self.password = host, port or PORTS[mode], mode, user, password
        self.fingerprint, self.timeout = fingerprint, timeout
        self.sock = self.http = None

    def __enter__(self):
        try:
            if self.mode == "rest":
                self.http = http.client.HTTPSConnection(self.host, self.port, timeout=self.timeout, context=_context())
                self.http.connect()
                _check(self.http.sock, self.fingerprint)
            else:
                s = socket.create_connection((self.host, self.port), self.timeout)
                self.sock = s
                if self.mode == "api-ssl":
                    self.sock = _context().wrap_socket(s, server_hostname=self.host)
                    _check(self.sock, self.fingerprint)
                self.rfile = self.sock.makefile("rb")
                self._login()
        except BaseException as e:
            self.__exit__()
            raise self._explain(e) from None
        return self

    def __exit__(self, *_):
        for c in (self.sock, self.http):
            if c:
                try:
                    c.close()
                except OSError:
                    pass

    def _explain(self, e: BaseException) -> BaseException:
        if isinstance(e, RouterError) or not isinstance(e, (OSError, http.client.HTTPException, ValueError)):
            return e
        if isinstance(e, ssl.SSLError):
            if "HANDSHAKE_FAILURE" in str(e).upper():
                return RouterError("TLS failed: the service on the router probably has no certificate assigned")
            return RouterError(f"TLS failed: {e.reason or e}")
        if isinstance(e, (TimeoutError, socket.timeout)):
            return RouterError("the router did not answer in time, check its firewall")
        if isinstance(e, ConnectionRefusedError):
            return RouterError(f"port {self.port} is closed on the router, check that the service is enabled")
        return RouterError(f"cannot connect: {getattr(e, 'strerror', None) or e}")

    # ------------------------------------------------------- binary protocol

    def _send(self, words: list[str]) -> None:
        out = b""
        for w in words:
            b = w.encode()
            n = len(b)
            if n < 0x80:
                out += bytes([n])
            elif n < 0x4000:
                out += (n | 0x8000).to_bytes(2)
            elif n < 0x200000:
                out += (n | 0xC00000).to_bytes(3)
            else:
                raise RouterError("request is too long")
            out += b
        self.sock.sendall(out + b"\0")

    def _read(self, n: int) -> bytes:
        b = self.rfile.read(n)
        if b is None or len(b) < n:
            raise RouterError("the router closed the connection")
        self.got += n
        if self.got > MAX:
            raise RouterError("the answer is too large")
        return b

    def _word(self) -> str:
        c = self._read(1)[0]
        if c < 0x80:
            n = c
        elif c < 0xC0:
            n = (c & 0x3F) << 8 | self._read(1)[0]
        elif c < 0xE0:
            n = (c & 0x1F) << 16 | int.from_bytes(self._read(2))
        elif c < 0xF0:
            n = (c & 0x0F) << 24 | int.from_bytes(self._read(3))
        else:
            n = int.from_bytes(self._read(4))
        if n > MAX:
            raise RouterError("the answer is too large")
        b = self._read(n)
        try:
            return b.decode()
        except UnicodeDecodeError:                               # names typed in Winbox use the Windows code page
            return b.decode("cp1250", "replace")

    def _talk(self, words: list[str]) -> tuple[list[dict], dict]:
        self.got = 0
        self._send(words)
        rows, error = [], ""
        while True:
            s = []
            while w := self._word():
                s.append(w)
            if not s:
                continue
            a = {}
            for w in s[1:]:
                if w.startswith("="):
                    k, _, v = w[1:].partition("=")
                    a[k] = v
            if s[0] == "!re":
                rows.append(a)
            elif s[0] == "!trap":
                error = error or a.get("message", "error")
            elif s[0] == "!fatal":
                raise RouterError(" ".join(s[1:]) or "the router closed the connection")
            elif s[0] == "!done":
                if error:
                    raise RouterError(error)
                return rows, a

    def _login(self) -> None:
        try:
            _, a = self._talk(["/login", "=name=" + self.user, "=password=" + self.password])
            if "ret" in a:                                       # RouterOS before 6.43
                h = hashlib.md5(b"\0" + self.password.encode() + bytes.fromhex(a["ret"])).hexdigest()
                self._talk(["/login", "=name=" + self.user, "=response=00" + h])
        except RouterError as e:
            if re.search(r"invalid user|cannot log in|password", str(e)):
                raise RouterError("wrong name or password, or the account is not allowed to use the API") from None
            raise

    # ---------------------------------------------------------------- reading

    def read(self, what: str) -> list[dict]:
        path, props = READ[what]
        try:
            if self.mode != "rest":
                rows, _ = self._talk([path + "/print", "=.proplist=" + ",".join(props)])
            else:
                cred = base64.b64encode(f"{self.user}:{self.password}".encode()).decode()
                self.http.request("GET", "/rest" + path + "?.proplist=" + ",".join(props), headers={"Authorization": "Basic " + cred, "Accept": "application/json"})
                r = self.http.getresponse()
                b = r.read(MAX + 1)
                if len(b) > MAX:
                    raise RouterError("the answer is too large")
                if r.status in (401, 403):
                    raise RouterError("wrong name or password, or the account is not allowed to use the REST API")
                if r.status != 200:
                    raise RouterError(f"the REST API answered with an error ({r.status}); it needs RouterOS 7.1 or newer")
                rows = json.loads(b)
                rows = [rows] if isinstance(rows, dict) else rows
                if not isinstance(rows, list) or not all(isinstance(x, dict) for x in rows):
                    raise RouterError("unexpected answer, this does not look like RouterOS")
        except (OSError, http.client.HTTPException, ValueError) as e:
            raise self._explain(e) from None
        return [{k: str(v)[:500] for k, v in x.items() if k in props} for x in rows[:50000]]


OPTIONAL = ("identity", "resource", "arp", "vlans", "addresses", "neighbors", "bridge_hosts", "dns", "dns_static", "addresses6", "neighbors6", "nd", "servers6", "pools6", "bindings6")


def collect(c: Client) -> dict:
    """Everything the DHCP pages need. Missing rights for optional menus are not an error."""
    out: dict = {"warnings": []}
    for k in ("servers", "networks", "pools", "leases"):
        out[k] = c.read(k)
    for k in OPTIONAL:
        try:
            out[k] = c.read(k)
        except RouterError as e:
            out[k] = []
            if not re.search(r"no such command|unknown|\(40[04]\)", str(e)):   # IPv6 or a feature is not present
                out["warnings"].append(f"{READ[k][0]}: {e}")
    try:
        grp = next((u.get("group") for u in c.read("users") if u.get("name") == c.user), None)
        pol = next((g.get("policy", "") for g in c.read("groups") if g.get("name") == grp), "").replace(";", ",").split(",")
        out["rights"] = [p for p in ("write", "policy", "reboot", "ftp", "sensitive") if p in pol] if pol != [""] else None
    except RouterError:
        out["rights"] = None                                      # the account cannot see it, which is fine
    return out
