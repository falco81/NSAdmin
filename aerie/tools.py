"""Generators and look-ups used by the record designers."""
from __future__ import annotations

import base64
import hashlib
import ipaddress
import re
import secrets
import socket
import ssl
import subprocess

import dns.dnssec
import dns.flags
import dns.message
import dns.name
import dns.query
import dns.rdata
import dns.rdataclass
import dns.rdatatype
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
from cryptography.x509.oid import NameOID

from .config import cfg


class ToolError(ValueError):
    pass


HOST_RE = re.compile(r"^[A-Za-z0-9_]([A-Za-z0-9_.-]{0,252}[A-Za-z0-9.])?$")


def host(h: str) -> str:
    h = str(h).strip().strip("[]")
    try:
        return str(ipaddress.ip_address(h))
    except ValueError:
        if not HOST_RE.match(h):
            raise ToolError("invalid host name") from None
        return h


def port(p) -> int:
    try:
        p = int(p)
    except (TypeError, ValueError):
        raise ToolError("invalid port") from None
    if not 0 < p < 65536:
        raise ToolError("invalid port")
    return p


# ------------------------------------------------------------- certificates

def _tls_data(cert: x509.Certificate) -> dict:
    der = cert.public_bytes(serialization.Encoding.DER)
    spki = cert.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    data = {}
    for sel, b in ((0, der), (1, spki)):
        data[f"{sel}1"] = hashlib.sha256(b).hexdigest()
        data[f"{sel}2"] = hashlib.sha512(b).hexdigest()
        data[f"{sel}0"] = b.hex()
    try:
        ca = cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    except x509.ExtensionNotFound:
        ca = False
    try:
        sans = [str(s.value) for s in cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value]
    except x509.ExtensionNotFound:
        sans = []

    def cn(n):
        a = n.get_attributes_for_oid(NameOID.COMMON_NAME) or n.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)
        return a[0].value if a else n.rfc4514_string()
    return {"subject": cn(cert.subject), "issuer": cn(cert.issuer), "not_after": cert.not_valid_after_utc.isoformat(),
            "not_before": cert.not_valid_before_utc.isoformat(), "ca": ca, "sans": sans[:50], "data": data,
            "der": base64.b64encode(der).decode()}


def pem_certs(pem: str) -> dict:
    try:
        cs = x509.load_pem_x509_certificates(pem.encode())
    except ValueError:
        raise ToolError("no certificate found; paste the text including the BEGIN CERTIFICATE line") from None
    return {"certs": [_tls_data(c) for c in cs]}


def _starttls(s: socket.socket, proto: str, name: str) -> None:
    f = s.makefile("rwb", buffering=0)

    def line() -> bytes:
        b = f.readline(4096)
        if not b:
            raise ToolError("the server closed the connection")
        return b

    def send(t: str):
        f.write(t.encode() + b"\r\n")
    if proto == "smtp":
        def reply():
            while (l := line())[3:4] == b"-":
                pass
            return l
        reply(), send("EHLO aerie.invalid"), reply(), send("STARTTLS")
        if not reply().startswith(b"220"):
            raise ToolError("the server refused STARTTLS")
    elif proto == "imap":
        line(), send("a STARTTLS")
        while not (l := line()).startswith(b"a "):
            pass
        if b"OK" not in l:
            raise ToolError("the server refused STARTTLS")
    elif proto == "pop3":
        line(), send("STLS")
        if not line().startswith(b"+OK"):
            raise ToolError("the server refused STARTTLS")
    elif proto == "ftp":
        while (l := line())[3:4] != b" ":
            pass
        send("AUTH TLS")
        if not line().startswith(b"234"):
            raise ToolError("the server refused STARTTLS")
    elif proto == "ldap":
        s.sendall(bytes.fromhex("301d02010177188016") + b"1.3.6.1.4.1.1466.20037")
        if b"\x0a\x01\x00" not in s.recv(4096):
            raise ToolError("the server refused STARTTLS")
    elif proto == "postgres":
        s.sendall(bytes.fromhex("0000000804d2162f"))
        if s.recv(1) != b"S":
            raise ToolError("the server refused TLS")


def fetch_cert(h: str, p, starttls: str = "", sni: str = "") -> dict:
    h, p = host(h), port(p)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE       # the goal is to read it, not to trust it
    try:
        with socket.create_connection((h, p), timeout=6) as s:
            s.settimeout(6)
            if starttls:
                _starttls(s, starttls, h)
            with ctx.wrap_socket(s, server_hostname=host(sni) if sni else h) as t:
                try:
                    ders = t.get_unverified_chain() or []
                except (AttributeError, ssl.SSLError):
                    ders = []
                ders = ders or [t.getpeercert(True)]
                ver = t.version()
    except ToolError:
        raise
    except (OSError, ssl.SSLError) as e:
        raise ToolError(f"cannot read the certificate from {h}:{p}: {getattr(e, 'strerror', None) or e}") from None
    return {"tls": ver, "certs": [_tls_data(x509.load_der_x509_certificate(d)) for d in ders]}


# ---------------------------------------------------------------------- ssh

ALG = {"ssh-rsa": 1, "ssh-dss": 2, "ecdsa-sha2-nistp256": 3, "ecdsa-sha2-nistp384": 3, "ecdsa-sha2-nistp521": 3, "ssh-ed25519": 4,
       "ssh-ed448": 6}


def sshfp_text(text: str) -> dict:
    out = []
    for l in text.splitlines():
        for a, b in zip(w := l.split(), w[1:]):
            if a in ALG:
                try:
                    k = base64.b64decode(b, validate=True)
                except ValueError:
                    continue
                for fp, h in ((1, "sha1"), (2, "sha256")):
                    out.append({"alg": ALG[a], "name": a, "fp": fp, "hex": hashlib.new(h, k).hexdigest()})
                break
    if not out:
        raise ToolError("no SSH host key found")
    return {"keys": out}


def sshfp_scan(h: str, p=22) -> dict:
    try:
        r = subprocess.run(["ssh-keyscan", "-T", "5", "-p", str(port(p)), "--", host(h)], capture_output=True, text=True, timeout=20)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise ToolError(f"ssh-keyscan failed: {e}") from None
    if not r.stdout.strip():
        raise ToolError(f"{h} did not return any SSH key")
    return sshfp_text(r.stdout)


# --------------------------------------------------------------------- keys

def dkim(kind: str) -> dict:
    if kind == "ed25519":
        k = ed25519.Ed25519PrivateKey.generate()
        pub = k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    else:
        bits = int(kind)
        if bits not in (1024, 2048, 3072, 4096):
            raise ToolError("unsupported key size")
        k = rsa.generate_private_key(65537, bits)
        pub = k.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    pem = k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()
    return {"k": "ed25519" if kind == "ed25519" else "rsa", "p": base64.b64encode(pub).decode(), "private": pem}


def tsig(alg: str) -> dict:
    size = {"hmac-sha256": 32, "hmac-sha384": 48, "hmac-sha512": 64, "hmac-sha224": 28, "hmac-sha1": 20, "hmac-md5": 16}.get(alg)
    if not size:
        raise ToolError("unsupported algorithm")
    return {"secret": base64.b64encode(secrets.token_bytes(size)).decode()}


def ds(name: str, dnskey: str) -> dict:
    try:
        n = dns.name.from_text(name)
        out = []
        for l in dnskey.strip().splitlines():
            m = re.search(r"(?:DNSKEY\s+)?(\d+)\s+3\s+(\d+)\s+([A-Za-z0-9+/=\s]+)$", l.strip())
            if not m:
                continue
            rd = dns.rdata.from_text("IN", "DNSKEY", f"{m[1]} 3 {m[2]} {m[3]}")
            for alg in ("SHA256", "SHA384"):
                d = dns.dnssec.make_ds(n, rd, alg)
                out.append({"tag": d.key_tag, "alg": int(d.algorithm), "digest_type": int(d.digest_type), "digest": d.digest.hex().upper(),
                            "ksk": bool(rd.flags & 1)})
    except Exception as e:                                      # noqa: BLE001
        raise ToolError(f"cannot read the DNSKEY: {e}") from None
    if not out:
        raise ToolError("paste one or more DNSKEY records")
    return {"ds": out}


def openpgp(email: str, key: str) -> dict:
    local = _local(email)
    b = "".join(l for l in re.sub(r"(?s).*?BEGIN PGP PUBLIC KEY BLOCK-+\r?\n(?:[^\n]*: [^\n]*\n)*", "", key).split("-----END")[0].splitlines()
                if not l.startswith("=")).strip()
    b = re.sub(r"\s", "", b)
    try:
        raw = base64.b64decode(b, validate=True)
    except ValueError:
        raise ToolError("cannot read the OpenPGP key") from None
    if len(raw) < 16 or not raw[0] & 0x80:
        raise ToolError("this is not an OpenPGP public key")
    return {"owner": _mail_hash(local) + "._openpgpkey", "data": base64.b64encode(raw).decode()}


def _local(email: str) -> str:
    if email.count("@") != 1 or not email.split("@")[0]:
        raise ToolError("invalid e-mail address")
    return email.split("@")[0]


def _mail_hash(local: str) -> str:
    return hashlib.sha256(local.encode()).hexdigest()[:56]


def smimea_owner(email: str) -> dict:
    return {"owner": _mail_hash(_local(email)) + "._smimecert"}


def dhcid(fqdn: str, kind: str, ident: str) -> dict:
    code = {"mac": 0, "client-id": 1, "duid": 2}.get(kind)
    try:
        raw = bytes.fromhex(re.sub(r"[^0-9A-Fa-f]", "", ident))
    except ValueError:
        raw = b""
    if code is None or not raw:
        raise ToolError("enter the identifier in hexadecimal")
    if code == 0:
        raw = b"\x01" + raw
    d = hashlib.sha256(raw + dns.name.from_text(fqdn).canonicalize().to_wire()).digest()
    return {"data": base64.b64encode(code.to_bytes(2) + b"\x01" + d).decode()}


# ------------------------------------------------------------------ queries

def soa_serial(server: str, zone: str, timeout: float = 2.0) -> int | None:
    q = dns.message.make_query(zone, "SOA")
    try:
        r = dns.query.udp(q, server, timeout=timeout, port=cfg.query_port if server == cfg.query_server else 53)
        for rr in r.answer:
            for x in rr:
                if x.rdtype == dns.rdatatype.SOA:
                    return x.serial
    except Exception:                                           # noqa: BLE001
        pass
    return None


def lookup(name: str, rtype: str, server: str = "", tcp: bool = False, dnssec: bool = False, recurse: bool = True) -> dict:
    import time
    name = name.strip()
    try:
        ip = ipaddress.ip_address(name)
        name, rtype = ip.reverse_pointer, "PTR" if rtype in ("A", "AAAA", "PTR", "") else rtype
    except ValueError:
        pass
    p = 53
    if not server:
        server, p = cfg.query_server, cfg.query_port
    else:
        server = host(server)
        try:
            ipaddress.ip_address(server)
        except ValueError:
            try:
                server = socket.getaddrinfo(server, 53, type=socket.SOCK_DGRAM)[0][4][0]
            except OSError:
                raise ToolError(f"cannot resolve server {server}") from None
    try:
        q = dns.message.make_query(dns.name.from_text(name), dns.rdatatype.from_text(rtype or "A"), use_edns=0, want_dnssec=dnssec)
        if not recurse:
            q.flags &= ~dns.flags.RD
        t = time.perf_counter()
        r = dns.query.tcp(q, server, 6, p) if tcp else dns.query.udp_with_fallback(q, server, 6, p)[0]
        ms = (time.perf_counter() - t) * 1000
    except Exception as e:                                      # noqa: BLE001
        raise ToolError(f"no answer from {server}: {type(e).__name__} {e}") from None

    def sec(s):
        return [{"name": rs.name.to_text(), "ttl": rs.ttl, "type": dns.rdatatype.to_text(rs.rdtype), "data": x.to_text()} for rs in s for x in rs]
    return {"server": server, "ms": round(ms, 1), "rcode": dns.rcode.to_text(r.rcode()), "flags": dns.flags.to_text(r.flags).split(),
            "answer": sec(r.answer), "authority": sec(r.authority), "additional": sec(r.additional), "size": len(r.to_wire()),
            "question": f"{name} {rtype or 'A'}"}


def axfr(server: str, zone: str, key: str = "") -> str:
    """Copies a zone from another server as text."""
    import dns.tsigkeyring
    import dns.zone
    kr = alg = None
    if key:
        p = key.split(":")
        if len(p) != 3:
            raise ToolError("TSIG key format is algorithm:name:secret")
        kr, alg = dns.tsigkeyring.from_text({p[1]: p[2]}), p[0]
    try:
        z = dns.zone.from_xfr(dns.query.xfr(host(server), zone, lifetime=30, keyring=kr, **({"keyalgorithm": alg} if alg else {})), relativize=True)
    except Exception as e:                                      # noqa: BLE001
        raise ToolError(f"zone transfer failed: {type(e).__name__} {e}") from None
    out = []
    for n, rds in z.nodes.items():
        for rs in rds:
            for r in rs:
                out.append((rs.rdtype != dns.rdatatype.SOA, n.to_text(), rs.ttl, dns.rdatatype.to_text(rs.rdtype), r.to_text(origin=z.origin, relativize=True)))
    out.sort()
    return "$TTL 3600\n" + "".join(f"{n}\t{t}\tIN\t{ty}\t{rd}\n" for _, n, t, ty, rd in out)
