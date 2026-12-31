"""Places a backup can be sent to: a folder on this server, a mounted share, FTP, FTPS, SFTP, SCP and SMB.
All of them do the same five things: open, put, get, list, delete. A file is written under a temporary name and renamed when it is complete."""
from __future__ import annotations

import ftplib
import hashlib
import os
import re
import secrets
import shlex
import shutil
import socket
import ssl
import subprocess
import tempfile
import time
from datetime import datetime, timedelta, timezone

import dns.message
import dns.query
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from . import agent, dhcp
from .config import cfg
from .routeros import RouterError

KINDS = ("local", "folder", "ftp", "ftps", "sftp", "scp", "smb")
WORK = os.environ.get("AERIE_STATE", "/var/lib/aerie") + "/remote"    # /tmp is often mounted without the right to run the askpass script
PORTS = {"ftp": 21, "ftps": 21, "sftp": 22, "scp": 22, "smb": 445}
SEALED = ("password", "key", "key_pass", "client_key")
TOOLS = ("ssh", "sftp", "scp", "ssh-keygen", "ssh-keyscan", "smbclient", "openssl")
TIMEOUT = 60
PEM_CERT = re.compile(r"-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----")
LOCAL = "/var/backups/aerie"


class TargetError(ValueError):
    pass


def secret(t: dict, k: str) -> str:
    try:
        return dhcp.unseal(t[k]) if t.get(k) else ""
    except RouterError as e:
        raise TargetError(str(e)) from None


def need(tool: str) -> None:
    if not shutil.which(tool):
        raise TargetError(f"a program is missing on this server: {tool} (dnf install {'samba-client' if tool == 'smbclient' else 'openssh-clients'})")


def locate(host: str) -> str:
    """The address of a server whose name the system does not know, asked from the DNS server managed here; empty when the system knows it.

    A DNS server often uses another resolver for itself, so names from its own zones are unknown to ssh, smbclient and Python."""
    try:
        socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        return ""
    except OSError:
        pass
    for kind in ("A", "AAAA"):
        try:
            r = dns.query.udp_with_fallback(dns.message.make_query(host, kind), cfg.query_server, 4, cfg.query_port)[0]
        except Exception:                                        # noqa: BLE001
            continue
        for rs in r.answer:
            for x in rs:
                if hasattr(x, "address"):
                    return x.address
    raise TargetError(f"the name of the server is not in DNS: {host}")


# ---------------------------------------------------------- what was typed in

def text(v, most=200) -> str:
    v = str(v if v is not None else "").strip()
    if len(v) > most or re.search(r"[\x00-\x1f\x7f]", v):
        raise TargetError("a field is too long or has more than one line")
    return v


def safe(t: dict) -> dict:
    """Checked when saved and again before every use, because these values reach the command line of ssh and smbclient."""
    k, path = t.get("kind"), str(t.get("path") or "")
    if k not in KINDS:
        raise TargetError("unknown kind of storage")
    for f in ("host", "user", "path", "share", "domain"):
        text(t.get(f), 400)
        if str(t.get(f) or "").lstrip().startswith("-"):
            raise TargetError("a field must not start with a dash")
    if re.search(r"(^|[\\/])\.\.([\\/]|$)", path):
        raise TargetError("the folder must not contain ..")
    if k in ("local", "folder"):
        if not path.startswith("/") or os.path.normpath(path) != path or path == "/":
            raise TargetError("enter the full path of the folder")
        return t
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.:_-]{0,252}", str(t.get("host") or "")):
        raise TargetError("enter the name or address of the server")
    if not 1 <= int(t.get("port") or 0) <= 65535:
        raise TargetError("the port is 1 to 65535")
    if t.get("user") and not re.fullmatch(r"[^\s:@/\\]+", t["user"]):
        raise TargetError("the account must not contain spaces or : @ / \\")
    if re.search(r'[;"]', path) or k == "smb" and "!" in path or k == "scp" and re.search(r"[^A-Za-z0-9._/~+@%=,-]", path):
        raise TargetError("the folder contains a character that cannot be used here")
    if k == "smb" and not re.fullmatch(r'[^\\/:*?"<>|;-][^\\/:*?"<>|;]*', str(t.get("share") or "")):
        raise TargetError("enter the name of the share")
    if t.get("domain") and not re.fullmatch(r"[A-Za-z0-9._-]+", t["domain"]):
        raise TargetError("the domain contains a character that cannot be used here")
    return t


def clean(d: dict, old: dict | None = None) -> dict:
    """A target from the form. A password left empty keeps the stored one, but only for the same server."""
    old = old or {}
    k = str(old.get("kind") or d.get("kind") or "")
    if k in ("local", "folder") and d.get("kind") in ("local", "folder"):      # the same place, only the check of the mounted disk differs
        k = d["kind"]
    t = {"id": old.get("id") or secrets.token_hex(6), "kind": k, "enabled": bool(d.get("enabled", old.get("enabled", True))), "path": text(d.get("path"), 400).rstrip("/") or ("/" if k in ("local", "folder") else "")}
    if k not in ("local", "folder"):
        t |= {"host": text(d.get("host"), 253), "user": text(d.get("user"), 128)}
        try:
            t["port"] = int(d.get("port") or (990 if k == "ftps" and d.get("implicit") else PORTS.get(k, 0)))
        except (TypeError, ValueError):
            raise TargetError("the port is 1 to 65535") from None
    if k == "smb":
        t |= {"share": text(d.get("share"), 80), "domain": text(d.get("domain"), 64), "encrypt": bool(d.get("encrypt", True))}
    safe(t)
    t["name"] = text(d.get("name"), 60) or t.get("host") or t["path"]
    if k in PORTS:
        if d.get("password"):
            if len(str(d["password"])) > 512 or re.search(r"[\r\n\x00]", str(d["password"])):
                raise TargetError("a field is too long or has more than one line")
            t["password"] = dhcp.seal(str(d["password"]))
        elif old.get("password") and not d.get("no_password"):
            if any(str(old.get(f) or "").lower() != str(t.get(f) or "").lower() for f in ("host", "port")):
                raise TargetError("the server has changed, enter the password again")
            t["password"] = old["password"]
    if k in ("sftp", "scp"):
        t |= {f: old[f] for f in ("key", "pub", "key_pass") if old.get(f)}
        if old.get("hostkey") and (old.get("host"), old.get("port")) == (t["host"], t["port"]):
            t["hostkey"] = old["hostkey"]
        t["ssh_cert"] = text(d.get("ssh_cert"), 8000)
        if t["ssh_cert"] and not re.fullmatch(r"[a-z0-9@.-]+-cert-v01@openssh\.com AAAA[A-Za-z0-9+/=]+( .*)?", t["ssh_cert"]):
            raise TargetError("the SSH certificate is the single line of a file ending with -cert.pub")
    if k in ("ftp", "ftps"):
        t["passive"] = bool(d.get("passive", True))
    if k == "ftps":
        t |= {f: old[f] for f in ("client_cert", "client_key") if old.get(f)}
        t |= {"implicit": bool(d.get("implicit")), "check": str(d.get("check") or "system"), "ca": "\n".join(PEM_CERT.findall(str(d.get("ca") or ""))),
              "pin": re.sub(r"[^0-9a-f]", "", str(d.get("pin") or "").lower())}
        if t["check"] not in ("system", "ca", "pin", "none"):
            raise TargetError("unknown kind of storage")
        if t["check"] == "ca" and not t["ca"]:
            raise TargetError("insert the certificate of the authority in PEM format")
        if t["check"] == "pin" and len(t["pin"]) != 64:
            raise TargetError("the fingerprint has 64 hexadecimal digits, Try shows the one of the server")
    return t | {f: old[f] for f in ("last", "tested") if f in old}


def public(t: dict) -> dict:
    """What the page may see: no secrets, only whether they are there."""
    out = {k: v for k, v in t.items() if k not in SEALED} | {"has_" + k: bool(t.get(k)) for k in SEALED}
    if t.get("hostkey"):
        out["fingerprints"] = fingerprints(t["hostkey"])
    if t.get("client_cert"):
        out["client_info"] = cert_info(t["client_cert"])
    return out


# ------------------------------------------------------- keys and certificates

def fingerprints(lines: str) -> list[str]:
    need("ssh-keygen")
    p = subprocess.run(["ssh-keygen", "-lf", "-"], input=lines, capture_output=True, text=True, timeout=20)
    return [x.strip() for x in p.stdout.splitlines() if x.strip()]


def key_name(t: dict) -> str:
    """How known_hosts calls a server."""
    return t["host"] if t["port"] == 22 else f"[{t['host']}]:{t['port']}"


def keyscan(t: dict) -> str:
    safe(t)
    need("ssh-keyscan")
    ip = locate(t["host"])
    p = subprocess.run(["ssh-keyscan", "-T", "10", "-p", str(t["port"]), ip or t["host"]], capture_output=True, text=True, timeout=40)
    lines = [x for x in p.stdout.splitlines() if x.strip() and not x.startswith("#")]
    if ip:                                                       # the key belongs to the name, not to its present address
        lines = [f"{key_name(t)} {x.split(None, 1)[1]}" for x in lines]
    if not lines:
        raise TargetError("the server did not show its host key, check the address, port and firewall")
    return "\n".join(sorted(lines)) + "\n"


def workdir() -> str:
    os.makedirs(WORK, mode=0o700, exist_ok=True)
    return WORK


def write_secret(path: str, data: str, mode: int = 0o600) -> str:
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode), "w") as f:
        f.write(data)
    return path


def make_key(comment: str) -> tuple[str, str]:
    need("ssh-keygen")
    with tempfile.TemporaryDirectory(prefix="aerie-key-", dir=workdir()) as d:
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", comment, "-f", d + "/k"], check=True, capture_output=True, timeout=30)
        return open(d + "/k").read(), open(d + "/k.pub").read().strip()


def askpass(d: str, password: str, key_pass: str) -> dict:
    """ssh asks this script, so that no password is ever on a command line."""
    write_secret(d + "/ask", '#!/bin/sh\ncase "$1" in\n  *assphrase*) printf "%s\\n" "$AERIE_KEYPASS";;\n  *) printf "%s\\n" "$AERIE_SECRET";;\nesac\n', 0o700)
    return {**os.environ, "DISPLAY": ":0", "SSH_ASKPASS_REQUIRE": "force", "SSH_ASKPASS": d + "/ask", "AERIE_SECRET": password, "AERIE_KEYPASS": key_pass, "LC_ALL": "C"}


def public_half(private: str, key_pass: str) -> tuple[str, str]:
    need("ssh-keygen")
    private = private.replace("\r\n", "\n").strip() + "\n"
    if "PRIVATE KEY-----" not in private:
        raise TargetError("this is not a private key")
    with tempfile.TemporaryDirectory(prefix="aerie-key-", dir=workdir()) as d:
        write_secret(d + "/k", private)
        p = subprocess.run(["ssh-keygen", "-y", "-f", d + "/k"], capture_output=True, text=True, timeout=20, env=askpass(d, key_pass, key_pass), stdin=subprocess.DEVNULL, start_new_session=True)
    if p.returncode:
        raise TargetError("the key cannot be read, it may need its passphrase")
    return private, p.stdout.strip()


def cert_info(pem: str) -> dict:
    c = x509.load_pem_x509_certificate(pem.encode())
    return {"subject": c.subject.rfc4514_string(), "until": c.not_valid_after_utc.isoformat(), "fingerprint": c.fingerprint(hashes.SHA256()).hex()}


def _pem(key) -> str:
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()


def make_cert(name: str) -> tuple[str, str]:
    """A self-signed client certificate for FTPS, valid for five years."""
    key, now = ec.generate_private_key(ec.SECP256R1()), datetime.now(timezone.utc)
    n = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name[:64])])
    c = (x509.CertificateBuilder().subject_name(n).issuer_name(n).public_key(key.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(now - timedelta(hours=1)).not_valid_after(now + timedelta(days=1825))
         .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), False).sign(key, hashes.SHA256()))
    return _pem(key), c.public_bytes(serialization.Encoding.PEM).decode()


def own_cert(data: bytes, password: str) -> tuple[str, str]:
    """A client certificate from a PEM file (certificate and key) or a PFX file."""
    pw = password.encode() or None
    try:
        if b"-----BEGIN" in data:
            s = data.decode()
            certs = x509.load_pem_x509_certificates(data)
            m = re.search(r"-----BEGIN (?:[A-Z ]*)PRIVATE KEY-----[\s\S]+?-----END (?:[A-Z ]*)PRIVATE KEY-----", s)
            key = serialization.load_pem_private_key(m[0].encode(), pw if "ENCRYPTED" in m[0] else None)
        else:
            key, first, more = pkcs12.load_key_and_certificates(data, pw)
            certs = [first, *more]
        if key.public_key() != certs[0].public_key():
            raise TargetError("the key does not belong to this certificate")
        return _pem(key), "".join(c.public_bytes(serialization.Encoding.PEM).decode() for c in certs)
    except TargetError:
        raise
    except Exception:                                            # noqa: BLE001
        raise TargetError("the certificate with its key cannot be read, check the file and its password") from None


# ------------------------------------------------------------------ transports

def safe_name(n: str) -> str:
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,200}", n or ""):
        raise TargetError("invalid file name")
    return n


class Folder:
    def __init__(self, t):
        self.t, self.dir = t, t["path"]

    def open(self):
        if self.t["kind"] == "local":
            agent.call("folder", path=self.dir)                  # made by the helper when it does not exist yet
        else:
            p = self.dir                                         # without this, an unmounted share would silently fill the disk of this server
            while p != "/" and not os.path.ismount(p):
                p = os.path.dirname(p)
            if p == "/":
                raise TargetError("nothing is mounted there, mount the network share first")
            os.makedirs(self.dir, exist_ok=True)
        if not os.access(self.dir, os.W_OK | os.X_OK):
            raise TargetError(f"the account aerie may not write to this folder: chown aerie: {self.dir}")

    def put(self, src, name):
        part = os.path.join(self.dir, f".{name}.part")
        try:
            with open(src, "rb") as a, open(part, "wb") as b:
                os.fchmod(b.fileno(), 0o600)
                shutil.copyfileobj(a, b, 1 << 20)
                b.flush()
                os.fsync(b.fileno())
            os.replace(part, os.path.join(self.dir, name))
        except BaseException:
            if os.path.exists(part):
                os.unlink(part)
            raise

    def get(self, name, dst):
        shutil.copyfile(os.path.join(self.dir, safe_name(name)), dst)

    def list(self):
        return [{"name": e.name, "size": e.stat().st_size} for e in os.scandir(self.dir) if e.is_file(follow_symlinks=False) and not e.name.startswith(".")]

    def delete(self, name):
        os.unlink(os.path.join(self.dir, safe_name(name)))

    def close(self):
        pass


class _Reuse:
    """The data connection continues the TLS session of the control one; vsftpd, ProFTPD and FileZilla Server insist on it."""
    def ntransfercmd(self, cmd, rest=None):
        conn, size = ftplib.FTP.ntransfercmd(self, cmd, rest)
        if self._prot_p:
            conn = self.context.wrap_socket(conn, server_hostname=self.host, session=self.sock.session)
        return conn, size


class Explicit(_Reuse, ftplib.FTP_TLS):
    pass


class Implicit(_Reuse, ftplib.FTP_TLS):
    name = ""                                                    # what the certificate is checked against

    def connect(self, host="", port=0, timeout=-999, source_address=None):
        self.host, self.port = self.name or host, port
        s = socket.create_connection((host, port), self.timeout)
        self.af = s.family
        self.sock = self.context.wrap_socket(s, server_hostname=self.host)
        self.file = self.sock.makefile("r", encoding=self.encoding)
        self.welcome = self.getresp()
        return self.welcome


class Ftp:
    def __init__(self, t):
        self.t, self.ftp, self.server_cert = t, None, None

    def _context(self):
        t = self.t
        c = ssl.create_default_context(cadata=t["ca"] if t.get("check") == "ca" else None)
        if t.get("check") in ("pin", "none"):
            c.check_hostname, c.verify_mode = False, ssl.CERT_NONE
        if t.get("client_cert"):
            with tempfile.TemporaryDirectory(prefix="aerie-ftps-", dir=workdir()) as d:
                write_secret(d + "/c", t["client_cert"])
                write_secret(d + "/k", secret(t, "client_key"))
                c.load_cert_chain(d + "/c", d + "/k")
        return c

    def _connect(self, host, context):
        """TLS up to the certificate of the server, without signing in."""
        t = self.t
        self.ftp = (Implicit if t.get("implicit") else Explicit)(context=context, timeout=TIMEOUT)
        self.ftp.name = t["host"]
        self.ftp.connect(host, t["port"])
        self.ftp.host = t["host"]
        if not t.get("implicit"):
            self.ftp.auth()
        self.server_cert = cert_info(ssl.DER_cert_to_PEM_cert(self.ftp.sock.getpeercert(True)))

    def open(self):
        t = self.t
        host = locate(t["host"]) or t["host"]
        if t["kind"] == "ftps":
            try:
                self._connect(host, self._context())
            except ssl.SSLCertVerificationError:                 # looks at the refused certificate, so that a person can compare it; nothing is sent
                try:
                    c = ssl.create_default_context()
                    c.check_hostname, c.verify_mode = False, ssl.CERT_NONE
                    self._connect(host, c)
                except (*ftplib.all_errors, ValueError):
                    pass
                raise
            if t.get("check") == "pin" and self.server_cert["fingerprint"] != t["pin"]:
                raise TargetError("the server shows a different certificate than the pinned one")
        else:
            self.ftp = ftplib.FTP(timeout=TIMEOUT)
            self.ftp.connect(host, t["port"])
        self.ftp.login(t.get("user") or "anonymous", secret(t, "password"))
        if t["kind"] == "ftps":
            self.ftp.prot_p()
        self.ftp.set_pasv(t.get("passive", True))
        if t["path"].startswith("/"):
            self.ftp.cwd("/")
        for p in filter(None, t["path"].split("/")):
            try:
                self.ftp.cwd(p)
            except ftplib.error_perm:
                self.ftp.mkd(p)
                self.ftp.cwd(p)

    def _drop(self, name):
        try:
            self.ftp.delete(name)
        except ftplib.all_errors:
            pass

    def put(self, src, name):
        part = f".{name}.part"
        try:
            with open(src, "rb") as f:
                self.ftp.storbinary("STOR " + part, f, 1 << 18)
        except BaseException:
            self._drop(part)
            raise
        self._drop(name)
        self.ftp.rename(part, name)

    def get(self, name, dst):
        with open(dst, "wb") as f:
            self.ftp.retrbinary("RETR " + safe_name(name), f.write, 1 << 18)

    def list(self):
        try:
            return [{"name": n, "size": int(f.get("size") or 0)} for n, f in self.ftp.mlsd(facts=["type", "size"]) if f.get("type") == "file"]
        except ftplib.error_perm:                                # an old server without MLSD
            pass
        out = []
        try:
            names = self.ftp.nlst()
        except ftplib.error_perm:                                # some servers answer 550 for an empty folder
            return out
        self.ftp.voidcmd("TYPE I")
        for n in names:
            try:
                out.append({"name": n.rsplit("/", 1)[-1], "size": self.ftp.size(n) or 0})
            except ftplib.error_perm:
                pass
        return out

    def delete(self, name):
        self.ftp.delete(safe_name(name))

    def close(self):
        try:
            self.ftp and self.ftp.quit()
        except Exception:                                        # noqa: BLE001
            self.ftp.close()


class Ssh:
    """SFTP and SCP through OpenSSH, which checks the host key against the one trusted on the page."""
    def __init__(self, t):
        self.t, self.d = t, None

    def open(self):
        t = self.t
        need("ssh")
        need(t["kind"])
        if not t.get("hostkey"):
            raise TargetError("the host key of the server is not trusted yet")
        key, pw, kp = secret(t, "key"), secret(t, "password"), secret(t, "key_pass")
        if not key and not pw:
            raise TargetError("enter a password or create a key")
        self.d = d = tempfile.mkdtemp(prefix="aerie-ssh-", dir=workdir())
        write_secret(d + "/known_hosts", t["hostkey"])
        self.env = askpass(d, pw, kp or pw)
        o = {"StrictHostKeyChecking": "yes", "UserKnownHostsFile": d + "/known_hosts", "GlobalKnownHostsFile": "/dev/null", "ConnectTimeout": 20, "ServerAliveInterval": 15,
             "ServerAliveCountMax": 4, "LogLevel": "ERROR", "IdentitiesOnly": "yes", "NumberOfPasswordPrompts": 1, "BatchMode": "no",
             "PreferredAuthentications": ",".join((["publickey"] if key else []) + (["password", "keyboard-interactive"] if pw else [])),
             "IdentityFile": write_secret(d + "/id", key.rstrip("\n") + "\n") if key else "/dev/null"}
        if key and t.get("ssh_cert"):
            o["CertificateFile"] = write_secret(d + "/id-cert.pub", t["ssh_cert"] + "\n")
        if ip := locate(t["host"]):
            o |= {"HostName": ip, "HostKeyAlias": key_name(t)}
        self.opts = ["-F", "/dev/null"] + [x for k, v in o.items() for x in ("-o", f"{k}={v}")]
        user = t.get("user") or "root"
        self.dest = f"{user}@{t['host']}"
        self.rdest = f"{user}@[{t['host']}]" if ":" in t["host"] else self.dest
        self.dir = t["path"] or "."
        if t["kind"] == "sftp":
            made, cmds = "/" if self.dir.startswith("/") else "", []
            for p in [p for p in self.dir.split("/") if p not in ("", ".")]:
                made += p
                cmds.append(f'-mkdir "{made}"')
                made += "/"
            self._sftp([*cmds, f'cd "{self.dir}"'])
        else:
            self._ssh(f"mkdir -p -- {shlex.quote(self.dir)} && test -w {shlex.quote(self.dir)}")

    def _run(self, cmd):
        p = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=3600, env=self.env, start_new_session=True)
        if p.returncode:
            s = " / ".join([x for x in (p.stderr or p.stdout).strip().splitlines() if x.strip()][-3:])[:300]
            if "Host key verification failed" in s or "IDENTIFICATION HAS CHANGED" in s:
                raise TargetError("the server shows a different host key than the trusted one")
            if "Permission denied (" in s or "Too many authentication" in s:
                raise TargetError(f"the server refused the account: {s}")
            raise TargetError(f"the transfer failed: {s or p.returncode}")
        return p.stdout

    def _ssh(self, command):
        return self._run(["ssh", *self.opts, "-p", str(self.t["port"]), "--", self.dest, command])

    def _sftp(self, cmds):
        with open(self.d + "/batch", "w") as f:
            f.write("\n".join(cmds) + "\n")
        return self._run(["sftp", *self.opts, "-P", str(self.t["port"]), "-b", self.d + "/batch", "--", self.rdest])

    def _scp(self, a, b):
        self._run(["scp", *self.opts, "-P", str(self.t["port"]), "-q", "--", a, b])

    def put(self, src, name):
        part = f".{safe_name(name)}.part"
        if self.t["kind"] == "sftp":
            self._sftp([f'cd "{self.dir}"', f'put "{src}" "{part}"', f'-rm "{name}"', f'rename "{part}" "{name}"'])
        else:
            self._scp(src, f"{self.rdest}:{self.dir}/{part}")
            self._ssh(f"mv -f -- {shlex.quote(f'{self.dir}/{part}')} {shlex.quote(f'{self.dir}/{name}')}")

    def get(self, name, dst):
        safe_name(name)
        self._sftp([f'cd "{self.dir}"', f'get "{name}" "{dst}"']) if self.t["kind"] == "sftp" else self._scp(f"{self.rdest}:{self.dir}/{name}", dst)

    def list(self):
        s = self._sftp([f'cd "{self.dir}"', "ls -ln"]) if self.t["kind"] == "sftp" else self._ssh(f"LC_ALL=C ls -ln -- {shlex.quote(self.dir)}")
        f = [l.split(None, 8) for l in s.splitlines()]
        return [{"name": x[8].rsplit("/", 1)[-1], "size": int(x[4])} for x in f if len(x) == 9 and x[0].startswith("-") and x[4].isdigit()]

    def delete(self, name):
        safe_name(name)
        self._sftp([f'cd "{self.dir}"', f'rm "{name}"']) if self.t["kind"] == "sftp" else self._ssh(f"rm -f -- {shlex.quote(f'{self.dir}/{name}')}")

    def close(self):
        if self.d:
            shutil.rmtree(self.d, ignore_errors=True)


class Smb:
    def __init__(self, t):
        self.t, self.d = t, None

    def open(self):
        t = self.t
        need("smbclient")
        self.d = tempfile.mkdtemp(prefix="aerie-smb-", dir=workdir())
        auth = write_secret(self.d + "/auth", f"username = {t.get('user') or 'guest'}\npassword = {secret(t, 'password')}\n" + (f"domain = {t['domain']}\n" if t.get("domain") else ""))
        self.args = ["smbclient", f"//{t['host']}/{t['share']}", "-A", auth, "-p", str(t["port"]), "-t", str(TIMEOUT), "--option=client min protocol=SMB2"]
        if ip := locate(t["host"]):
            self.args += ["-I", ip]
        if t.get("encrypt"):
            self.args.append("--client-protection=encrypt")
        parts = [p for p in re.split(r"[\\/]", t["path"]) if p]
        self.dir = "\\".join(parts)
        self._run(["ls"], ("NT_STATUS_OBJECT_NAME_COLLISION",), [f'mkdir "{chr(92).join(parts[:i + 1])}"' for i in range(len(parts))])

    def _run(self, cmds, ignore=(), before=()):
        """`before` runs in the top folder, `cmds` in the chosen one."""
        full = "; ".join([*before, f'cd "\\{self.dir}"', *cmds])
        p = subprocess.run([*self.args, "-c", full], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=3600, cwd=self.d, start_new_session=True)
        s = p.stdout + p.stderr
        if "Could not determine network interfaces" in s and "--option=interfaces=127.0.0.1/8" not in self.args:
            self.args.append("--option=interfaces=127.0.0.1/8")  # a client needs no interface of its own
            return self._run(cmds, ignore, before)
        bad = [x for x in s.splitlines() if "NT_STATUS_" in x and not any(i in x for i in ignore)]
        if p.returncode or bad:
            m = " / ".join((bad or s.strip().splitlines() or ["?"])[-2:])[:300]
            if "LOGON_FAILURE" in m or "ACCESS_DENIED" in m and "tree connect" in m:
                raise TargetError(f"the server refused the account: {m}")
            if "BAD_NETWORK_NAME" in m:
                raise TargetError("there is no such share on the server")
            if "CONNECTION_REFUSED" in m:
                raise TargetError("the server refuses connections on this port")
            if "HOST_UNREACHABLE" in m or "NETWORK_UNREACHABLE" in m:
                raise TargetError("the server is not reachable from here, check the network and firewall")
            if "IO_TIMEOUT" in m:
                raise TargetError("the server did not answer in time")
            raise TargetError(f"the transfer failed: {m}")
        return p.stdout

    def put(self, src, name):
        part = f".{safe_name(name)}.part"
        self._run([f'put "{src}" "{part}"', f'del "{name}"', f'rename "{part}" "{name}"'], ("NT_STATUS_NO_SUCH_FILE", "NT_STATUS_OBJECT_NAME_NOT_FOUND"))

    def get(self, name, dst):
        self._run([f'get "{safe_name(name)}" "{dst}"'])

    def list(self):
        m = [re.match(r"^\s\s(.+?)\s+([ADHNRS]*)\s+(\d+)\s+\w{3} \w{3}\s+\d+ [\d:]+ \d{4}\s*$", l) for l in self._run(["ls"]).splitlines()]
        return [{"name": x[1], "size": int(x[3])} for x in m if x and "D" not in x[2]]

    def delete(self, name):
        self._run([f'del "{safe_name(name)}"'])

    def close(self):
        if self.d:
            shutil.rmtree(self.d, ignore_errors=True)


def transport(t: dict):
    safe(t)
    return {"local": Folder, "folder": Folder, "ftp": Ftp, "ftps": Ftp, "sftp": Ssh, "scp": Ssh, "smb": Smb}[t["kind"]](t)


def reason(e: Exception) -> str:
    """An error of any library in words."""
    if isinstance(e, (TargetError, agent.AgentError, RouterError)):
        return str(e)
    if isinstance(e, ssl.SSLCertVerificationError):
        return f"the certificate of the server is not trusted: {e.verify_message}"
    if isinstance(e, (TimeoutError, subprocess.TimeoutExpired)):
        return "the server did not answer in time"
    if isinstance(e, ConnectionRefusedError):
        return "the server refuses connections on this port"
    if isinstance(e, OSError) and e.errno in (101, 113):         # ENETUNREACH, EHOSTUNREACH
        return "the server is not reachable from here, check the network and firewall"
    if isinstance(e, EOFError):
        return "the server closed the connection"
    if isinstance(e, ftplib.error_perm) and str(e).startswith("530"):
        return f"the server refused the account: {e}"
    if isinstance(e, OSError) and e.errno == 28:
        return "there is not enough free space"
    return f"the transfer failed: {e or type(e).__name__}"[:400]


def test(t: dict) -> dict:
    """Signs in, writes a small file, finds it in the list, reads it back and deletes it. A server with SSH that is not trusted yet only shows its key."""
    if t["kind"] in ("sftp", "scp") and not t.get("hostkey"):
        try:
            return {"ok": False, "steps": [], "hostkey": fingerprints(keyscan(t))}
        except Exception as e:                                   # noqa: BLE001
            return {"ok": False, "steps": [], "error": reason(e)}
    out, began, tr, body = {"ok": False, "steps": []}, time.time(), transport(t), "Written by the test of a backup target. It can be deleted.\n"
    try:
        tr.open()
        out["steps"].append("open")
        name = f"aerie-test-{secrets.token_hex(6)}.txt"
        with tempfile.NamedTemporaryFile("w", prefix="aerie-") as f:
            f.write(body)
            f.flush()
            tr.put(f.name, name)
        out["steps"].append("write")
        if name not in [x["name"] for x in tr.list()]:
            raise TargetError("the server does not list the file after it was sent")
        out["steps"].append("list")
        with tempfile.TemporaryDirectory(prefix="aerie-test-", dir=workdir()) as d:
            tr.get(name, d + "/back")
            with open(d + "/back") as f:
                if f.read() != body:
                    raise TargetError("the file came back different than it was sent")
        out["steps"].append("read")
        tr.delete(name)
        out["steps"].append("delete")
        out["ok"] = True
    except Exception as e:                                       # noqa: BLE001
        out["error"] = reason(e)
    finally:
        tr.close()
    return out | {"secs": round(time.time() - began, 1), "server_cert": getattr(tr, "server_cert", None)}
