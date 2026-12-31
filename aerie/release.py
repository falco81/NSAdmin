"""Signed releases: how they are found, verified and installed.

The web application only downloads. The root helper verifies the signature again with the key that was installed
with the application, and the service aerie-update then replaces the application and goes back if the new version does not work.
Only updates from the web are verified. install.sh never checks signatures, so that a manual upgrade always works, also after the keys were replaced."""
from __future__ import annotations

import base64
import contextlib
import gzip
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import time
import urllib.error
import urllib.request
from urllib.parse import urlsplit

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.serialization import load_pem_public_key

from . import __version__

DEFAULT_URL = "https://raw.githubusercontent.com/falco81/NSAdmin/main/release"
INDEX = "index.json"
KEY = os.path.join(os.path.dirname(os.path.abspath(__file__)), "release.pub")
MAX_PACKAGE = 24 << 20
VERSION_RE = re.compile(r"(0|[1-9]\d{0,4})\.(0|[1-9]\d{0,4})\.(0|[1-9]\d{0,4})")
WORK = "/run/aerie-update"                                       # root only, survives a restart of the services
APP = "/opt/aerie"
UNIT = "aerie-update.service"


class ReleaseError(Exception):
    pass


def number(v: str) -> tuple[int, ...]:
    if not isinstance(v, str) or not VERSION_RE.fullmatch(v):
        raise ReleaseError("bad version number")
    return tuple(int(x) for x in v.split("."))


def folder(v: str) -> str:
    """The only folder in the package; the package has the same name."""
    number(v)
    return f"nsadmin-{v}"


def package_name(v: str) -> str:
    return folder(v) + ".tar.gz"


# ------------------------------------------------------------- verification

def verify(data: bytes, signature: bytes, key: str | None = None) -> None:
    with open(key or KEY, "rb") as f:
        k = load_pem_public_key(f.read())
    try:
        k.verify(signature, data)
    except InvalidSignature:
        raise ReleaseError("the signature does not match the key of this application, nothing was installed. If the release keys were replaced, upgrade once from the command line.") from None


def read_index(raw: bytes, key: str | None = None) -> list[dict]:
    """The list of versions. Text and signature are in one file so that a cache cannot serve a mismatched pair."""
    try:
        d = json.loads(raw)
        text, sig = d["signed"].encode(), base64.b64decode(d["signature"], validate=True)
    except (ValueError, KeyError, TypeError, AttributeError):
        raise ReleaseError("this address does not contain a list of versions") from None
    verify(text, sig, key)
    d = json.loads(text)
    if d.get("product") != "aerie" or d.get("kind") != "index":
        raise ReleaseError("this address does not contain a list of versions")
    return sorted(d["versions"], key=lambda v: number(v["version"]), reverse=True)


def read_package(data: bytes, signature: bytes, version: str, key: str | None = None) -> dict[str, tuple[bytes, int]]:
    """Files of a verified package. The signature is checked before anything is unpacked, then every file against the signed list."""
    if len(data) > MAX_PACKAGE:
        raise ReleaseError("the package is too large")
    verify(data, signature, key)
    raw: dict[str, tuple[bytes, int]] = {}
    total, top = 0, folder(version) + "/"
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as t:
        for m in t:
            total += m.size
            name = m.name.removeprefix(top)
            if not m.isfile() or name == m.name or name.startswith("/") or ".." in name.split("/") or name in raw or total > 4 * MAX_PACKAGE:
                raise ReleaseError("the package is damaged")
            raw[name] = (t.extractfile(m).read(), 0o755 if m.mode & 0o100 else 0o644)
    try:
        listing = raw.pop("MANIFEST.json")[0]
        verify(listing, raw.pop("MANIFEST.json.sig")[0], key)
        d = json.loads(listing)
    except (KeyError, ValueError):
        raise ReleaseError("the package is damaged") from None
    if d.get("product") != "aerie" or d.get("kind") != "package" or d.get("version") != version:
        raise ReleaseError("the package contains a different version")
    if {n: hashlib.sha256(b).hexdigest() for n, (b, _) in raw.items()} != d["files"]:
        raise ReleaseError("the package is damaged")
    return raw


def pack(files: dict[str, tuple[bytes, int]], version: str, sign) -> bytes:
    """The reverse of read_package; the same files always give the same package."""
    listing = json.dumps({"product": "aerie", "kind": "package", "version": version,
                          "files": {n: hashlib.sha256(files[n][0]).hexdigest() for n in sorted(files)}}, indent=1).encode() + b"\n"
    files = {"MANIFEST.json": (listing, 0o644), "MANIFEST.json.sig": (sign(listing), 0o644), **{n: files[n] for n in sorted(files)}}
    tar = io.BytesIO()
    with tarfile.open(fileobj=tar, mode="w", format=tarfile.USTAR_FORMAT) as t:
        for n, (b, mode) in files.items():
            i = tarfile.TarInfo(f"{folder(version)}/{n}")
            i.size, i.mode = len(b), mode
            t.addfile(i, io.BytesIO(b))
    return gzip.compress(tar.getvalue(), 9, mtime=0)


# ---------------------------------------------------------------- download

def clean_url(u) -> str:
    u = str(u or "").strip().rstrip("/")
    u = u.removesuffix("/" + INDEX)
    try:
        p = urlsplit(u)
        ok = p.scheme in ("https", "http") and p.hostname and not (p.username or p.password or p.query or p.fragment) and (p.port or 1)
    except ValueError:
        ok = False
    if not ok or len(u) > 500 or not re.fullmatch(r"[!-~]+", u):
        raise ReleaseError("enter a full address that starts with https://")
    return u


def fetch(url: str, limit: int) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "aerie-update", "Cache-Control": "no-cache"})
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            b = r.read(limit + 1)
    except urllib.error.HTTPError as e:
        raise ReleaseError(f"the update server answered with code {e.code}") from None
    except Exception as e:                                      # noqa: BLE001  network, TLS and protocol errors
        raise ReleaseError(f"the update server is not reachable: {getattr(e, 'reason', None) or e}") from None
    if len(b) > limit:
        raise ReleaseError("the update server sent too much data")
    return b


def available(url: str) -> list[dict]:
    """Versions newer than the running one, the newest first."""
    return [{"version": v["version"], "released": str(v.get("released", "")), "size": int(v.get("size", 0)), "sha256": v["sha256"],
             "notes": {k: [str(x) for x in l] for k, l in v.get("notes", {}).items()}}
            for v in read_index(fetch(f"{url}/{INDEX}", 1 << 20)) if number(v["version"]) > number(__version__)]


def download(url: str, version: str) -> tuple[bytes, bytes]:
    v = next((v for v in available(url) if v["version"] == version), None)
    if not v:
        raise ReleaseError("this version is not available")
    name = package_name(version)
    data, sig = fetch(f"{url}/{name}", MAX_PACKAGE), fetch(f"{url}/{name}.sig", 1024)
    if hashlib.sha256(data).hexdigest() != v["sha256"]:
        raise ReleaseError("the package does not match the list of versions, try again in a few minutes")
    read_package(data, sig, version)
    return data, sig


# --------------------------------------------------- installation, only root

def _write(name: str, data: bytes) -> None:
    p = os.path.join(WORK, name)
    with open(p + ".new", "wb") as f:
        f.write(data)
    os.replace(p + ".new", p)


def _state(**kw) -> None:
    _write("status.json", json.dumps({"at": int(time.time()), **kw}).encode())


def _saved() -> dict:
    try:
        with open(os.path.join(WORK, "status.json"), "rb") as f:
            return json.loads(f.read())
    except (FileNotFoundError, ValueError):
        return {}


def running() -> bool:
    r = subprocess.run(["systemctl", "show", "-p", "ActiveState", "--value", UNIT], capture_output=True, text=True, timeout=30)
    return r.stdout.strip() in ("active", "activating", "deactivating", "reloading")


def status() -> dict:
    s = _saved()
    if s.get("state") == "running" and not running():
        s = _saved()                                             # it may have finished between the two questions
        if s.get("state") == "running":
            s |= {"state": "failed", "error": "the update was interrupted"}
    return s


def newer(version: str) -> None:
    if number(version) <= number(__version__):
        raise ReleaseError("only a newer version can be installed")


def stage(version: str, data: bytes, sig: bytes) -> None:
    """Called by the root helper, which trusts nothing that comes from the web application."""
    newer(version)
    read_package(data, sig, version)
    if running():
        raise ReleaseError("an update is already running")
    os.makedirs(WORK, mode=0o700, exist_ok=True)
    _write("package", data)
    _write("package.sig", sig)
    _state(state="running", version=version, old=__version__)
    r = subprocess.run(["systemctl", "start", "--no-block", UNIT], capture_output=True, text=True, timeout=30)
    if r.returncode:
        _state(state="failed", version=version, old=__version__, error=r.stderr.strip()[:500])
        raise ReleaseError("the update service did not start: " + r.stderr.strip()[:500])


KEEP = [APP + "/app", APP + "/package", APP + "/venv", "/etc/systemd/system/aerie-agent.service", "/etc/systemd/system/aerie-web.service",
        "/etc/systemd/system/aerie-update.service", "/usr/local/sbin/aerie", "/var/named/update"]
PREVIOUS = APP + "/previous"


def _remove(p: str) -> None:
    if os.path.isdir(p) and not os.path.islink(p):
        shutil.rmtree(p)
    else:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(p)


def _save_previous() -> None:
    _remove(PREVIOUS)
    os.mkdir(PREVIOUS, 0o700)
    for i, p in enumerate(KEEP):
        if os.path.exists(p):
            subprocess.run(["cp", "-a", p, f"{PREVIOUS}/{i}"], check=True)


def _restore_previous() -> None:
    for i, p in enumerate(KEEP):
        if os.path.exists(f"{PREVIOUS}/{i}"):
            _remove(p + ".old")
            if os.path.exists(p):
                os.rename(p, p + ".old")
            subprocess.run(["cp", "-a", f"{PREVIOUS}/{i}", p], check=True)
            _remove(p + ".old")
    subprocess.run(["systemctl", "daemon-reload"], check=True)
    subprocess.run(["systemctl", "restart", "aerie-agent", "aerie-web"], check=True)


def install() -> int:
    """The body of aerie-update.service. It keeps running while both other services restart."""
    version = _saved().get("version", "")
    base = {"version": version, "old": __version__}
    src = os.path.join(WORK, "src")
    try:
        with open(WORK + "/package", "rb") as f, open(WORK + "/package.sig", "rb") as g:
            data, sig = f.read(), g.read()
        newer(version)
        files = read_package(data, sig, version)
        _remove(src)
        for n, (b, mode) in files.items():
            p = os.path.join(src, n)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "wb") as f:
                f.write(b)
            os.chmod(p, mode)
        _save_previous()
    except Exception as e:                                      # noqa: BLE001
        with contextlib.suppress(OSError):                       # a full disk must not stay full
            _remove(PREVIOUS)
            _remove(src)
        _state(state="failed", error=str(e), **base)
        print(f"update to {version} failed, nothing was changed: {e}", flush=True)
        return 1
    try:
        try:
            r = subprocess.run(["bash", src + "/install.sh", "--upgrade"], stdin=subprocess.DEVNULL,
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=900)
            code, out = r.returncode, r.stdout
        except subprocess.TimeoutExpired as e:
            code, out = 124, (e.stdout or b"") + b"\nthe installation took too long"
        log = re.sub(r"\x1b\[[0-9;]*m", "", out.decode("utf-8", "replace")).strip()
        print(log, flush=True)
        if code:
            try:
                _restore_previous()
                _remove(PREVIOUS)
                back = True
            except Exception as e:                              # noqa: BLE001
                back, log = False, f"{log}\n{e}"
            _state(state="failed", error="\n".join(log.splitlines()[-15:]), restored=back, **base)
            return 1
        _remove(PREVIOUS)
        _state(state="done", **base)
        return 0
    finally:
        _remove(src)
        _remove(WORK + "/package")
        _remove(WORK + "/package.sig")


if __name__ == "__main__":
    sys.exit(install())
