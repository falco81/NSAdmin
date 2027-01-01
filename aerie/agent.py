"""Root helper. The web application has no privileges of its own; it can only ask this
process for the narrow set of operations below, over a unix socket."""
from __future__ import annotations

import base64
import fcntl
import glob
import grp
import hashlib
import json
import os
import pwd
import re
import socket
import socketserver
import stat
import struct
import subprocess
import tempfile
import threading
from email.utils import parsedate_to_datetime

from . import conffile, release
from .config import cfg

LOCK = threading.RLock()
LOCK_FILE = "/run/aerie.lock"
ZONE_FILE_RE = re.compile(r"^[A-Za-z0-9_@+][A-Za-z0-9._@+-]*\.(zone|rev|db|hosts|signed)$")


class AgentError(Exception):
    pass


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def decode(b: bytes) -> tuple[str, str]:
    try:
        return b.decode("utf-8"), "utf-8"
    except UnicodeDecodeError:
        return b.decode("latin-1"), "latin-1"


def run(cmd: list[str], timeout: int = 60, as_named: bool = False, stdin: bytes | None = None) -> tuple[int, str]:
    kw = {}
    if as_named and os.geteuid() == 0:
        kw = {"user": cfg.named_user, "group": cfg.named_group, "extra_groups": []}
    try:
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout, input=stdin,
                           env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C.UTF-8"}, cwd="/", **kw)
        return p.returncode, p.stdout.decode("utf-8", "replace")
    except subprocess.TimeoutExpired:
        return 124, f"{os.path.basename(cmd[0])} timed out"
    except OSError as e:
        return 127, str(e)


# --------------------------------------------------------------- path policy

def _inside(path: str, d: str) -> bool:
    return path.startswith(d.rstrip("/") + "/")


def norm(path: str, base: str) -> str:
    p = os.path.normpath(path if os.path.isabs(path) else os.path.join(base, path))
    return os.path.join(os.path.realpath(os.path.dirname(p)), os.path.basename(p))


def is_conf_path(p: str) -> bool:
    return p == norm(cfg.named_conf, "/") or any(p.startswith(x) for x in cfg.conf_prefixes) \
        or any(_inside(p, d) for d in cfg.conf_dirs)


def readable(p: str) -> bool:
    return is_conf_path(p) or _inside(p, cfg.zone_dir) or any(_inside(p, d) for d in cfg.read_dirs)


def snapshot() -> dict:
    """Everything the server configuration refers to: conf files and primary/hint zone files."""
    out, problems, seen = [], [], set()
    base = cfg.zone_dir

    def add(path, kind, extra=None):
        try:
            st = os.lstat(path)
            real = os.path.realpath(path)
            if not readable(path) or os.path.islink(path) and not readable(real):
                raise AgentError("outside the managed directories")
            with open(path, "rb") as f:
                b = f.read()
        except (OSError, AgentError) as e:
            problems.append({"path": path, "error": str(e)})
            return None
        ro = os.path.islink(path) or not (is_conf_path(path) if kind == "conf" else _inside(path, cfg.zone_dir))
        text, enc = decode(b)
        out.append({"path": path, "kind": kind, "content": text, "encoding": enc, "sha": sha(b),
                    "mode": st.st_mode & 0o7777, "writable": not ro, **(extra or {})})
        return text

    def conf(path):
        nonlocal base
        path = norm(path, base)
        if path in seen:
            return
        seen.add(path)
        text = add(path, "conf")
        if text is None:
            return
        try:
            d = conffile.option(text, "directory")
            if d:
                base = d
            zs, inc = conffile.zones(text), conffile.includes(text)
        except conffile.ConfError as e:
            problems.append({"path": path, "error": str(e)})
            return
        for i in inc:
            conf(i)
        for z in zs:
            if z["file"] and z["type"] in ("master", "hint", "redirect"):
                p = norm(z["file"], base)
                if p not in seen:
                    seen.add(p)
                    add(p, "zone", {"zone": z["name"]})
    conf(cfg.named_conf)
    return {"files": out, "problems": problems, "directory": base}


def referenced() -> set[str]:
    return {f["path"] for f in snapshot()["files"] if f["writable"]}


def assert_writable(path: str, known: set[str]) -> str:
    p = norm(path, cfg.zone_dir)
    if p != path:
        raise AgentError(f"{path}: use the real absolute path")
    if os.path.islink(p):
        raise AgentError(f"{path}: refusing to write through a symlink")
    if os.path.exists(p):
        st = os.stat(p)
        if not os.path.isfile(p) or st.st_mode & 0o111:
            raise AgentError(f"{path}: not a data file")
        if p not in known:
            raise AgentError(f"{path}: this file exists but is not used by the DNS configuration")
    elif not (_inside(p, cfg.zone_dir) and ZONE_FILE_RE.match(os.path.basename(p)) and os.path.isdir(os.path.dirname(p))):
        raise AgentError(f"{path}: new zone files must be in {cfg.zone_dir} and end with .zone, .rev or .db")
    return p


def write_atomic(path: str, data: bytes) -> None:
    d = os.path.dirname(path)
    try:
        st = os.stat(path)
        uid, gid, mode = st.st_uid, st.st_gid, st.st_mode & 0o7777
    except FileNotFoundError:
        uid, gid, mode = 0, grp.getgrnam(cfg.named_group).gr_gid, 0o644
    fd, tmp = tempfile.mkstemp(prefix=".aerie-", dir=d)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.chown(tmp, uid, gid)
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


# ---------------------------------------------------------------- operations

def checkconf(zones: bool = True) -> tuple[bool, list[str]]:
    rc, out = run([cfg.checkconf] + (["-z"] if zones else []) + [cfg.named_conf], as_named=True)
    lines = [l for l in out.splitlines() if l.strip() and "loaded serial" not in l]
    return rc == 0, lines


def op_snapshot(_):
    return snapshot()


def op_apply(a):
    """Writes files as one transaction: verify, write, named-checkconf -z, roll back on error, reload."""
    files: dict = a["files"]
    delete: list = a.get("delete", [])
    with file_lock():
        known = referenced()
        before: dict[str, bytes | None] = {}
        for p, f in list(files.items()):
            if p not in known and f.get("expect") is None and _inside(p, cfg.zone_dir) and os.path.isfile(p) and not os.path.islink(p) \
                    and open(p, "rb").read() == f["content"].encode(f.get("encoding", "utf-8")):
                del files[p]                                    # a zone comes back and its file was never deleted
                continue
            assert_writable(p, known)
            cur = open(p, "rb").read() if os.path.exists(p) else None
            if (sha(cur) if cur is not None else None) != f.get("expect"):
                raise AgentError(f"conflict: {p} was changed on disk in the meantime")
            before[p] = cur
        for p in delete:
            if p not in known or not _inside(p, cfg.zone_dir):
                raise AgentError(f"{p}: cannot be deleted")
        frozen = []
        try:
            for z in a.get("freeze", []):
                rc, out = rndc(["freeze", *zone_args(z)])
                if rc and re.search(r"not (a )?dynamic|not found|no matching zone", out):
                    continue                                    # allowed in the file, but BIND has not loaded it yet
                if rc:
                    raise AgentError(f"rndc freeze {z['name']}: {out.strip()}")
                frozen.append(z)
            for p, f in files.items():                          # BIND may have written its journal a moment ago
                if before[p] is not None and open(p, "rb").read() != before[p]:
                    raise AgentError(f"conflict: {p} was changed on disk in the meantime")
            for z in a.get("flush", []):                        # a journal must not outlive the permission for updates
                rndc(["sync", "-clean", *zone_args(z)])
            try:
                for p, f in files.items():
                    write_atomic(p, f["content"].encode(f.get("encoding", "utf-8")))
                ok, lines = checkconf()
            except Exception as e:
                ok, lines = False, [str(e)]
            if not ok:
                for p, b in before.items():
                    if b is None:
                        if os.path.exists(p):
                            os.unlink(p)
                    else:
                        write_atomic(p, b)
                hard = [l for l in lines if "deprecated" not in l and "does not end with newline" not in l]
                raise AgentError("validation failed, nothing was changed\n" + "\n".join(hard or lines))
        finally:
            for z in frozen:
                rndc(["thaw", *zone_args(z)])
        known = referenced() if a.get("own") else known
        for p in a.get("own", []):                               # BIND replaces the file of a dynamic zone, /var/named is sticky
            if p in known and _inside(p, cfg.zone_dir) and os.path.isfile(p) and not os.path.islink(p):
                os.chown(p, pwd.getpwnam(cfg.named_user).pw_uid, -1, follow_symlinks=False)
        for p in delete:
            for x in (p, p + ".jnl"):
                if os.path.exists(x):
                    os.unlink(x)
        shas = {p: sha(f["content"].encode(f.get("encoding", "utf-8"))) for p, f in files.items()}
        return {"sha": shas, "check": lines, "reload": reload(a.get("reload"))}


def zone_args(z: dict) -> list[str]:
    name = z["name"]
    if name.startswith("-") or not re.match(r"^[^\s;{}\"]+$", name):
        raise AgentError("bad zone name")
    return [name, z.get("klass") or "IN", z["view"]] if z.get("view") else [name]


def rndc(args: list[str]) -> tuple[int, str]:
    return run([cfg.rndc, *args], timeout=30)


def reload(what) -> dict:
    if what is None:
        return {"ok": True, "output": ""}
    if isinstance(what, list) and 0 < len(what) <= 6:
        res = [rndc(["reload", *zone_args(z)]) for z in what]
        if all(r[0] == 0 for r in res):
            return {"ok": True, "output": "\n".join(r[1].strip() for r in res)}
    rc, out = rndc(["reload"])
    return {"ok": rc == 0, "output": out.strip()}


def op_reload(a):
    return reload(a.get("zones") or "all")


def op_check(_):
    ok, lines = checkconf()
    return {"ok": ok, "lines": lines}


def op_check_zone(a):
    if a["name"].startswith("-"):
        raise AgentError("bad zone name")
    with tempfile.NamedTemporaryFile(prefix="aerie-", suffix=".zone") as f:
        f.write(a["content"].encode(a.get("encoding", "utf-8")))
        f.flush()
        os.chmod(f.name, 0o644)
        rc, out = run([cfg.checkzone, "-i", "local", a["name"], f.name], as_named=True)
    lines = [l.replace(f.name, "line").replace(os.path.basename(f.name), "line") for l in out.splitlines()
             if l.strip() and l.strip() != "OK" and "loaded serial" not in l]
    return {"ok": rc == 0, "lines": lines}


def op_check_conf_text(a):
    with tempfile.NamedTemporaryFile(prefix="aerie-", suffix=".conf") as f:
        f.write(a["content"].encode(a.get("encoding", "utf-8")))
        f.flush()
        os.chown(f.name, 0, grp.getgrnam(cfg.named_group).gr_gid)
        os.chmod(f.name, 0o640)
        rc, out = run([cfg.checkconf, f.name], as_named=True)
    return {"ok": rc == 0, "lines": [l.replace(f.name, "line") for l in out.splitlines() if l.strip()]}


RNDC_OK = {
    "status": 0, "reload": 3, "reconfig": 0, "flush": 1, "flushname": 2, "flushtree": 2, "querylog": 1, "notify": 3,
    "retransfer": 3, "refresh": 3, "zonestatus": 3, "sync": 3, "freeze": 3, "thaw": 3, "sign": 3, "loadkeys": 3,
    "signing": 5, "dnssec": 9, "nta": 6, "serve-stale": 2, "recursing": 0, "managed-keys": 3, "trace": 1, "notrace": 0,
    "validation": 2, "showzone": 3, "tcp-timeouts": 0, "scan": 0, "dumpdb": 1, "secroots": 1,
}


def op_rndc(a):
    args = [str(x) for x in a["args"]]
    if not args or args[0] not in RNDC_OK or len(args) - 1 > RNDC_OK[args[0]]:
        raise AgentError("this command is not allowed")
    if any(not re.match(r"^[A-Za-z0-9_.:/@+*\\-]+$", x) for x in args):
        raise AgentError("bad argument")
    rc, out = rndc(args)
    return {"ok": rc == 0, "output": out.strip()}


def op_service(a):
    act = a["action"]
    if act not in ("restart", "start", "stop", "status"):
        raise AgentError("bad action")
    if act in ("restart", "start"):
        ok, lines = checkconf()
        if not ok:
            raise AgentError("configuration is not valid, refusing to restart\n" + "\n".join(lines))
    rc, out = run(["systemctl", act, cfg.service, "--no-pager", "--lines=0"], timeout=90)
    return {"ok": rc == 0, "output": out.strip()}


def op_info(_):
    rc, out = rndc(["status"])
    info = {"running": rc == 0, "raw": out.strip()}
    for l in out.splitlines():
        k, _, v = l.partition(":")
        info[k.strip().lower().replace(" ", "_")] = v.strip()
    v = run([cfg.named_bin, "-V"])[1]
    info["build"] = v.splitlines()[0] if v else ""
    info["dnstap"] = "--enable-dnstap" in v or "protobuf-c" in v
    try:
        s = os.statvfs(cfg.zone_dir)
        info["disk_free"] = s.f_bavail * s.f_frsize
        info["load"] = os.getloadavg()[0]
        m = dict(re.findall(r"^(\w+):\s+(\d+)", open("/proc/meminfo").read(), re.M))
        info["mem_total"], info["mem_free"] = int(m["MemTotal"]) * 1024, int(m["MemAvailable"]) * 1024
        info["uptime"] = float(open("/proc/uptime").read().split()[0])
        info["hostname"] = socket.gethostname()
        info["os"] = next((l.split("=", 1)[1].strip().strip('"') for l in open("/etc/os-release") if l.startswith("PRETTY_NAME=")), "")
    except (OSError, KeyError):
        pass
    try:                                                        # somebody edited named.conf and did not reload BIND
        at = parsedate_to_datetime(info["last_configured"]).timestamp() + 1
        info["conf_newer"] = any(os.path.getmtime(f["path"]) > at for f in snapshot()["files"] if f["kind"] == "conf")
    except (KeyError, ValueError, TypeError, OSError):
        info["conf_newer"] = False
    return info


def op_stats(_):
    """`rndc stats` appends to a text file; only the new part is read and an untouched file stays as it was."""
    with LOCK:
        text = decode(open(cfg.named_conf, "rb").read())[0]
        path = norm(conffile.option(text, "statistics-file") or "named.stats", conffile.option(text, "directory") or cfg.zone_dir)
        if not _inside(path, cfg.zone_dir) or os.path.islink(path):
            raise AgentError("statistics-file is outside the zone directory")
        existed = os.path.exists(path)
        start = os.path.getsize(path) if existed else 0
        rc, out = rndc(["stats"])
        if rc:
            raise AgentError(out.strip())
        try:
            with open(path, "rb") as f:
                f.seek(start)
                t = f.read().decode("utf-8", "replace")
            os.truncate(path, start) if existed else os.unlink(path)
        except FileNotFoundError:
            raise AgentError("named did not write statistics") from None
    res, sec, sub = {}, "", ""
    when = re.search(r"\+\+\+ Statistics Dump \+\+\+ \((\d+)\)", t)
    for l in t.splitlines():
        if m := re.match(r"\+\+ (.*) \+\+$", l):
            sec, sub = m[1], ""
        elif m := re.match(r"\[(.*)\]$", l):
            sub = m[1]
        elif m := re.match(r"\s+(\d+) (.+)$", l):
            res.setdefault(sec, {}).setdefault(sub, {})[m[2]] = int(m[1])
    return {"time": int(when[1]) if when else 0, "sections": res}


def op_tap(a):
    """The next part of the dnstap file that BIND writes. The caller remembers the file and the position."""
    text = decode(open(cfg.named_conf, "rb").read())[0]
    out = {"path": "", "ino": 0, "pos": 0, "data": "", "left": 0, "reset": False}
    st = next((c for s in conffile.parse(text) if s.key == "options" and s.kids for c in s.kids if c.key == "dnstap-output"), None)
    if not st or st.arg(1) != "file":
        return out
    path = norm(st.arg(2), conffile.option(text, "directory") or cfg.zone_dir)
    if not _inside(path, cfg.zone_dir):
        raise AgentError("dnstap-output is outside the zone directory")
    out["path"] = path
    files = []                                                   # rolled files are name.0 (the newest), name.1, ...
    for p in [f"{path}.{i}" for i in range(9, -1, -1)] + [path]:
        try:
            i = os.lstat(p)
        except FileNotFoundError:
            continue
        if stat.S_ISREG(i.st_mode):
            files.append((p, i.st_ino, i.st_size))
    if not files:                                                # somebody deleted it while named still has it open
        rndc(["dnstap", "-reopen"])
        return out
    ino, pos = int(a.get("ino", 0)), max(0, int(a.get("pos", 0)))
    k = next((n for n, f in enumerate(files) if f[1] == ino), None)
    if k is None:                                                # first run, or the file is gone already
        k, pos, out["reset"] = len(files) - 1 if not ino else 0, 0, True
    if pos > files[k][2]:                                        # named was restarted and began the file again
        pos, out["reset"] = 0, True
    if pos == files[k][2] and k < len(files) - 1:
        k, pos = k + 1, 0
    with open(files[k][0], "rb") as f:
        f.seek(pos)
        data = f.read(1 << 20)
    out |= {"ino": files[k][1], "pos": pos, "data": base64.b64encode(data).decode(), "left": files[k][2] - pos - len(data) + sum(f[2] for f in files[k + 1:]),
            "last": k == len(files) - 1}
    return out


def op_logs(a):
    n = max(10, min(int(a.get("lines", 200)), 2000))
    rc, out = run(["journalctl", "-u", cfg.service, "-n", str(n), "--no-pager", "-o", "short-iso"])
    if rc or "-- No entries --" in out or a.get("source") == "file":
        text = decode(open(cfg.named_conf, "rb").read())[0]
        base = conffile.option(text, "directory") or cfg.zone_dir
        p = os.path.join(base, "data/named.run")
        if os.path.isfile(p) and not os.path.islink(p):
            out = subprocess.run(["tail", "-n", str(n), p], capture_output=True).stdout.decode("utf-8", "replace")
    return {"text": out}


def op_dump_zone(a):
    """Text form of a transferred (secondary/mirror) zone."""
    z = a["zone"]
    path = norm(z["file"], a.get("directory") or cfg.zone_dir)
    if not _inside(path, cfg.zone_dir) or z["name"].startswith("-"):
        raise AgentError("bad path")
    if not os.path.exists(path):
        raise AgentError("the zone has not been transferred yet")
    for fmt in ("raw", "text"):
        rc, out = run([cfg.compilezone, "-q", "-j", "-i", "none", "-k", "ignore", "-f", fmt, "-F", "text", "-s", "relative", "-o", "-", z["name"], path],
                      as_named=True)
        if rc == 0:
            return {"text": out}
    raise AgentError(out.strip() or "cannot read the zone")


# --------------------------------------------------- whole backups and restores

WEB_TLS = "/etc/aerie/tls/"
WEB_FILES = ("/etc/aerie/aerie.toml", "/etc/nginx/conf.d/aerie.conf")
DNS_EXTRA = ("/etc/rndc.key", "/etc/rndc.conf", "/etc/sysconfig/named")
BIG = 512 * 2 ** 20
# settings of the whole server; they are only stored, a restore never writes them, the guide says how to use them
SYSTEM = [re.compile(x) for x in (
    r"/etc/(hostname|hosts|resolv\.conf|nsswitch\.conf|fstab|os-release|locale\.conf|chrony\.conf|crontab|named-chroot\.files|sysctl\.conf|my\.cnf)",
    r"/etc/(sysctl\.d|cron\.(d|hourly|daily|weekly|monthly)|logrotate\.d|my\.cnf\.d|yum\.repos\.d|sudoers\.d)/[^/]+",
    r"/etc/sysconfig/(iptables|ip6tables|iptables-config|ip6tables-config|nftables\.conf|network|named-chroot|selinux)", r"/etc/sysconfig/network-scripts/(ifcfg|route|route6|rule)-[^/]+",
    r"/etc/NetworkManager/(NetworkManager\.conf|(conf\.d|system-connections|dispatcher\.d)/[^/]+)", r"/etc/(firewalld|nftables|nginx)/.+", r"/etc/ssh/(sshd_config|sshd_config\.d/[^/]+)", r"/etc/selinux/config",
    r"/etc/systemd/system/([^/]+\.(service|timer|mount|automount)|[^/]+\.d/[^/]+\.conf)", r"/etc/systemd/(resolved|timesyncd|journald)\.conf", r"/etc/aerie/original/[^/]+", r"/var/spool/cron/[^/]+")]
SYSTEM_TOPS = ("/etc/*", "/etc/*.d/*", "/etc/cron.*/*", "/etc/sysconfig/*", "/etc/sysconfig/network-scripts/*", "/etc/NetworkManager/**", "/etc/firewalld/**", "/etc/nftables/**", "/etc/nginx/**", "/etc/ssh/**",
               "/etc/selinux/config", "/etc/systemd/*", "/etc/systemd/system/*", "/etc/systemd/system/*.d/*", "/etc/aerie/original/*", "/var/spool/cron/*")
RESTORED = ("dns", "web")
STAGE = "/run/aerie-restore"
NO_FOLDER = ("/etc", "/usr", "/boot", "/dev", "/proc", "/sys", "/run", "/root", "/home", "/bin", "/sbin", "/lib", "/lib64", "/tmp", "/var/tmp", "/var/run", "/var/lock", "/var/lib/mysql",
             "/var/spool", "/var/log", "/opt/aerie", "/lost+found")


def backup_kind(p: str) -> str:
    """dns: configuration, zones and keys of BIND; web: files of this application; system: settings of the server, never put back; empty: never in a backup."""
    if norm(p, "/") != p or os.path.basename(p).startswith(".aerie-"):
        return ""
    if p in WEB_FILES or p.startswith(WEB_TLS) and p.count("/") == 4:
        return "web"
    data = [d.rstrip("/") + x for d in {cfg.zone_dir, "/var/named"} for x in ("/data/", "/chroot/")]      # statistics, logs and mounts of bind-chroot
    if any(p.startswith(x) for x in data):
        return ""
    if p in DNS_EXTRA or is_conf_path(p) or _inside(p, cfg.zone_dir):
        return "dns"
    return "system" if any(x.fullmatch(p) for x in SYSTEM) else ""


def is_program(p: str) -> bool:
    """A script or a program. The executable bit alone means nothing, files copied from Windows often have it."""
    if not os.stat(p).st_mode & 0o111:
        return False
    with open(p, "rb") as f:
        return f.read(4).startswith((b"#!", b"\x7fELF"))


def outside() -> list[str]:
    """Files that the BIND configuration names and that lie where a backup does not reach."""
    out = set()
    for p in conf_texts():
        with open(p, "rb") as f:
            text = decode(f.read())[0]
        for x in re.findall(r'\b(?:include|file|bindkeys-file|session-keyfile|secret-file)\s+"(/[^"\n]+)"', text):
            if os.path.isfile(x) and not backup_kind(norm(x, "/")) and not x.startswith(("/var/log/", "/run/", "/var/run/", "/proc/")) and "/data/" not in x and not any(_inside(x, d) for d in cfg.read_dirs):
                out.add(x)
    return sorted(out)


def conf_texts() -> list[str]:
    l = [cfg.named_conf]
    for x in cfg.conf_prefixes:
        d = os.path.dirname(x)
        l += [os.path.join(d, n) for n in os.listdir(d) if os.path.join(d, n).startswith(x)]
    for d in cfg.conf_dirs:
        l += [os.path.join(t, n) for t, _, names in os.walk(d) for n in names]
    return [p for p in dict.fromkeys(l) if os.path.isfile(p) and os.path.getsize(p) < 4 * 2 ** 20]


def op_backup_files(_):
    """Every file a whole backup holds. What cannot be stored is listed, so that nobody relies on it."""
    paths = {cfg.named_conf, *DNS_EXTRA, *WEB_FILES}
    for x in SYSTEM_TOPS:
        paths |= {p for p in glob.glob(x, recursive=True, include_hidden=True) if backup_kind(p) == "system"}
    for x in cfg.conf_prefixes:
        d = os.path.dirname(x)
        paths |= {os.path.join(d, n) for n in os.listdir(d) if os.path.join(d, n).startswith(x)}
    for top in (*cfg.conf_dirs, cfg.zone_dir, WEB_TLS):
        for d, dirs, names in os.walk(top):
            dirs[:] = [n for n in dirs if d.rstrip("/") not in ("/var/named", cfg.zone_dir.rstrip("/")) or n not in ("data", "chroot")]
            paths |= {os.path.join(d, n) for n in names}
    out, skipped, links = [], outside(), []
    for p in sorted(paths):
        kind = backup_kind(p)
        try:
            if kind == "dns" and os.path.islink(p):              # the target is stored under its own name, or listed as missing
                links.append([p, os.readlink(p)])
                if os.path.isfile(p) and not backup_kind(os.path.realpath(p)):
                    skipped.append(p)
                continue
            st = os.stat(p)
        except OSError:
            continue
        if not kind or not stat.S_ISREG(st.st_mode):
            continue
        if kind == "dns" and is_program(p):
            kind = "system"
        if st.st_size > BIG:
            skipped.append(p)
            continue
        try:
            who = pwd.getpwuid(st.st_uid)[0], grp.getgrgid(st.st_gid)[0]
        except KeyError:
            who = "root", cfg.named_group
        out.append({"path": p, "kind": kind, "size": st.st_size, "mode": st.st_mode & (0o777 if kind == "system" else 0o666), "owner": who[0], "group": who[1]})
    return {"files": out, "skipped": skipped, "links": links, "system": system_info()}


def system_info() -> str:
    """What a new server should look like, as text for people."""
    out = []
    for title, cmd in (("System", ["cat", "/etc/os-release"]), ("Kernel", ["uname", "-a"]), ("Addresses", ["ip", "address"]), ("Routes", ["ip", "route"]), ("Routes IPv6", ["ip", "-6", "route"]), ("Disks", ["lsblk", "-f"]),
                       ("Mounted", ["findmnt", "--real"]), ("BIND", [cfg.named_bin, "-V"]), ("Enabled services", ["systemctl", "list-unit-files", "--state=enabled", "--no-pager", "--no-legend"]), ("Packages", ["rpm", "-qa"])):
        try:
            text = run(cmd)[1].strip()
        except (OSError, AgentError):
            continue
        if title == "Packages":
            text = "\n".join(sorted(text.splitlines()))
        out.append(f"# {title}: {' '.join(cmd)}\n\n{text}\n")
    return "\n".join(out)


def op_backup_read(a):
    p = str(a["path"])
    kind = backup_kind(p)
    if not kind or os.path.islink(p) and kind == "dns":
        raise AgentError("this file does not belong to a backup")
    with open(p, "rb") as f:
        f.seek(int(a.get("pos", 0)))
        return {"data": base64.b64encode(f.read(4 << 20)).decode()}


def op_restore_put(a):
    """Collects the files of a restore in memory-backed /run; nothing is used before op_restore_apply."""
    with LOCK:
        if a.get("first"):
            subprocess.run(["rm", "-rf", STAGE], check=True)
            os.mkdir(STAGE, 0o700)
        p = str(a["path"])
        if backup_kind(p) not in RESTORED:
            raise AgentError("this file does not belong to a backup")
        with open(os.path.join(STAGE, sha(p.encode())), "ab") as f:
            f.write(base64.b64decode(a["data"]))
    return {"ok": True}


def op_restore_apply(a):
    """Replaces files as one step: BIND stops, files are written and checked, BIND starts. When anything fails, the old files come back."""
    with file_lock():
        todo, before, listed = [], {}, {str(f["path"]) for f in a["files"]}
        for f in a["files"]:
            p = str(f["path"])
            kind = backup_kind(p)
            if kind not in RESTORED or p in WEB_FILES:
                raise AgentError("this file does not belong to a backup")
            with open(os.path.join(STAGE, sha(p.encode())), "rb") as s:
                data = s.read()
            if sha(data) != f["sha"]:
                raise AgentError("the package is damaged")
            if kind == "web" and os.path.islink(p):              # managed by another program, for example an ACME client
                continue
            if os.path.islink(p) or os.path.exists(p) and (not os.path.isfile(p) or is_program(p)):
                raise AgentError(f"{p}: not a data file")
            cur = open(p, "rb").read() if os.path.exists(p) else None
            if cur != data:
                todo.append((p, kind, data, f))
                before[p] = (cur, os.stat(p) if cur is not None else None)
        subprocess.run(["rm", "-rf", STAGE], check=False)
        if not todo:
            return {"changed": []}
        dns, web = any(k == "dns" for _, k, _, _ in todo), any(k == "web" for _, k, _, _ in todo)
        was = run(["systemctl", "is-active", cfg.service])[0] == 0
        ids = lambda f, n, d: f(n if n in ("root", cfg.named_user, cfg.named_group) else d)[2]
        gone = {}

        def put_back():
            for p, (cur, st) in before.items():
                if cur is None:
                    if os.path.exists(p):
                        os.unlink(p)
                else:
                    write_atomic(p, cur)
                    os.chown(p, st.st_uid, st.st_gid)
                    os.chmod(p, st.st_mode & 0o7777)
            for p, b in gone.items():
                write_atomic(p, b)

        try:
            if dns and was:
                run(["systemctl", "stop", cfg.service], timeout=90)
            for p, kind, data, f in todo:
                if not os.path.isdir(os.path.dirname(p)):
                    os.makedirs(os.path.dirname(p), 0o770)
                    os.chown(os.path.dirname(p), 0, grp.getgrnam(cfg.named_group).gr_gid)
                write_atomic(p, data)
                os.chown(p, 0 if kind == "web" else ids(pwd.getpwnam, f.get("owner"), "root"), 0 if kind == "web" else ids(grp.getgrnam, f.get("group"), cfg.named_group))
                os.chmod(p, int(f.get("mode", 0o640)) & 0o666)
                if kind == "dns" and os.path.isfile(p + ".jnl") and p + ".jnl" not in listed:     # a journal of the replaced zone does not fit any more
                    gone[p + ".jnl"] = open(p + ".jnl", "rb").read()
                    os.unlink(p + ".jnl")
            run(["restorecon", *[p for p, *_ in todo]])
            if dns:
                ok, lines = checkconf()
                if not ok:
                    raise AgentError("validation failed, nothing was changed\n" + "\n".join(l for l in lines if "deprecated" not in l))
                if was:
                    rc, out = run(["systemctl", "start", cfg.service], timeout=90)
                    if rc:
                        raise AgentError("BIND did not start with the files of the backup, the old ones are back: " + out.strip())
            if web:
                rc, out = run(["nginx", "-t"])
                if rc:
                    raise AgentError("nginx refused the certificate of the backup, the old one is back: " + out.strip())
                run(["systemctl", "reload", "nginx"])
        except BaseException:
            try:
                put_back()
            finally:
                if dns and was:
                    run(["systemctl", "restart", cfg.service], timeout=90)
            raise
        return {"changed": [p for p, *_ in todo]}


def op_folder(a):
    """A folder for backups on this server. An existing one is never given to anybody else, only a new one belongs to the web application."""
    p = str(a["path"])
    if not p.startswith("/") or os.path.normpath(p) != p or p.count("/") < 2 or any(p == x or p.startswith(x + "/") for x in (*NO_FOLDER, cfg.zone_dir.rstrip("/"))):
        raise AgentError("backups cannot be stored in this folder, choose another one, for example /var/backups/aerie")
    if os.path.realpath(p) != p:
        raise AgentError("the folder must not lead through a symbolic link")
    if os.path.isdir(p):
        return {"made": False}
    up = p
    while not os.path.isdir(up := os.path.dirname(up)):
        pass
    if os.stat(up).st_uid not in (0, pwd.getpwnam(cfg.web_user).pw_uid) or os.stat(up).st_mode & 0o022:
        raise AgentError("the folder above does not belong to root, create this one by hand")
    os.makedirs(p, 0o755)
    u = pwd.getpwnam(cfg.web_user)
    os.chown(p, u.pw_uid, u.pw_gid)
    os.chmod(p, 0o700)
    return {"made": True}


def op_update(a):
    """Starts the installation of a signed package. The signature is verified here, whatever the web application says."""
    with LOCK:
        release.stage(str(a["version"]), base64.b64decode(a["package"]), base64.b64decode(a["signature"]))
    return {"ok": True}


def op_update_status(_):
    with LOCK:
        return release.status()


def op_ping(_):
    return {"pong": True}


OPS = {k[3:]: v for k, v in list(globals().items()) if k.startswith("op_")}


class file_lock:
    """Shared by the web application and /var/named/update."""

    def __enter__(self):
        LOCK.acquire()
        self.f = open(LOCK_FILE, "w")
        fcntl.flock(self.f, fcntl.LOCK_EX)
        return self

    def __exit__(self, *_):
        self.f.close()
        LOCK.release()


# -------------------------------------------------------------------- server

class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        uid = struct.unpack("3i", self.request.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[1]
        allowed = {0}
        try:
            allowed.add(pwd.getpwnam(cfg.web_user).pw_uid)
        except KeyError:
            pass
        if uid not in allowed:
            return
        try:
            line = self.rfile.readline(64 * 1024 * 1024)
            req = json.loads(line)
            res = {"ok": True, "result": OPS[req["op"]](req.get("args", {}))}
        except (AgentError, conffile.ConfError, release.ReleaseError) as e:
            res = {"ok": False, "error": str(e)}
        except KeyError as e:
            res = {"ok": False, "error": f"bad request: {e}"}
        except Exception as e:                                  # noqa: BLE001
            import traceback
            traceback.print_exc()
            res = {"ok": False, "error": f"{type(e).__name__}: {e}"}
        try:
            self.wfile.write(json.dumps(res).encode() + b"\n")
        except BrokenPipeError:
            pass


class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True


def call(op: str, **args):
    """Client side."""
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(180)
        try:
            s.connect(cfg.agent_socket)
        except OSError as e:
            raise AgentError(f"the aerie-agent service is not running ({e})") from None
        s.sendall(json.dumps({"op": op, "args": args}).encode() + b"\n")
        with s.makefile("rb") as f:
            line = f.readline()
    if not line:
        raise AgentError("the aerie-agent service refused the request")
    r = json.loads(line)
    if not r["ok"]:
        raise AgentError(r["error"])
    return r["result"]


def main():
    path = cfg.agent_socket
    os.makedirs(os.path.dirname(path), exist_ok=True)
    if os.path.exists(path):
        os.unlink(path)
    os.umask(0o077)
    srv = Server(path, Handler)
    try:
        os.chown(path, 0, pwd.getpwnam(cfg.web_user).pw_gid)
    except (KeyError, PermissionError):
        pass
    os.chmod(path, 0o660)
    os.umask(0o022)
    print(f"aerie-agent listening on {path}", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
