"""Whole backups: the database, keys, settings and all DNS files in one locked file, sent to the chosen targets on a schedule,
tried by reading them back, and put back from the web or from the command line."""
from __future__ import annotations

import base64
import copy
import gzip
import hashlib
import json
import os
import pwd
import re
import shlex
import secrets
import shutil
import socket
import subprocess
import tarfile
import threading
import time
import tomllib
from datetime import datetime, timedelta

import pymysql
from cryptography.fernet import Fernet, InvalidToken
from pymysql.cursors import SSCursor

from . import __version__, agent, core, dhcp, targets
from .backup import due, get, put
from .config import cfg
from .release import ReleaseError, folder, number, package_name
from .release import running as updating
from .routeros import RouterError
from .store import DB, connect
from .targets import TargetError

STATE = os.environ.get("AERIE_STATE", "/var/lib/aerie")
WORK, BEFORE = targets.WORK, STATE + "/before-restore"
DEFAULT = {"enabled": True, "weekday": -1, "time": "04:15", "keep": 30, "keep_days": 0, "verify": "weekly", "log": True, "password": "", "old_password": "", "hint": ""}
STATUS = {"last": "", "error": "", "tried": 0, "fails": 0, "due": "", "begun": 0}
HOST = re.sub(r"[^A-Za-z0-9]+", "-", socket.gethostname().split(".")[0]).strip("-")[:40] or "server"
NAME = re.compile(r"aerie-([A-Za-z0-9-]+)-(\d{8}-\d{6})\.tar\.gz\.enc")
CIPHER = ["-aes-256-cbc", "-pbkdf2", "-iter", "600000", "-md", "sha256"]
QUERY_LOG = ("qlog", "qnames", "qhour")
MAX_TARGETS, MAX_FILE = 20, 8 * 2 ** 30
LOCK, JOB_LOCK = threading.RLock(), threading.Lock()
JOB: dict = {"running": False}
STAGED: dict[str, dict] = {}
PARTS = ("app", "dns", "web")
PACKAGE = os.environ.get("AERIE_PACKAGE", "/opt/aerie/package")    # left there by install.sh
EXTRA = re.compile(r"system\.txt|package/nsadmin-\d+\.\d+\.\d+\.tar\.gz")


class RemoteError(ValueError):
    pass


# -------------------------------------------------------------------- settings

def load_targets(db: DB) -> list[dict]:
    return get(db, "rbackup_targets", {"l": []})["l"]


def save_targets(db: DB, l: list[dict]) -> None:
    put(db, "rbackup_targets", {"l": l})


def find(db: DB, tid: str) -> dict:
    t = next((x for x in load_targets(db) if x["id"] == tid), None)
    if not t:
        raise RemoteError("this target does not exist any more")
    return t


def change(tid: str, **kw) -> None:
    """Changes one target without losing what somebody saved in the meantime."""
    with LOCK, connect() as db:
        l = load_targets(db)
        for t in l:
            if t["id"] == tid:
                t.update(kw)
        save_targets(db, [{k: v for k, v in t.items() if v is not None} for t in l])


def set_target(d: dict) -> dict:
    with LOCK, connect() as db:
        l = load_targets(db)
        old = next((x for x in l if x["id"] == d.get("id")), None)
        if d.get("id") and not old:
            raise RemoteError("this target does not exist any more")
        if not old and len(l) >= MAX_TARGETS:
            raise RemoteError("there can be at most 20 targets")
        t = targets.clean(d, old)
        t["name"] = next(n for i in range(1, 99) if (n := t["name"] + (f" {i}" if i > 1 else "")) not in [x["name"] for x in l if x is not old])
        save_targets(db, [t if x is old else x for x in l] if old else [*l, t])
    return t


def clean(d: dict, old: dict) -> dict:
    try:
        o = {"enabled": bool(d["enabled"]), "weekday": int(d["weekday"]), "time": str(d["time"]), "keep": int(d["keep"]), "keep_days": int(d["keep_days"]), "verify": str(d["verify"]), "log": bool(d["log"])}
    except (KeyError, TypeError, ValueError):
        raise RemoteError("enter whole numbers") from None
    if not re.fullmatch(r"([01]\d|2[0-3]):[0-5]\d", o["time"]) or not -1 <= o["weekday"] <= 6:
        raise RemoteError("enter a valid time")
    if not 1 <= o["keep"] <= 1000 or not 0 <= o["keep_days"] <= 3650 or o["verify"] not in ("off", "after", "weekly"):
        raise RemoteError("keep 1 to 1000 backups for at most 3650 days")
    pw = str(d.get("password") or "")
    if pw:
        if not 10 <= len(pw) <= 200 or re.search(r"[\x00-\x1f\x7f]", pw):
            raise RemoteError("the password of backups needs 10 to 200 characters on one line")
        try:
            same = old["password"] and dhcp.unseal(old["password"]) == pw
        except RouterError:                                      # sealed with another key, the new one simply replaces it
            same = False
        o |= {k: old[k] for k in ("password", "old_password", "hint")} if same else {"password": dhcp.seal(pw), "old_password": old["password"], "hint": pw[-2:]}
    else:
        o |= {k: old[k] for k in ("password", "old_password", "hint")}
    return o


def password(s: dict) -> str:
    if not s["password"]:
        raise RemoteError("set the password of backups first, nothing leaves this server unlocked")
    try:
        return dhcp.unseal(s["password"])
    except RouterError as e:
        raise RemoteError(str(e)) from None


# ------------------------------------------------------------------- the lock

def openssl(args: list[str], pw: str) -> str:
    """Runs `openssl enc` with the password in a pipe, so that it is never on a command line or in the environment."""
    r, w = os.pipe()
    try:
        os.write(w, pw.encode() + b"\n")
        os.close(w)
        p = subprocess.run(["openssl", "enc", *args, *CIPHER, "-pass", f"fd:{r}"], pass_fds=(r,), stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=3 * 3600)
    except FileNotFoundError:
        raise RemoteError("a program is missing on this server: openssl") from None
    finally:
        os.close(r)
    return "" if p.returncode == 0 else p.stderr.strip()[:300] or "openssl failed"


def lock(src: str, dst: str, pw: str) -> None:
    if e := openssl(["-e", "-salt", "-in", src, "-out", dst], pw):
        raise RemoteError(f"the backup could not be locked: {e}")
    with open(dst, "rb") as f:
        if f.read(8) != b"Salted__":
            raise RemoteError("the backup could not be locked: wrong header")


def is_locked(p: str) -> bool:
    with open(p, "rb") as f:
        return f.read(8) == b"Salted__"


def unlock(src: str, dst: str, passwords: list[str]) -> str:
    for pw in dict.fromkeys(p for p in passwords if p):
        if not openssl(["-d", "-in", src, "-out", dst], pw):
            with open(dst, "rb") as f:
                if f.read(2) == b"\x1f\x8b":
                    return pw
    raise RemoteError("the password does not open this backup, or the file is damaged")


def sha_file(p: str) -> str:
    with open(p, "rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


# --------------------------------------------------------------------- building

def tables(db: DB) -> dict[str, list[str]]:
    out: dict = {}
    for r in db.q("SELECT table_name AS t, column_name AS c FROM information_schema.columns WHERE table_schema=DATABASE() ORDER BY table_name, ordinal_position"):
        out.setdefault(r["t"], []).append(r["c"])
    out.pop("sessions", None)
    return out


def _out(v):
    if isinstance(v, bytes):
        return {"b": base64.b64encode(v).decode()}
    return v if v is None or isinstance(v, (int, float, str)) else str(v)


def dump(path: str, log: bool) -> dict[str, int]:
    """All tables as lines of JSON, read in one transaction. They do not depend on the version of MariaDB."""
    counts: dict = {}
    with connect() as db, gzip.open(path, "wt", encoding="utf-8", compresslevel=6) as f:
        t = {k: v for k, v in tables(db).items() if log or k not in QUERY_LOG}
        db.x("SET SESSION TRANSACTION ISOLATION LEVEL REPEATABLE READ")
        db.conn.commit()
        db.x("START TRANSACTION WITH CONSISTENT SNAPSHOT")
        for name, cols in t.items():
            f.write(json.dumps({"table": name, "columns": cols}) + "\n")
            n = 0
            with db.conn.cursor(SSCursor) as c:
                c.execute(f"SELECT {', '.join(f'`{x}`' for x in cols)} FROM `{name}`")
                for row in c:
                    f.write(json.dumps([_out(v) for v in row], ensure_ascii=False, separators=(",", ":")) + "\n")
                    n += 1
            counts[name] = n
    return counts


def space(need: int) -> None:
    if shutil.disk_usage(STATE).free < need + 100 * 2 ** 20:
        raise RemoteError("there is not enough free space on this server")


def own(p: str) -> str:
    """A command run by root leaves its files to the web application."""
    if os.geteuid() == 0:
        u = pwd.getpwnam(cfg.web_user)
        os.chown(p, u.pw_uid, u.pw_gid)
    return p


def workdir() -> str:
    os.makedirs(WORK, mode=0o700, exist_ok=True)
    own(WORK)
    d = f"{WORK}/{secrets.token_hex(8)}"
    os.mkdir(d, 0o700)
    return d


def pack_application(p: str) -> bool:
    """The installation package of the running version, so that a new server does not depend on a download."""
    try:
        with open(PACKAGE + "/aerie/__init__.py") as f:
            if f'"{__version__}"' not in f.read():
                return False
        with tarfile.open(p, "w:gz") as t:
            t.add(PACKAGE, folder(__version__))
        return True
    except OSError:
        return False


def build(d: str, s: dict, step=lambda *_: None) -> dict:
    """Creates the locked file with its two companions in the folder `d`."""
    pw = password(s)
    step("collect")
    try:
        agent.call("rndc", args=["sync"])                        # dynamic zones: journals go to the files
    except agent.AgentError:
        pass
    found = agent.call("backup_files")
    with connect() as db:
        size = db.one("SELECT COALESCE(SUM(data_length), 0) n FROM information_schema.tables WHERE table_schema=DATABASE()")["n"]
        one = lambda q: db.one(q)["n"]
        counts = {"zones": one("SELECT COUNT(*) n FROM zones WHERE type='master'"), "records": one("SELECT COUNT(*) n FROM records WHERE kind='record'"), "users": one("SELECT COUNT(*) n FROM users"),
                  "routers": one("SELECT COUNT(*) n FROM routers")}
    space(int(size) * 2 + 3 * sum(f["size"] for f in found["files"]))
    now = datetime.now()
    base = f"aerie-{HOST}-{now:%Y%m%d-%H%M%S}"
    in_tar, plain, out = base + "/", d + "/plain.tar.gz", f"{d}/{base}.tar.gz.enc"
    step("database")
    rows = dump(d + "/database.jsonl.gz", s["log"])
    step("files")
    files = []
    with tarfile.open(plain, "w:gz", compresslevel=6) as t:
        def add(path, name):
            t.add(path, in_tar + name, recursive=False, filter=lambda i: (setattr(i, "mode", 0o600), setattr(i, "uname", "root"), setattr(i, "gname", "root"), setattr(i, "uid", 0), setattr(i, "gid", 0), i)[-1])
        for f in found["files"]:
            pos = 0
            with open(d + "/file", "wb") as o:
                while chunk := base64.b64decode(agent.call("backup_read", path=f["path"], pos=pos)["data"]):
                    o.write(chunk)
                    pos += len(chunk)
            files.append({**f, "size": pos, "sha": sha_file(d + "/file")})
            add(d + "/file", "files" + f["path"])
        extra = {}
        with open(d + "/file", "w") as o:
            o.write(found["system"])
        extra["system.txt"] = sha_file(d + "/file")
        add(d + "/file", "system.txt")
        if pack_application(d + "/file"):
            name = "package/" + package_name(__version__)
            extra[name] = sha_file(d + "/file")
            add(d + "/file", name)
        dhcp.seal("")                                            # creates the key when nothing has needed it yet
        add(d + "/database.jsonl.gz", "database.jsonl.gz")
        add(dhcp.KEY_FILE, "secret.key")
        m = {"format": 1, "app": "aerie", "version": __version__, "host": socket.gethostname(), "created": now.astimezone().isoformat(timespec="seconds"), "counts": counts,
             "database": {"sha": sha_file(d + "/database.jsonl.gz"), "rows": rows}, "key_sha": sha_file(dhcp.KEY_FILE), "files": files, "skipped": found["skipped"], "links": found["links"], "extra": extra, "site": site_name()}
        guide = restore_md(m, base + ".tar.gz.enc")
        for name, text in (("manifest.json", json.dumps(m, indent=1, ensure_ascii=False)), ("RESTORE.md", guide)):
            with open(d + "/file", "w") as o:
                o.write(text)
            add(d + "/file", name)
    for x in ("/file", "/database.jsonl.gz"):
        os.unlink(d + x)
    step("lock")
    lock(plain, out, pw)
    os.chmod(out, 0o600)
    os.unlink(plain)
    digest = sha_file(out)
    with open(out + ".sha256", "w") as f:
        f.write(f"{digest}  {os.path.basename(out)}\n")
    with open(f"{d}/{base}-RESTORE.md", "w") as f:
        f.write(guide)
    return {"name": os.path.basename(out), "size": os.path.getsize(out), "sha": digest, "manifest": m, "files": [f"{base}-RESTORE.md", os.path.basename(out) + ".sha256", os.path.basename(out)]}


def site_name() -> str:
    """The name of the web, asked from its nginx site by the helper; the page is usually opened with it."""
    try:
        text = base64.b64decode(agent.call("backup_read", path=agent.WEB_FILES[1])["data"]).decode("utf-8", "replace")
    except (agent.AgentError, OSError):
        return ""
    m = re.search(r"^\s*server_name\s+([A-Za-z0-9.-]+)", text, re.M)
    return m[1] if m else ""


def restore_md(m: dict, name: str) -> str:
    c, plain = m["counts"], name.removesuffix(".enc")
    base, v = plain.removesuffix(".tar.gz"), m["version"]
    have = {f["path"] for f in m.get("files", [])}
    host = f"HOST={m['site']} " if m.get("site") else ""
    fw = [n for n in ("iptables", "ip6tables") if f"/etc/sysconfig/{n}" in have]
    firewall = ("The old server used iptables. Look into the files first, they can name addresses and interfaces of the old server:\n\n```\ndnf -y install iptables-services\n" + "".join(f"cp files/etc/sysconfig/{n} /etc/sysconfig/\n" for n in fw)
                + f"systemctl disable --now firewalld\nsystemctl enable --now {' '.join(fw)}\nsystemctl restart {' '.join(fw)}\n```" if fw else
                "```\nfirewall-cmd --permanent --add-service=dns --add-service=http --add-service=https\nfirewall-cmd --reload\n```\n\nRules of your own are in `files/etc/firewalld` or `files/etc/nftables`.")
    missing = "".join(f"\n- `{p}`" for p in m.get("skipped", []))
    links = "".join(f"ln -sfn {shlex.quote(to)} {shlex.quote(p)}\n" for p, to in m.get("links", []))
    links = f"The old server had these links in the configuration of DNS, create them again:\n\n```\n{links}```\n\n" if links else ""
    package = any(k.startswith("package/") for k in m.get("extra", {"package/": ""}))
    return f"""# How to put this backup back

- **Backup:** `{name}`
- **Server:** `{m['host']}`, Aerie {v}, created {m['created']}
- **Holds:** {c['zones']} primary zones, {c['records']} records, {c['users']} users, {c['routers']} routers

You need the **password of the backups**. It is not in this file and nobody can open the backup without it.

**In it:** the whole database of Aerie (users, settings, history, IP plan, routers, targets of backups, the connection to Webglobe with the last read public records and their history; restoring writes nothing to Webglobe), the key that opens stored passwords, the certificate of the web, the whole BIND configuration with all zones and keys, the installation package of Aerie, and the settings of the server (network, firewall, name resolution, cron, nginx, SSH service, system services) with the list of its packages.

**Not in it:** programs of the system, which are installed again, log files, private keys of the SSH service, and accounts of the system with their passwords.
{f"{chr(10)}**These files could not be stored, copy them yourself:**{chr(10)}{missing}{chr(10)}" if missing else ""}
## 1. The server still works

In the web open **Backups** and choose **Restore from a file**, or **Backups there** at the target where the backups are. The current state is saved first.

## 2. A new server

All commands run as root on AlmaLinux 9 or another Enterprise Linux 9.

Copy the backup to an empty folder and open it. `openssl` asks for the password:

```
sha256sum -c {name}.sha256
openssl enc -d {' '.join(CIPHER)} -in {name} | tar xz
cd {base}
```

Give the server its name and network. Addresses, routes, disks, services and packages of the old server are listed in `system.txt`, its settings are in `files/etc`:

```
hostnamectl set-hostname {m['host']}
less system.txt
ls files/etc/NetworkManager/system-connections files/etc/sysconfig
```

Install BIND and Aerie. {"The package is in the backup, only system packages and Python libraries are downloaded" if package else f"Download `{package_name(v)}` into the folder `package` first"}:

```
dnf -y install bind bind-utils tar
systemctl enable --now named
tar xzf package/{package_name(v)} -C /root
{host}bash /root/{folder(v)}/install.sh
```

{links}Put the data back. The command asks for the password, shows what the backup holds and asks once more:

```
aerie restore ../{name}
```

Open the firewall.

{firewall}

Check the result:

```
named-checkconf -z /etc/named.conf
systemctl status named aerie-web
aerie status
```

Sign in with the names and passwords from the time of the backup. A forgotten one is replaced with `aerie passwd NAME`.

## 3. Settings of the server

They belong to one machine, so a restore never writes them. Compare them and take what you need, for example your own cron jobs, `chrony.conf`, `resolv.conf`, or changes of `aerie.toml` and of the nginx site:

```
diff -r files/etc /etc 2>/dev/null | less
```

## Only one part

`aerie restore FILE --only app` puts back users, settings and history, `--only dns` BIND with its zones, `--only web` the certificate. It can be repeated.

## DNS alone, without Aerie

Copy `files/etc/named*`, `files/etc/rndc.key` and `files/var/named` to the same places, set the owner back (`chown -R root:named /etc/named* /var/named`), run `restorecon -R /etc/named* /var/named` and `named-checkconf -z`, and start `named`.
Owners and modes of all files are in `manifest.json`. The database is in `database.jsonl.gz`, one JSON line per row.

## What a restore does

What is on the server is saved first, locked with the same password, into `{BEFORE}`, the last three are kept. BIND is stopped, the files are replaced and checked, and BIND starts. When it refuses them, the previous files come back.
"""


def guide() -> dict:
    now, f = datetime.now(), agent.call("backup_files")
    with connect() as db:
        one = lambda q: db.one(q)["n"]
        c = {"zones": one("SELECT COUNT(*) n FROM zones WHERE type='master'"), "records": one("SELECT COUNT(*) n FROM records WHERE kind='record'"), "users": one("SELECT COUNT(*) n FROM users"), "routers": one("SELECT COUNT(*) n FROM routers")}
    return {"text": restore_md({"host": socket.gethostname(), "version": __version__, "created": now.astimezone().isoformat(timespec="seconds"), "counts": c, "site": site_name(), **{k: f[k] for k in ("files", "skipped", "links")}}, f"aerie-{HOST}-{now:%Y%m%d-%H%M%S}.tar.gz.enc")}


# ---------------------------------------------------------------------- sending

def moment(name: str) -> datetime | None:
    m = NAME.fullmatch(name)
    try:
        return datetime.strptime(m[2], "%Y%m%d-%H%M%S") if m else None
    except ValueError:
        return None


def backups_in(files: list[dict], host: str | None = None) -> list[dict]:
    """Backups among the files of a folder, the newest first."""
    out = [{**f, "at": at, "host": NAME.fullmatch(f["name"])[1]} for f in files if (at := moment(f["name"]))]
    return sorted([x for x in out if host in (None, x["host"])], key=lambda x: x["at"], reverse=True)


def surplus(files: list[dict], s: dict, sent: str, now: datetime | None = None) -> list[str]:
    """Which files the retention deletes: only backups of this server, never the newest one or the one just sent."""
    now, own = now or datetime.now(), backups_in(files, HOST)
    gone = [x["name"] for i, x in enumerate(own) if i and x["name"] != sent and (i >= s["keep"] or s["keep_days"] and (now - x["at"]).days >= s["keep_days"])]
    have = {f["name"] for f in files}
    return [f for n in gone for f in (n, n + ".sha256", n.removesuffix(".tar.gz.enc") + "-RESTORE.md") if f in have]


def send(t: dict, d: str, b: dict, s: dict) -> dict:
    began, tr, r = time.time(), None, {"id": t["id"], "name": t["name"], "ok": False}
    try:
        tr = targets.transport(t)
        tr.open()
        for f in b["files"]:
            tr.put(f"{d}/{f}", f)
        there = tr.list()
        if next((x["size"] for x in there if x["name"] == b["name"]), -1) != b["size"]:
            raise TargetError("the file on the server has a different size than the sent one")
        r["ok"] = True
        try:
            gone = surplus(there, s, b["name"])
            for n in gone:
                tr.delete(n)
            r["deleted"] = sum(n.endswith(".enc") for n in gone)
        except Exception as e:                                   # noqa: BLE001  the backup itself is there
            r["warning"] = targets.reason(e)
    except Exception as e:                                       # noqa: BLE001
        r["error"] = targets.reason(e)
    finally:
        if tr:
            try:
                tr.close()
            except Exception:                                    # noqa: BLE001
                pass
    r["secs"] = round(time.time() - began, 1)
    change(t["id"], last={"at": int(time.time()), "ok": r["ok"], "error": r.get("error", ""), "size": b["size"]})
    return r


def note(key: str, item: dict, most: int) -> None:
    with LOCK, connect() as db:
        put(db, key, {"l": [item, *get(db, key, {"l": []})["l"]][:most]})


def audit(user: str, ip: str, action: str, detail: str = "") -> None:
    with connect() as db:
        db.audit(user, ip, action, detail[:1000])


def run(step, by: str = "", ip: str = "") -> dict:
    """One backup to every enabled target."""
    with connect() as db:
        s, l = get(db, "rbackup", DEFAULT), [t for t in load_targets(db) if t["enabled"]]
    if not l:
        raise RemoteError("add a target and turn it on first")
    began, d = time.time(), workdir()
    r = {"at": int(began), "by": by, "ok": False, "targets": []}
    try:
        b = build(d, s, step)
        r |= {"name": b["name"], "size": b["size"], "skipped": b["manifest"]["skipped"]}
        for i, t in enumerate(l):
            step("send", t["name"], i + 1, len(l))
            r["targets"].append(send(t, d, b, s))
        r["ok"] = all(x["ok"] for x in r["targets"])
        r["error"] = "; ".join(f"{x['name']}: {x['error']}" for x in r["targets"] if not x["ok"])
    except Exception as e:                                       # noqa: BLE001
        r["error"] = str(e) if isinstance(e, RemoteError) else targets.reason(e)
    finally:
        shutil.rmtree(d, ignore_errors=True)
    r["secs"] = round(time.time() - began, 1)
    note("rbackup_runs", r, 60)
    audit(by or "aerie", ip, "remote.backup" if r["ok"] else "remote.backup.failed", r.get("name", "") + (" " + r["error"] if r["error"] else ""))
    return r


# ------------------------------------------------------- opening, trying, restoring

def unpack(src: str, dst: str) -> dict:
    """Unpacks into an empty folder. Nothing but the expected regular files is accepted, and every one must match the manifest."""
    os.mkdir(dst, 0o700)
    total, names = 0, set()
    try:
        with tarfile.open(src, "r:gz") as t:
            top = None
            for m in t:
                parts = m.name.split("/")
                top = top or parts[0]
                if not m.isreg() or m.name.startswith("/") or parts[0] != top or any(p in ("", ".", "..") for p in parts) or "\\" in m.name or "\0" in m.name or m.name in names:
                    raise RemoteError("the backup contains something that does not belong there, it was not used")
                rel = "/".join(parts[1:])
                if rel not in ("manifest.json", "RESTORE.md", "secret.key", "database.jsonl.gz") and not rel.startswith("files/") and not EXTRA.fullmatch(rel):
                    raise RemoteError("the backup contains something that does not belong there, it was not used")
                total += m.size
                if total > MAX_FILE:
                    raise RemoteError("the backup is too large")
                space(m.size)
                names.add(m.name)
                p = f"{dst}/{rel}"
                os.makedirs(os.path.dirname(p), mode=0o700, exist_ok=True)
                with t.extractfile(m) as a, open(p, "xb") as b:
                    shutil.copyfileobj(a, b, 1 << 20)
        with open(dst + "/manifest.json") as f:
            man = json.load(f)
        if man["app"] != "aerie" or man["format"] != 1:
            raise RemoteError("this is not a backup of Aerie")
        for p, want in [("database.jsonl.gz", man["database"]["sha"]), ("secret.key", man["key_sha"]), *man.get("extra", {}).items(), *[("files" + f["path"], f["sha"]) for f in man["files"]]]:
            if sha_file(f"{dst}/{p}") != want:
                raise RemoteError("the backup is damaged, a file does not match its checksum")
        if len(names) != len(man["files"]) + len(man.get("extra", {})) + 4:
            raise RemoteError("the backup contains something that does not belong there, it was not used")
        number(man["version"])
        return man
    except (tarfile.TarError, EOFError, OSError, KeyError, TypeError, ValueError, AttributeError, ReleaseError) as e:
        if isinstance(e, RemoteError):
            raise
        raise RemoteError("the backup is damaged") from None


def read_db(path: str):
    """Yields (table, columns, row) for every row and (table, columns, None) at the start of each table."""
    with gzip.open(path, "rt", encoding="utf-8") as f:
        table = cols = None
        for line in f:
            o = json.loads(line)
            if isinstance(o, dict):
                table, cols = str(o["table"]), [str(c) for c in o["columns"]]
                if not all(re.fullmatch(r"\w{1,64}", x) for x in (table, *cols)):
                    raise RemoteError("the backup is damaged")
                yield table, cols, None
            else:
                yield table, cols, [base64.b64decode(v["b"]) if isinstance(v, dict) else v for v in o]


def check_db(d: str, man: dict, count: bool = True) -> dict:
    """Reads the whole database of the backup: does it have an administrator, does the key open the stored passwords, which primary zones are in which files."""
    rows, admin, opens, sealed_n, zones, paths = {}, 0, True, 0, [], {}
    with open(d + "/secret.key", "rb") as f:
        key = Fernet(f.read())
    for table, cols, row in read_db(d + "/database.jsonl.gz"):
        if row is None:
            rows[table] = 0
            continue
        rows[table] += 1
        r = dict(zip(cols, row, strict=True))
        if table == "users" and r["role"] == "admin" and r["active"]:
            admin += 1
        if table == "files":
            paths[r["id"]] = r["path"]
        if table == "zones" and r["type"] == "master" and r["file_id"]:
            zones.append((r["name"], r["klass"], r["file_id"]))
        sealed = [r["secret"]] if table == "routers" else re.findall(r"gAAAAA[A-Za-z0-9_=-]+", r["v"]) if table == "settings" and r["k"].startswith("rbackup") else []
        for x in filter(None, sealed):
            sealed_n += 1
            try:
                key.decrypt(x.encode())
            except InvalidToken:
                opens = False
    same = rows == man["database"]["rows"]
    if count and not same:
        raise RemoteError("the database in the backup is not complete")
    return {"admin": admin, "opens": opens, "sealed": sealed_n, "same": same, "tables": len(rows), "rows": sum(rows.values()), "zones": [(n, k, paths[f]) for n, k, f in zones if f in paths]}


def check_zones(d: str, zones: list) -> int:
    """BIND reads every primary zone from the files of the backup."""
    n = 0
    for name, klass, path in zones:
        p = f"{d}/files{path}"
        if not os.path.isfile(p):
            raise RemoteError(f"this zone is not in the backup: {name}")
        with open(p, "rb") as f:
            if b"\0" in f.read(64) or name.startswith("-"):      # a compiled zone, BIND checks it when it starts
                continue
        r = subprocess.run([cfg.checkzone, "-q", "-c", klass, "-i", "none", "-k", "ignore", "-n", "ignore", "-m", "ignore", "-r", "ignore", "-M", "ignore", "-S", "ignore", "-w", os.path.dirname(p), name, p],
                           capture_output=True, text=True, timeout=300)
        if r.returncode:
            raise RemoteError(f"BIND cannot read this zone: {name}")
        n += 1
    return n


def check_config(d: str) -> None:
    try:
        with open(d + "/files/etc/aerie/aerie.toml", "rb") as f:
            tomllib.load(f)
    except (OSError, tomllib.TOMLDecodeError):
        raise RemoteError("the configuration of Aerie in the backup cannot be read") from None
    if not os.path.isfile(f"{d}/files{cfg.named_conf}"):
        raise RemoteError("the configuration of BIND is not in the backup")


def passwords(extra: str = "") -> list[str]:
    with connect() as db:
        s = get(db, "rbackup", DEFAULT)
    out = [extra]
    for k in ("password", "old_password"):
        try:
            out.append(dhcp.unseal(s[k]) if s[k] else "")
        except RouterError:
            pass
    return out


def fetch(t: dict, name: str, d: str) -> str:
    """Copies one backup from a target and compares it with its checksum file."""
    if not NAME.fullmatch(name):
        raise RemoteError("backup not found")
    tr, p = targets.transport(t), f"{d}/{name}"
    try:
        tr.open()
        there = {f["name"]: f["size"] for f in tr.list()}
        if name not in there:
            raise RemoteError("backup not found")
        space(there[name] * 3)
        tr.get(name, p)
        if name + ".sha256" in there:
            tr.get(name + ".sha256", p + ".sha256")
            with open(p + ".sha256") as f:
                if f.read(64) != sha_file(p):
                    raise RemoteError("the backup is damaged, a file does not match its checksum")
    finally:
        tr.close()
    return p


def listing(t: dict) -> list[dict]:
    tr = targets.transport(t)
    try:
        tr.open()
        return [{"name": x["name"], "size": x["size"], "host": x["host"], "own": x["host"] == HOST, "at": x["at"].astimezone().isoformat(timespec="seconds")} for x in backups_in(tr.list())]
    except Exception as e:                                       # noqa: BLE001
        raise RemoteError(targets.reason(e)) from None
    finally:
        tr.close()


def erase(t: dict, name: str) -> None:
    """Deletes one stored backup with its two companions."""
    if not NAME.fullmatch(name):
        raise RemoteError("backup not found")
    tr = targets.transport(t)
    try:
        tr.open()
        there = {f["name"] for f in tr.list()}
        if name not in there:
            raise RemoteError("backup not found")
        for f in (name, name + ".sha256", name.removesuffix(".tar.gz.enc") + "-RESTORE.md"):
            if f in there:
                tr.delete(f)
    except RemoteError:
        raise
    except Exception as e:                                       # noqa: BLE001
        raise RemoteError(targets.reason(e)) from None
    finally:
        tr.close()


def verify(step, tid: str = "", name: str = "", by: str = "", ip: str = "") -> dict:
    """Reads a backup back and goes through everything a restore needs, without changing anything."""
    with connect() as db:
        l = load_targets(db)
    t = next((x for x in l if x["id"] == tid), None) if tid else next((x for x in l if x["enabled"]), None)
    if not t:
        raise RemoteError("add a target and turn it on first")
    d = workdir()
    r = {"at": int(time.time()), "target": t["name"], "name": name, "ok": False, "checks": [], "by": by}
    done = lambda k, said="": r["checks"].append({"k": k, "ok": True, "said": said})
    at = "fetch"
    try:
        step("fetch", t["name"])
        if not name:
            tr = targets.transport(t)
            try:
                tr.open()
                own = backups_in(tr.list(), HOST)
            finally:
                tr.close()
            if not own:
                raise RemoteError("there is no backup of this server yet")
            r["name"] = name = own[0]["name"]
        p = fetch(t, name, d)
        r["size"] = os.path.getsize(p)
        done("fetch", str(r["size"]))
        at = "open"
        step("open")
        unlock(p, d + "/plain", passwords())
        done("open")
        at = "files"
        step("check")
        man = unpack(d + "/plain", d + "/x")
        done("files", str(len(man["files"])))
        at = "database"
        c = check_db(d + "/x", man, False)
        done("database", f"{c['tables']} / {c['rows']}")
        at = "rows"
        if not c["same"]:
            raise RemoteError("the database in the backup is not complete")
        done("rows")
        at = "admin"
        if not c["admin"]:
            raise RemoteError("no active administrator is in the backup")
        done("admin", str(c["admin"]))
        at = "key"
        if not c["opens"]:
            raise RemoteError("the key in the backup does not open the stored passwords")
        done("key", str(c["sealed"]))
        at = "config"
        check_config(d + "/x")
        done("config")
        at = "zones"
        done("zones", str(check_zones(d + "/x", c["zones"])))
        if any(k.startswith("package/") for k in man.get("extra", {})):
            done("package", man["version"])
        r |= {"ok": True, "created": man["created"]}
    except Exception as e:                                       # noqa: BLE001
        r["error"] = str(e) if isinstance(e, RemoteError) else targets.reason(e)
        r["checks"].append({"k": at, "ok": False, "said": r["error"]})
    finally:
        shutil.rmtree(d, ignore_errors=True)
    note("rbackup_verified", r, 30)
    audit(by or "aerie", ip, "remote.verify" if r["ok"] else "remote.verify.failed", f"{name} {r.get('error', '')}".strip())
    return r


def verify_sent(r: dict, by: str = "", ip: str = "") -> dict:
    """The test of a backup that was just sent, when the settings ask for one after every backup. The weekly one is started by the schedule."""
    with connect() as db:
        s, l = get(db, "rbackup", DEFAULT), load_targets(db)
    got = {x["id"] for x in r["targets"] if x["ok"]}
    t = next((t for t in l if t["id"] in got), None)
    if t and s["verify"] == "after":
        JOB.update(kind="verify", of=len(STEPS["verify"]))
        r["verified"] = verify(lambda k, what="", *_: JOB.update(step=k, n=STEPS["verify"].index(k), what=what), t["id"], r["name"], by, ip)
    return r


def inspect(step, tid: str = "", name: str = "", upload: str = "", pw: str = "") -> dict:
    sid = secrets.token_hex(8) if tid else upload
    try:
        return _inspect(step, sid, tid, name, pw)
    except BaseException:
        if tid:
            drop(sid)                                            # an uploaded file stays for another try with the right password
        raise


def _inspect(step, sid: str, tid: str, name: str, pw: str) -> dict:
    """Opens a backup and shows what it holds. The unpacked files wait for the confirmation of the restore."""
    forget_staged()
    if tid:
        with connect() as db:
            t = find(db, tid)
        d = workdir()
        STAGED[sid] = {"dir": d, "at": time.time()}
        step("fetch", t["name"])
        src = fetch(t, name, d)
    else:
        if sid not in STAGED:
            raise RemoteError("the file is not here any more, choose it again")
        d = STAGED[sid]["dir"]
        src, name = d + "/upload", STAGED[sid].get("name", "")
    step("open")
    if is_locked(src):
        unlock(src, d + "/plain", passwords(pw))
    else:
        shutil.copyfile(src, d + "/plain")
    step("check")
    shutil.rmtree(d + "/x", ignore_errors=True)
    man = unpack(d + "/plain", d + "/x")
    os.unlink(d + "/plain")
    c = check_db(d + "/x", man)
    STAGED[sid] |= {"man": man, "name": name, "at": time.time()}
    return {"id": sid, "name": name, "admin": bool(c["admin"]), "opens": c["opens"], "skipped": man.get("skipped", []), "newer": number(man["version"]) > number(__version__), "query_log": "qlog" in man["database"]["rows"], **{k: man[k] for k in ("version", "host", "created", "counts")},
            "files": {k: sum(f["kind"] == k for f in man["files"]) for k in ("dns", "web", "system")}}


def drop(sid: str) -> None:
    if v := STAGED.pop(sid, None):
        shutil.rmtree(v["dir"], ignore_errors=True)


def forget_staged() -> None:
    """Prepared files stay an hour, at most three of them."""
    l = sorted(STAGED, key=lambda k: STAGED[k]["at"], reverse=True)
    for i, k in enumerate(l):
        if i >= 3 or time.time() - STAGED[k]["at"] > 3600:
            drop(k)


def upload(d: dict) -> dict:
    """A file from the browser in pieces, so that no limit of a web server gets in the way."""
    sid = str(d.get("id") or "")
    if not sid:
        forget_staged()
        sid = secrets.token_hex(8)
        STAGED[sid] = {"dir": workdir(), "at": time.time(), "name": re.sub(r"[^\w.-]", "_", str(d.get("name", "")))[:200]}
    if sid not in STAGED:
        raise RemoteError("the file is not here any more, choose it again")
    data, p = base64.b64decode(str(d["data"]), validate=True), STAGED[sid]["dir"] + "/upload"
    if (os.path.getsize(p) if os.path.exists(p) else 0) != int(d["pos"]):
        raise RemoteError("the file did not arrive complete, try again")
    if int(d["pos"]) + len(data) > MAX_FILE:
        raise RemoteError("the backup is too large")
    space(len(data) * 3)
    with open(p, "ab") as f:
        f.write(data)
    STAGED[sid]["at"] = time.time()
    return {"id": sid}


def load_db(db: DB, path: str, by: str) -> None:
    """Replaces the rows of all tables inside the current transaction. Tables missing in the backup stay as they are."""
    have = tables(db)
    mine = db.q("SELECT s.* FROM sessions s JOIN users u ON u.id=s.user_id WHERE u.name=%s", by)
    db.x("SET foreign_key_checks=0")
    batch: list = []
    sql, use = "", []

    def flush():
        if batch:
            db.many(sql, batch)
            batch.clear()
    for table, cols, row in read_db(path):
        if row is None:
            flush()
            use = [i for i, c in enumerate(cols) if c in have.get(table, [])]
            if use:
                db.x(f"DELETE FROM `{table}`")
                sql = f"INSERT INTO `{table}` ({', '.join(f'`{cols[i]}`' for i in use)}) VALUES ({', '.join(['%s'] * len(use))})"
        elif use:
            batch.append([row[i] for i in use])
            if len(batch) >= 200 or sum(len(v) for v in batch[-1] if isinstance(v, (str, bytes))) > 1 << 20:
                flush()
    flush()
    db.x("DELETE FROM sessions")
    # who runs the restore stays signed in, when the backup knows the same administrator
    if me := db.one("SELECT id FROM users WHERE name=%s AND active AND role='admin'", by):
        for x in mine:
            db.x("INSERT INTO sessions (token, user_id, ip, agent, created, seen) VALUES (%s,%s,%s,%s,%s,%s)", x["token"], me["id"], x["ip"], x["agent"], x["created"], x["seen"])
    db.x("SET foreign_key_checks=1")


def replace_key(data: bytes) -> None:
    tmp = dhcp.KEY_FILE + ".new"
    with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.replace(own(tmp), dhcp.KEY_FILE)


def save_before(s: dict) -> str:
    """The current state in a folder of this server before a restore; the last three are kept."""
    d = workdir()
    try:
        # without a password it is locked with a random one that is kept next to it, both readable only for this application
        pw = "" if s["password"] else secrets.token_urlsafe(24)
        b = build(d, {**s, "log": False, "password": s["password"] or dhcp.seal(pw)})
        os.makedirs(BEFORE, mode=0o700, exist_ok=True)
        own(BEFORE)
        shutil.move(f"{d}/{b['name']}", f"{BEFORE}/{b['name']}")
        own(f"{BEFORE}/{b['name']}")
        if pw:
            own(targets.write_secret(f"{BEFORE}/{b['name']}.password", pw + "\n"))
        old = sorted((n for n in os.listdir(BEFORE) if NAME.fullmatch(n)), key=lambda n: moment(n) or datetime.min, reverse=True)[3:]
        for n in old:
            for x in (n, n + ".password"):
                if os.path.exists(f"{BEFORE}/{x}"):
                    os.unlink(f"{BEFORE}/{x}")
        return f"{BEFORE}/{b['name']}"
    finally:
        shutil.rmtree(d, ignore_errors=True)


def restore(step, sid: str, parts: list[str], by: str, ip: str = "") -> dict:
    st = STAGED.get(sid)
    if not st or "man" not in st:
        raise RemoteError("the file is not here any more, choose it again")
    parts, man, x = [p for p in PARTS if p in parts], st["man"], st["dir"] + "/x"
    if not parts:
        raise RemoteError("choose what to put back")
    if number(man["version"]) > number(__version__):
        raise RemoteError("the backup was made by a newer version, update this application first")
    if "app" in parts and not check_db(x, man)["admin"]:
        raise RemoteError("no active administrator is in the backup")
    with connect() as db:
        s = get(db, "rbackup", DEFAULT)
    step("before")
    before = save_before(s)
    step("restore")
    files = [f for f in man["files"] if f["kind"] in parts and f["path"] not in agent.WEB_FILES]
    first = True
    for f in files:
        with open(f"{x}/files{f['path']}", "rb") as o:
            while (chunk := o.read(4 << 20)) or not f.get("sent"):
                agent.call("restore_put", path=f["path"], data=base64.b64encode(chunk).decode(), first=first)
                first, f["sent"] = False, True
    with open(dhcp.KEY_FILE, "rb") as f:                          # it exists, the copy made above contains it
        old_key = f.read()
    changed: list = []
    with connect() as db:
        try:
            if "app" in parts:
                # newer MariaDB refuses to change rows that others wrote after the snapshot, and the query log is written all the time
                db.x("SET SESSION TRANSACTION ISOLATION LEVEL READ COMMITTED")
                db.conn.commit()
                for again in (True, True, False):
                    try:
                        load_db(db, x + "/database.jsonl.gz", by)
                        break
                    except pymysql.err.OperationalError as e:
                        db.conn.rollback()
                        if not again or e.args[0] not in (1020, 1205, 1213):
                            raise
                        time.sleep(1)
                put(db, "rbackup_state", {**STATUS, "last": datetime.now().isoformat()})
                with open(x + "/secret.key", "rb") as f:
                    replace_key(f.read())
            if files:
                changed = agent.call("restore_apply", files=[{k: f[k] for k in ("path", "sha", "mode", "owner", "group")} for f in files])["changed"]
            db.conn.commit()
        except BaseException:
            db.conn.rollback()
            if "app" in parts:
                replace_key(old_key)
            raise
    step("load")
    problems = []
    try:
        with connect() as db:
            problems = core.sync(db, by, "restore", f"restored from {st['name']}"[:200])["problems"]
            db.audit(by, ip, "remote.restore", f"{st['name']} {','.join(parts)}")
    finally:
        drop(sid)
    return {"changed": changed, "before": before, "problems": problems, "parts": parts}


# ------------------------------------------------------------------------- jobs

STEPS = {"backup": ["collect", "database", "files", "lock", "send"], "download": ["collect", "database", "files", "lock"], "verify": ["fetch", "open", "check"], "fetch": ["fetch"],
         "inspect": ["fetch", "open", "check"], "restore": ["before", "restore", "load"]}


def start(kind: str, fn) -> dict:
    """One long task at a time; the page asks for its progress."""
    with JOB_LOCK:
        if JOB["running"]:
            raise RemoteError("another backup task is running, wait until it finishes")
        JOB.clear()
        JOB.update(running=True, kind=kind, id=secrets.token_hex(4), step="", n=0, of=len(STEPS[kind]), what="", began=int(time.time()))

    def step(k, what="", i=1, n=1):
        JOB.update(step=k, n=STEPS[kind].index(k) + (i - 1) / n if k in STEPS[kind] else JOB["n"], what=what)

    def work():
        try:
            JOB["result"] = fn(step)
        except Exception as e:                                   # noqa: BLE001
            JOB["error"] = str(e) if isinstance(e, (RemoteError, agent.AgentError)) else targets.reason(e) if isinstance(e, (OSError, TargetError, EOFError, subprocess.SubprocessError)) else f"internal error: {type(e).__name__}"
            if not isinstance(e, (RemoteError, TargetError, agent.AgentError)):
                import traceback
                traceback.print_exc()
        finally:
            JOB["running"] = False
    threading.Thread(target=work, daemon=True).start()
    return job()


def job() -> dict:
    return copy.copy(JOB)


def offer(step, tid: str = "", name: str = "") -> dict:
    """Prepares a file for the browser: a new backup, or one from a target."""
    d, sid = workdir(), secrets.token_hex(8)
    forget_staged()
    STAGED[sid] = {"dir": d, "at": time.time()}
    try:
        if tid:
            with connect() as db:
                t = find(db, tid)
            step("fetch", t["name"])
            fetch(t, name, d)
        else:
            with connect() as db:
                s = get(db, "rbackup", DEFAULT)
            name = build(d, s, step)["name"]
    except BaseException:
        drop(sid)
        raise
    STAGED[sid]["file"] = f"{d}/{name}"
    return {"id": sid, "name": name}


# --------------------------------------------------------------------- schedule

def following(s: dict, now: datetime) -> str | None:
    return (due(s, now) + timedelta(days=7 if s["weekday"] >= 0 else 1)).astimezone().isoformat(timespec="seconds") if s["enabled"] else None


def problem(runs: list, tried: list) -> bool:
    """The last backup or the last test went wrong; the menu shows it."""
    return bool(runs and not runs[0]["ok"] or tried and not tried[0]["ok"])


def trouble(db: DB) -> bool:
    return problem(get(db, "rbackup_runs", {"l": []})["l"], get(db, "rbackup_verified", {"l": []})["l"])


def view() -> dict:
    with connect() as db:
        s, st, l = get(db, "rbackup", DEFAULT), get(db, "rbackup_state", STATUS), load_targets(db)
        runs, tried = get(db, "rbackup_runs", {"l": []})["l"], get(db, "rbackup_verified", {"l": []})["l"]
    on = [t for t in l if t["enabled"]]
    return {"settings": {k: v for k, v in s.items() if k not in ("password", "old_password")} | {"locked": bool(s["password"])}, "targets": [targets.public(t) for t in l], "runs": runs, "verified": tried, "host": HOST,
            "next": following(s, datetime.now()) if on and s["password"] else None, "fails": st["fails"], "problem": problem(runs, tried), "now": datetime.now().strftime("%H:%M"), "zone": time.strftime("%Z"), "before": BEFORE, "ports": targets.PORTS, "job": job(), "tools": {t: bool(shutil.which(t)) for t in targets.TOOLS}, "local": targets.LOCAL}


def tick(now: datetime | None = None) -> bool:
    """Starts a due backup, or the weekly test. A failed backup is repeated after an hour and one interrupted by a restart runs again, both at most three times."""
    now = now or datetime.now()
    with connect() as db:
        s, st, l = get(db, "rbackup", DEFAULT), get(db, "rbackup_state", STATUS), load_targets(db)
        runs, tried = get(db, "rbackup_runs", {"l": []})["l"], get(db, "rbackup_verified", {"l": []})["l"]
    if not s["enabled"] or not s["password"] or not any(t["enabled"] for t in l) or JOB["running"]:
        return False
    plan = due(s, now).isoformat()
    if st["last"] >= plan:
        if s["verify"] != "weekly" or not any(r["ok"] for r in runs) or tried and time.time() - tried[0]["at"] < 7 * 86400 - 3600 or updating():
            return False
        start("verify", verify)
        return True
    if st["fails"] and time.time() - st["tried"] < 3600 or updating():
        return False
    begun = st["begun"] if st["due"] == plan else 0
    if begun - st["fails"] >= 3:                                 # it ends with the whole service every time, for example for lack of memory
        with connect() as db:
            put(db, "rbackup_state", {**STATUS, "last": now.isoformat(), "error": "the backup was interrupted three times"})
        note("rbackup_runs", {"at": int(time.time()), "by": "", "ok": False, "targets": [], "error": "the backup was interrupted three times", "secs": 0}, 60)
        return False
    with connect() as db:
        put(db, "rbackup_state", {**st, "due": plan, "begun": begun + 1})

    def work(step):
        r = run(step)
        fails = 0 if r["ok"] else st["fails"] + 1
        with connect() as db:
            put(db, "rbackup_state", {"last": now.isoformat() if r["ok"] or fails > 3 else st["last"], "error": r["error"], "tried": time.time(), "fails": 0 if fails > 3 else fails, "due": plan, "begun": begun + 1})
        return verify_sent(r)
    start("backup", work)
    return True


def scheduler() -> None:
    shutil.rmtree(WORK, ignore_errors=True)                      # left by an interrupted task
    while True:
        try:
            tick()
            forget_staged()
        except (RemoteError, pymysql.err.Error, agent.AgentError, OSError) as e:
            print("remote backup:", e, flush=True)
        except Exception as e:                                   # noqa: BLE001
            print("remote backup:", type(e).__name__, e, flush=True)
        time.sleep(30)


def restore_cli(path: str, parts: list[str], yes: bool, ask, password_file: str = "") -> int:
    """aerie restore FILE: the same steps as in the web, for an empty server."""
    pw = open(password_file).read().rstrip("\r\n") if password_file else ask("Password of the backup: ") if is_locked(path) else ""
    show = lambda k, *_: print({"open": "Opening", "check": "Checking", "before": "Saving the current state", "restore": "Putting the files and the database back", "load": "Loading DNS files"}.get(k, k), flush=True)
    d = workdir()
    STAGED["cli"] = {"dir": d, "at": time.time(), "name": os.path.basename(path)}
    try:
        os.symlink(os.path.abspath(path), d + "/upload")
        i = inspect(show, upload="cli", pw=pw)
        c = i["counts"]
        print(f"\nBackup of {i['host']}, Aerie {i['version']}, {i['created']}\n{c['zones']} primary zones, {c['records']} records, {c['users']} users, {c['routers']} routers\n"
              f"Will be replaced: {', '.join({'app': 'users, settings and history', 'dns': 'BIND configuration and zones', 'web': 'certificate of the web'}[p] for p in parts)}\n")
        if not yes and input("Type yes to continue: ").strip() != "yes":
            print("Nothing was changed.")
            return 1
        r = restore(show, "cli", parts, "root")
        print(f"\nDone, {len(r['changed'])} files were replaced. The state before the restore is in {r['before']}.")
        for p in r["problems"]:
            print(f"{p['path']}: {p['error']}")
        return 0
    finally:
        shutil.rmtree(d, ignore_errors=True)
