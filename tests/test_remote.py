"""Whole backups without a database: names, retention, checks of targets, the lock and hostile archives."""
import hashlib, io, json, os, sys, tarfile, tempfile
from datetime import datetime, timedelta
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
tmp = tempfile.mkdtemp()
os.environ["AERIE_STATE"], os.environ["AERIE_KEY"] = tmp, tmp + "/secret.key"
from aerie import agent, remote, targets, updates  # noqa: E402
from aerie.release import ReleaseError  # noqa: E402

fails = 0


def ok(name, v):
    global fails
    fails += not v
    print("ok  " if v else "FAIL", name)


def refused(fn, text="", err=(targets.TargetError, remote.RemoteError, agent.AgentError, ReleaseError)):
    try:
        fn()
    except err as e:
        return text in str(e)
    return False


# --- retention
now = datetime(2026, 5, 20, 12)
name = lambda t, host=remote.HOST: f"aerie-{host}-{t:%Y%m%d-%H%M%S}.tar.gz.enc"
files = [{"name": name(now - timedelta(days=i)), "size": 1} for i in range(6)]
files += [{"name": files[5]["name"] + ".sha256", "size": 1}, {"name": name(now - timedelta(days=900), "other"), "size": 1}, {"name": "notes.txt", "size": 1}, {"name": "aerie-x-20261399-000000.tar.gz.enc", "size": 1}]
gone = remote.surplus(files, {"keep": 3, "keep_days": 0}, files[0]["name"], now)
ok("only the count", sorted(gone) == sorted([files[i]["name"] for i in (3, 4, 5)] + [files[6]["name"]]))
ok("the sent one stays", files[5]["name"] not in remote.surplus(files, {"keep": 1, "keep_days": 1}, files[5]["name"], now))
ok("by age", remote.surplus(files, {"keep": 100, "keep_days": 4}, files[0]["name"], now) == [files[4]["name"], files[5]["name"], files[6]["name"]])
ok("the newest never goes", remote.surplus([{"name": name(now - timedelta(days=99)), "size": 1}], {"keep": 1, "keep_days": 1}, "", now) == [])

# --- targets
base = {"kind": "sftp", "host": "backup.example.net", "port": 22, "user": "bak", "path": "a/b", "password": "secret"}
t = targets.clean(base)
ok("password is sealed", "secret" not in json.dumps(t) and targets.secret(t, "password") == "secret" and "password" not in targets.public(t))
ok("password stays with the server", targets.clean({**base, "password": ""}, t)["password"] == t["password"])
ok("not with another one", refused(lambda: targets.clean({**base, "password": "", "host": "evil.example.net"}, t), "again"))
for bad in ({"host": "-oProxyCommand=id"}, {"host": "a b"}, {"user": "-l"}, {"path": "../x"}, {"path": 'a"b'}, {"path": "a;b"}, {"port": "x"}, {"kind": "scp", "path": "$(id)"}, {"kind": "smb", "share": "a/b"}, {"kind": "smb", "share": "x", "path": "!id"},
            {"kind": "local", "path": "relative"}, {"kind": "local", "path": "/"}, {"kind": "gopher"}, {"path": "a\nb"}, {"kind": "ftps", "check": "pin", "pin": "ab"}):
    ok(f"refused {bad}", refused(lambda: targets.clean({**base, **bad})))
ok("nothing mounted", refused(lambda: targets.transport({"kind": "folder", "path": tmp + "/none"}).open(), "mounted") or os.path.ismount("/tmp"))
agent.call = lambda op, **a: os.makedirs(a["path"], exist_ok=True)
r = targets.test({"kind": "local", "path": tmp + "/store"})
ok("folder", r["ok"] and r["steps"] == ["open", "write", "list", "read", "delete"] and os.listdir(tmp + "/store") == [])
for p in ("/etc/x", "/var/named/x", "/srv", "/usr/share/x", "/srv/../etc/x", "relative/x"):
    ok(f"folder {p} refused", refused(lambda: agent.op_folder({"path": p})))
for p, k in (("/etc/named.conf", "dns"), ("/var/named/x.zone", "dns"), ("/etc/aerie/tls/privkey.pem", "web"), ("/etc/shadow", ""), ("/etc/aerie/tls/../x", ""), ("/var/named/../../etc/shadow", ""), ("/etc/aerie/original/x", "system"), ("/etc/nginx/nginx.conf", "system"), ("/etc/firewalld/zones/public.xml", "system"), ("/etc/cron.d/../shadow", ""), ("/etc/ssh/ssh_host_ed25519_key", ""), ("/etc/sudoers", ""), ("/var/named/data/named.run", "")):
    ok(f"in a backup: {p}", agent.backup_kind(p) == k)

# --- lock
pw = "Correct horse 9 ěš"
open(tmp + "/a", "wb").write(b"\x1f\x8bdata" * 999)
remote.lock(tmp + "/a", tmp + "/a.enc", pw)
ok("locked", remote.is_locked(tmp + "/a.enc") and remote.unlock(tmp + "/a.enc", tmp + "/b", ["wrong", pw]) == pw and open(tmp + "/b", "rb").read() == open(tmp + "/a", "rb").read())
ok("wrong password", refused(lambda: remote.unlock(tmp + "/a.enc", tmp + "/b", ["wrong", ""]), "does not open"))

# --- archives
sha = lambda b: hashlib.sha256(b).hexdigest()
n = 0


def archive(change=lambda m: None, extra=(), top="x"):
    global n
    n += 1
    db, key, zone = b"db", b"key", b"zone\n"
    m = {"app": "aerie", "format": 1, "version": "1.8.0", "database": {"sha": sha(db)}, "key_sha": sha(key), "files": [{"path": "/var/named/x.zone", "sha": sha(zone)}]}
    change(m)
    p = f"{tmp}/t{n}"
    with tarfile.open(p, "w:gz") as t:
        for name, b, typ in [("database.jsonl.gz", db, None), ("secret.key", key, None), ("files/var/named/x.zone", zone, None), ("RESTORE.md", b"", None), ("manifest.json", json.dumps(m).encode(), None), *extra]:
            i = tarfile.TarInfo(name if name.startswith(("/", "y/")) else f"{top}/{name}")
            i.size = len(b)
            if typ:
                i.type, i.linkname, i.size = typ, "/etc/shadow", 0
            t.addfile(i, io.BytesIO(b))
    return p


ok("good archive", remote.unpack(archive(), f"{tmp}/o0")["format"] == 1)
for i, (what, a) in enumerate({
    "path up": dict(extra=[("../../etc/x", b"x", None)]), "absolute path": dict(extra=[("/etc/x", b"x", None)]), "another folder": dict(extra=[("y/files/x", b"x", None)]), "link": dict(extra=[("files/etc/l", b"", tarfile.SYMTYPE)]),
    "hard link": dict(extra=[("files/etc/l", b"", tarfile.LNKTYPE)]), "file twice": dict(extra=[("secret.key", b"other", None)]), "unknown file": dict(extra=[("run.sh", b"x", None)]), "file missing in the manifest": dict(extra=[("files/etc/x", b"x", None)]),
    "changed file": dict(change=lambda m: m["files"][0].update(sha="0" * 64)), "other application": dict(change=lambda m: m.update(app="x")), "newer format": dict(change=lambda m: m.update(format=2)), "manifest without parts": dict(change=lambda m: m.pop("files"))}.items(), 1):
    ok("refused: " + what, refused(lambda: remote.unpack(archive(**a), f"{tmp}/o{i}")))
ok("nothing outside", not os.path.exists("/etc/x"))
pack = "package/nsadmin-1.2.3.tar.gz"
ex = lambda b: lambda m: m.update(extra={"system.txt": sha(b"info"), pack: sha(b)})
both = [("system.txt", b"info", None), (pack, b"package", None)]
ok("system and package", remote.unpack(archive(ex(b"package"), both), f"{tmp}/e1")["extra"] and os.path.isfile(f"{tmp}/e1/{pack}"))
ok("refused: changed package", refused(lambda: remote.unpack(archive(ex(b"other"), both), f"{tmp}/e2")))
ok("refused: package missing", refused(lambda: remote.unpack(archive(ex(b"package"), both[:1]), f"{tmp}/e3")))
ok("refused: package not in the manifest", refused(lambda: remote.unpack(archive(extra=both), f"{tmp}/e4")))
ok("settings of the server are never restored", "system" not in agent.RESTORED and agent.backup_kind("/etc/hosts") == "system")
g = remote.restore_md({"counts": dict(zones=1, records=1, users=1, routers=0), "version": "1.2.3", "host": "h", "created": "c", "site": "ns.example.net", "files": [{"path": "/etc/sysconfig/iptables"}], "skipped": ["/etc/big"], "links": [["/var/named/a b", "/srv/x"]]}, "aerie-h-20260101-000000.tar.gz.enc")
ok("guide", all(x in g for x in ("HOST=ns.example.net bash /root/nsadmin-1.2.3/install.sh", "- `/etc/big`", "ln -sfn /srv/x '/var/named/a b'", "systemctl enable --now iptables\n")))

# --- schedule of updates
ok("schedule", updates.clean({"enabled": 1, "weekday": "0", "time": "06:40"}) == {"enabled": True, "weekday": 0, "time": "06:40"})
ok("bad time", refused(lambda: updates.clean({"enabled": 1, "weekday": 0, "time": "25:00"})))
s = remote.clean({"enabled": True, "weekday": -1, "time": "04:15", "keep": 30, "keep_days": 0, "verify": "weekly", "log": True, "password": "long enough password"}, remote.DEFAULT)
ok("settings", remote.password(s) == "long enough password" and s["hint"] == "rd")
ok("the previous password is kept", remote.dhcp.unseal(remote.clean({**s, "password": "another long password"}, s)["old_password"]) == "long enough password")
ok("an unchanged one is not doubled", remote.clean({**s, "password": "long enough password"}, s)["old_password"] == "")
sys.exit(bool(fails) and print(fails, "failed") is None)
