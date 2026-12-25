"""aerie: administration from the command line."""
import argparse
import getpass
import secrets
import sys

from . import __version__


def main() -> int:
    p = argparse.ArgumentParser(prog="aerie", description="Administration of the Aerie DNS console")
    p.add_argument("--version", action="version", version=__version__)
    s = p.add_subparsers(dest="cmd", required=True)
    s.add_parser("init", help="create or upgrade the database tables")
    u = s.add_parser("passwd", help="create a user or set a new password")
    u.add_argument("name")
    u.add_argument("--role", choices=["admin", "editor", "viewer"])
    u.add_argument("--random", action="store_true", help="generate the password and print it")
    s.add_parser("sync", help="load files into the database")
    s.add_parser("status", help="show differences between files and the database")
    r = s.add_parser("restore", help="put back a whole backup, also on a newly installed server")
    r.add_argument("file", help="aerie-*.tar.gz.enc")
    r.add_argument("--only", choices=["app", "dns", "web"], action="append", help="app: users, settings and history; dns: BIND configuration and zones; web: certificate of the web (default: all)")
    r.add_argument("--password-file", default="", help="read the password from a file instead of asking")
    r.add_argument("--yes", action="store_true", help="do not ask for a confirmation")
    a = p.parse_args()
    from . import agent, core, store
    from .web import hash_pw
    if a.cmd == "init":
        store.init_schema()
        return 0
    if a.cmd == "restore":
        from . import remote, targets
        try:
            return remote.restore_cli(a.file, a.only or list(remote.PARTS), a.yes, getpass.getpass, a.password_file)
        except (remote.RemoteError, targets.TargetError, agent.AgentError, OSError) as e:
            print(f"Error: {e}", file=sys.stderr)
            return 1
    with store.connect() as db:
        if a.cmd == "passwd":
            if a.random:
                pw = secrets.token_urlsafe(15)
            else:
                pw = getpass.getpass("New password: ")
                if len(pw) < 10 or pw != getpass.getpass("Again: "):
                    print("Passwords differ or are shorter than 10 characters.", file=sys.stderr)
                    return 1
            old = db.one("SELECT id FROM users WHERE name=%s", a.name)
            if old:
                db.x("UPDATE users SET password=%s, active=1 WHERE id=%s", hash_pw(pw), old["id"])
                db.x("DELETE FROM sessions WHERE user_id=%s", old["id"])
                if a.role:
                    db.x("UPDATE users SET role=%s WHERE id=%s", a.role, old["id"])
            else:
                db.x("INSERT INTO users (name, password, role) VALUES (%s,%s,%s)", a.name, hash_pw(pw), a.role or "admin")
            if a.random:
                print(pw)
        elif a.cmd == "sync":
            r = core.sync(db, getpass.getuser(), "manual", "", agent.snapshot())
            print(f"{len(r['changed'])} files updated")
            for x in r["problems"]:
                print(f"{x['path']}: {x['error']}", file=sys.stderr)
        elif a.cmd == "status":
            d = core.drift(db, agent.snapshot())
            for x in d:
                print(f"{x['state']:8} {x['path']}")
            print("in sync" if not d else f"{len(d)} files differ; run /var/named/update")
    return 0


if __name__ == "__main__":
    sys.exit(main())
