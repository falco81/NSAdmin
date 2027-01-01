"""Logic of /var/named/update: check, raise serials, reload BIND, load everything into the database."""
from __future__ import annotations

import argparse
import getpass
import glob
import os
import sys

from . import agent
from .config import cfg
from .zonefile import Zone, ZoneError

R, G, Y, B, D, N = ("\033[31m", "\033[32m", "\033[33m", "\033[1m", "\033[2m", "\033[0m") if sys.stdout.isatty() else ("",) * 6


def hold():
    """Keeps the web from loading the files while this script is in the middle of its work. Works without the database too."""
    try:
        from . import core, store
        st = store.connect()
        core.lock(st.__enter__(), 30)
        return st
    except Exception:                                           # noqa: BLE001
        return None


def main() -> int:
    held = hold() if os.geteuid() == 0 else None
    try:
        return work()
    finally:
        if held:
            held.__exit__(None, None, None)


def work() -> int:
    ap = argparse.ArgumentParser(prog="update", description="Raises zone serials, reloads BIND and synchronises the database.")
    ap.add_argument("-c", "--changed", action="store_true", help="raise the serial only in zones edited since their last serial")
    ap.add_argument("-n", "--no-bump", action="store_true", help="keep serials as they are")
    ap.add_argument("-m", "--message", default="", help="note stored in the change history")
    ap.add_argument("-q", "--quiet", action="store_true", help="print errors only")
    o = ap.parse_args()
    if os.geteuid() != 0:
        print("run this as root", file=sys.stderr)
        return 1
    say = (lambda *a: None) if o.quiet else print

    ok, lines = agent.checkconf()
    if not ok:
        print(f"{R}{B}Error in a zone or named.conf, nothing was changed and BIND was not reloaded:{N}", file=sys.stderr)
        print("\n".join("  " + l for l in lines), file=sys.stderr)
        return 1
    for l in lines:
        say(f"{Y}  {l}{N}")

    user = os.environ.get("SUDO_USER") or getpass.getuser()
    with agent.file_lock():
        only = None
        if o.changed:
            try:
                from . import core, store
                with store.connect() as db:
                    only = {d["path"] for d in core.drift(db, agent.snapshot())} | set(core.unraised(db))
            except Exception as e:                              # noqa: BLE001
                print(f"{Y}Database is not available ({e}), raising all serials.{N}", file=sys.stderr)
        snap = {f["path"]: f for f in agent.snapshot()["files"] if f["kind"] == "zone" and f["writable"]}
        if not o.no_bump:
            for path in sorted(glob.glob(cfg.zone_dir + "/*.rev") + glob.glob(cfg.zone_dir + "/*.zone")):
                if only is not None and path not in only or os.path.islink(path):
                    continue
                with open(path, "rb") as f:
                    text, enc = agent.decode(f.read())
                z = Zone(text, snap[path]["zone"] if path in snap else "unused.invalid")
                old = z.serial
                try:
                    new = z.bump_serial()
                except ZoneError as e:
                    print(f"{Y}{os.path.basename(path)}: {e}, skipped{N}", file=sys.stderr)
                    continue
                agent.write_atomic(path, z.text().encode(enc))
                say(f"  {os.path.basename(path):28} {D}{old}{N} {G}{new}{N}")
        r = agent.reload("all")
        if r["ok"]:
            say(f"{G}BIND reloaded.{N}")
        else:
            print(f"{R}BIND reload failed: {r['output']}{N}", file=sys.stderr)

        try:
            from . import core, store
            with store.connect() as db:
                res = core.sync(db, user, "manual", o.message, agent.snapshot())
            say(f"{G}Database synchronised{N} ({len(res['changed'])} files).")
            for p in res["problems"]:
                say(f"{Y}  {p['path']}: {p['error']}{N}")
        except Exception as e:                                  # noqa: BLE001
            print(f"{Y}DNS is fine, but the database was not updated: {e}\n"
                  f"Start mariadb and run this script again with --no-bump.{N}", file=sys.stderr)
            return 2 if r["ok"] else 1
    return 0 if r["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
