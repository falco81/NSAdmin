"""Backups of zone files and the BIND configuration, on a schedule, with daily, weekly and monthly retention."""
from __future__ import annotations

import io
import json
import os
import re
import tarfile
import threading
import time
from datetime import datetime, timedelta

from . import agent
from .store import DB, connect

DIR = os.environ.get("AERIE_BACKUPS", "/var/lib/aerie/backups")
NAME = re.compile(r"dns-(\d{8}-\d{6})-(auto|manual)\.tar\.gz")
DEFAULT = {"enabled": True, "weekday": -1, "time": "02:30", "daily": 7, "weekly": 4, "monthly": 6}   # weekday -1 is every day
LOCK = threading.Lock()


class BackupError(ValueError):
    pass


def get(db: DB, key: str, default: dict) -> dict:
    r = db.one("SELECT v FROM settings WHERE k=%s", key)
    return {**default, **(json.loads(r["v"]) if r else {})}


def put(db: DB, key: str, value: dict) -> None:
    db.x("REPLACE INTO settings (k, v) VALUES (%s,%s)", key, json.dumps(value))


def clean(d: dict) -> dict:
    try:
        o = {"enabled": bool(d["enabled"]), "weekday": int(d["weekday"]), "time": str(d["time"]), **{k: int(d[k]) for k in ("daily", "weekly", "monthly")}}
    except (KeyError, TypeError, ValueError):
        raise BackupError("enter whole numbers") from None
    if not re.fullmatch(r"([01]\d|2[0-3]):[0-5]\d", o["time"]) or not -1 <= o["weekday"] <= 6:
        raise BackupError("enter a valid time")
    if not all(0 <= o[k] <= 366 for k in ("daily", "weekly", "monthly")):
        raise BackupError("the number of copies must be between 0 and 366")
    if not o["daily"] + o["weekly"] + o["monthly"]:
        raise BackupError("keep at least one copy")
    return o


def archive() -> tuple[bytes, list[str]]:
    """Files exactly as they are on the disk now, with their original paths, and the ones that could not be read."""
    b, snap = io.BytesIO(), agent.call("snapshot")
    with tarfile.open(fileobj=b, mode="w:gz") as t:
        for f in snap["files"]:
            data = f["content"].encode(f["encoding"])
            i = tarfile.TarInfo(f["path"].lstrip("/"))
            i.size, i.mtime, i.mode = len(data), int(time.time()), 0o640 if f["kind"] == "conf" else 0o644
            t.addfile(i, io.BytesIO(data))
    return b.getvalue(), [p["path"] for p in snap["problems"]]


def path(name: str) -> str:
    if not NAME.fullmatch(name):
        raise BackupError("backup not found")
    return os.path.join(DIR, name)


def read(name: str) -> bytes:
    try:
        with open(path(name), "rb") as f:
            return f.read()
    except FileNotFoundError:
        raise BackupError("backup not found") from None


def items() -> list[dict]:
    try:
        names = os.listdir(DIR)
    except FileNotFoundError:
        return []
    out = [{"name": n, "at": datetime.strptime(m[1], "%Y%m%d-%H%M%S"), "auto": m[2] == "auto", "size": os.path.getsize(os.path.join(DIR, n))}
           for n in names if (m := NAME.fullmatch(n))]
    return sorted(out, key=lambda x: x["at"], reverse=True)


def keep(times: list[datetime], s: dict) -> dict[datetime, list[str]]:
    """Which backups stay: the newest one of each of the last N days, weeks and months that have any."""
    out: dict = {}
    for kind, period in (("daily", "%Y-%m-%d"), ("weekly", "%G-%V"), ("monthly", "%Y-%m")):
        seen: set = set()
        for t in sorted(times, reverse=True):
            p = t.strftime(period)
            if p not in seen and len(seen) < s[kind]:
                seen.add(p)
                out.setdefault(t, []).append(kind)
    return out


def create(auto: bool) -> tuple[str, list[str]]:
    with LOCK:
        data, missing = archive()
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as t:
            if not sum(1 for _ in t):
                raise BackupError("there are no files to back up")
        os.makedirs(DIR, mode=0o700, exist_ok=True)
        while os.path.exists(p := os.path.join(DIR, name := f"dns-{datetime.now():%Y%m%d-%H%M%S}-{'auto' if auto else 'manual'}.tar.gz")):
            time.sleep(1)
        tmp = p + ".tmp"
        try:
            with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb") as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, p)
        except BaseException:
            if os.path.exists(tmp):
                os.unlink(tmp)
            raise
        return name, missing


def prune(s: dict) -> list[str]:
    """Deletes automatic backups beyond the retention. Manual ones stay until a person deletes them."""
    autos = [x for x in items() if x["auto"]]
    stay = keep([x["at"] for x in autos], s)
    gone = [x["name"] for x in autos if x["at"] not in stay]
    for n in gone:
        os.unlink(path(n))
    return gone


def due(s: dict, now: datetime) -> datetime:
    """The latest scheduled moment that has already passed."""
    h, m = map(int, s["time"].split(":"))
    t = now.replace(hour=h, minute=m, second=0, microsecond=0)
    while t > now or s["weekday"] >= 0 and t.weekday() != s["weekday"]:
        t -= timedelta(days=1)
    return t


def status(db: DB) -> dict:
    s, st, now = get(db, "backup", DEFAULT), get(db, "backup_state", {"last": "", "error": ""}), datetime.now()
    l = items()
    k = keep([x["at"] for x in l if x["auto"]], s)
    h = lambda t: t.astimezone().isoformat(timespec="seconds")
    return {"settings": s, "error": st["error"], "missing": st.get("missing", []), "next": h(due(s, now) + timedelta(days=7 if s["weekday"] >= 0 else 1)) if s["enabled"] else None,
            "items": [{**x, "at": h(x["at"]), "keep": k.get(x["at"], []) if x["auto"] else []} for x in l]}


def tick(now: datetime | None = None) -> bool:
    """Makes a backup when one is due; a missed one is made as soon as the server runs again."""
    now = now or datetime.now()
    with connect() as db:
        s, st = get(db, "backup", DEFAULT), get(db, "backup_state", {"last": "", "error": "", "tried": 0})
    if not s["enabled"] or st["last"] >= due(s, now).isoformat() or time.time() - st.get("tried", 0) < 600 and st["error"]:
        return False
    try:
        _, missing = create(True)
        prune(s)
        st = {"last": now.isoformat(), "error": "", "missing": missing, "tried": time.time()}
    except (OSError, ValueError, agent.AgentError) as e:
        st = {**st, "error": str(e)[:300], "tried": time.time()}
        print("backup:", e, flush=True)
    with connect() as db:
        put(db, "backup_state", st)
    return not st["error"]


def scheduler() -> None:
    while True:
        try:
            tick()
        except Exception as e:                                  # noqa: BLE001
            print("backup:", e, flush=True)
        time.sleep(30)
