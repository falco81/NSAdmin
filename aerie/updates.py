"""Looks for new versions, by hand or on a schedule. It never installs anything by itself."""
from __future__ import annotations

import re
import time
from datetime import datetime, timedelta

from . import __version__, release
from .backup import due, get, put
from .store import DB, connect

AUTO = {"enabled": False, "weekday": -1, "time": "06:40"}


def url(db: DB) -> str:
    return get(db, "update_url", {}).get("url") or release.DEFAULT_URL


def clean(d: dict) -> dict:
    try:
        o = {"enabled": bool(d["enabled"]), "weekday": int(d["weekday"]), "time": str(d["time"])}
    except (KeyError, TypeError, ValueError):
        raise release.ReleaseError("enter a valid time") from None
    if not re.fullmatch(r"([01]\d|2[0-3]):[0-5]\d", o["time"]) or not -1 <= o["weekday"] <= 6:
        raise release.ReleaseError("enter a valid time")
    return o


def check() -> list[dict]:
    with connect() as db:
        u = url(db)
    found = release.available(u)
    with connect() as db:
        put(db, "update_check", {"url": u, "at": int(time.time()), "versions": found})
    return found


def known(db: DB) -> tuple[list[dict], int | None]:
    """Newer versions found by the last check at the current address."""
    last = get(db, "update_check", {})
    if last.get("url") != url(db):
        return [], None
    now = release.number(__version__)
    return [v for v in last.get("versions", []) if release.number(v["version"]) > now], last.get("at")


def newest(db: DB) -> str:
    v = known(db)[0]
    return v[0]["version"] if v else ""


def schedule(db: DB) -> dict:
    s, st = get(db, "update_auto", AUTO), get(db, "update_state", {"last": "", "error": ""})
    nxt = (due(s, datetime.now()) + timedelta(days=7 if s["weekday"] >= 0 else 1)).astimezone().isoformat(timespec="seconds") if s["enabled"] else None
    return {**s, "next": nxt, "error": st["error"] if s["enabled"] else ""}


def tick(now: datetime | None = None) -> bool:
    now = now or datetime.now()
    with connect() as db:
        s, st = get(db, "update_auto", AUTO), get(db, "update_state", {"last": "", "error": "", "tried": 0})
    if not s["enabled"] or st["last"] >= due(s, now).isoformat() or st["error"] and time.time() - st.get("tried", 0) < 3600:
        return False
    try:
        check()
        st = {"last": now.isoformat(), "error": "", "tried": time.time()}
    except (OSError, ValueError, release.ReleaseError) as e:
        st = {**st, "error": str(e)[:300], "tried": time.time()}
        print("update check:", e, flush=True)
    with connect() as db:
        put(db, "update_state", st)
    return not st["error"]


def scheduler() -> None:
    while True:
        try:
            tick()
        except Exception as e:                                   # noqa: BLE001
            print("update check:", e, flush=True)
        time.sleep(60)
