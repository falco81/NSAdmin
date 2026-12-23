"""Retention and scheduling rules; run with AERIE_BACKUPS pointing to an empty directory."""
import os, sys, tempfile
from datetime import datetime as D, timedelta as T
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from aerie import backup as b
s = {"enabled": True, "weekday": -1, "time": "02:30", "daily": 7, "weekly": 4, "monthly": 6}
# a year of nightly backups, pruned every night
have, t = [], D(2026, 1, 1, 2, 30)
for i in range(400):
    have.append(t + T(days=i)); have = list(b.keep(have, s))
now = t + T(days=399); have.sort(reverse=True)
assert have[:7] == [now - T(days=i) for i in range(7)] and 11 <= len(have) <= 17, len(have)
k = b.keep(have, s); assert [sum(x in v for v in k.values()) for x in ("daily", "weekly", "monthly")] == [7, 4, 6]
assert len({x.strftime("%Y-%m") for x in have}) == 6
# several a day count once, the newest wins; a long outage deletes nothing that is still needed
a = [D(2026, 5, 1, 1), D(2026, 5, 1, 9), D(2025, 1, 1)]
assert set(b.keep(a, {**s, "weekly": 0, "monthly": 0})) == {D(2026, 5, 1, 9), D(2025, 1, 1)}
assert b.due(s, D(2026, 5, 1, 2, 29)) == D(2026, 4, 30, 2, 30) and b.due(s, D(2026, 5, 1, 2, 30)) == D(2026, 5, 1, 2, 30)
assert b.due({**s, "weekday": 6}, D(2026, 12, 22, 12)) == D(2026, 12, 20, 2, 30)
for bad in ({**s, "time": "25:00"}, {**s, "daily": 0, "weekly": 0, "monthly": 0}, {**s, "daily": -1}, {**s, "daily": "x"}, {}):
    try: b.clean(bad); raise SystemExit(f"accepted {bad}")
    except b.BackupError: pass
for n in ("../x", "dns-20260101-000000-auto.tar.gz/..", "dns-20260101-000000-auto.tar.gz.tmp"):
    try: b.path(n); raise SystemExit(n)
    except b.BackupError: pass
with tempfile.TemporaryDirectory() as d:
    b.DIR = d
    for x in [now - T(days=i) for i in range(60)]: open(f"{d}/dns-{x:%Y%m%d-%H%M%S}-auto.tar.gz", "w").close()
    open(f"{d}/dns-20200101-000000-manual.tar.gz", "w").close(); open(f"{d}/foreign.txt", "w").close()
    gone = b.prune(s); l = b.items(); assert len(gone) + len(l) == 61 and any(not x["auto"] for x in l) and os.path.exists(f"{d}/foreign.txt") and not b.prune(s)
print("BACKUP OK")
