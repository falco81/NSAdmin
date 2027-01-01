"""MariaDB storage. Every line of every managed file is a row; joined rows are the file."""
from __future__ import annotations

import contextlib
import difflib
import json
import os
import zlib

import pymysql
from pymysql.cursors import DictCursor

from . import conffile
from .config import cfg
from .zonefile import Zone, qualify

SCHEMA = [
    """CREATE TABLE IF NOT EXISTS files (
        id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY, path VARCHAR(500) NOT NULL, kind ENUM('conf','zone') NOT NULL,
        zone VARCHAR(255) NOT NULL DEFAULT '', encoding VARCHAR(16) NOT NULL DEFAULT 'utf-8', sha CHAR(64) NOT NULL,
        writable TINYINT NOT NULL DEFAULT 1, pos INT NOT NULL DEFAULT 0, updated DATETIME NOT NULL DEFAULT UTC_TIMESTAMP(),
        UNIQUE KEY (path))""",
    """CREATE TABLE IF NOT EXISTS records (
        id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY, file_id INT UNSIGNED NOT NULL, pos INT NOT NULL,
        kind ENUM('record','comment','blank','directive','invalid') NOT NULL, raw MEDIUMTEXT NOT NULL,
        name VARCHAR(1100) NOT NULL DEFAULT '', fqdn VARCHAR(1100) NOT NULL DEFAULT '', ttl VARCHAR(32) NOT NULL DEFAULT '',
        klass VARCHAR(8) NOT NULL DEFAULT '', rtype VARCHAR(20) NOT NULL DEFAULT '', rdata MEDIUMTEXT NOT NULL,
        comment TEXT NOT NULL, KEY (file_id, pos), KEY (rtype), KEY (fqdn(191)), KEY (rdata(100)),
        FOREIGN KEY (file_id) REFERENCES files(id) ON DELETE CASCADE)""",
    """CREATE TABLE IF NOT EXISTS statements (
        id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY, file_id INT UNSIGNED NOT NULL, pos INT NOT NULL,
        keyword VARCHAR(64) NOT NULL DEFAULT '', label VARCHAR(255) NOT NULL DEFAULT '', raw MEDIUMTEXT NOT NULL,
        KEY (file_id, pos), KEY (keyword), FOREIGN KEY (file_id) REFERENCES files(id) ON DELETE CASCADE)""",
    """CREATE TABLE IF NOT EXISTS zones (
        id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY, name VARCHAR(255) NOT NULL, view VARCHAR(100) NOT NULL DEFAULT '',
        klass VARCHAR(8) NOT NULL DEFAULT 'IN', type VARCHAR(20) NOT NULL, file VARCHAR(500) NOT NULL DEFAULT '',
        file_id INT UNSIGNED NULL, conf_file_id INT UNSIGNED NOT NULL, path VARCHAR(100) NOT NULL, options MEDIUMTEXT NOT NULL,
        serial VARCHAR(20) NOT NULL DEFAULT '', records INT NOT NULL DEFAULT 0, pos INT NOT NULL DEFAULT 0,
        UNIQUE KEY (name, view, klass), FOREIGN KEY (file_id) REFERENCES files(id) ON DELETE SET NULL,
        FOREIGN KEY (conf_file_id) REFERENCES files(id) ON DELETE CASCADE)""",
    """CREATE TABLE IF NOT EXISTS changes (
        id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY, created DATETIME NOT NULL DEFAULT UTC_TIMESTAMP(), user VARCHAR(64) NOT NULL,
        source ENUM('ui','manual','import','restore') NOT NULL, message VARCHAR(500) NOT NULL DEFAULT '', KEY (created))""",
    """CREATE TABLE IF NOT EXISTS versions (
        id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY, change_id INT UNSIGNED NOT NULL, path VARCHAR(500) NOT NULL,
        kind VARCHAR(8) NOT NULL, encoding VARCHAR(16) NOT NULL, sha CHAR(64) NOT NULL, content LONGBLOB NULL,
        added INT NOT NULL DEFAULT 0, removed INT NOT NULL DEFAULT 0,
        KEY (path(191), id), FOREIGN KEY (change_id) REFERENCES changes(id) ON DELETE CASCADE)""",
     "ALTER TABLE versions ADD COLUMN IF NOT EXISTS detail MEDIUMTEXT NULL",
   """CREATE TABLE IF NOT EXISTS users (
        id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY, name VARCHAR(64) NOT NULL UNIQUE, password VARCHAR(255) NOT NULL,
        role ENUM('admin','editor','viewer') NOT NULL DEFAULT 'viewer', active TINYINT NOT NULL DEFAULT 1,
        prefs TEXT NOT NULL DEFAULT '{}', created DATETIME NOT NULL DEFAULT UTC_TIMESTAMP(), last_login DATETIME NULL)""",
    """CREATE TABLE IF NOT EXISTS sessions (
        token CHAR(64) PRIMARY KEY, user_id INT UNSIGNED NOT NULL, ip VARCHAR(64) NOT NULL, agent VARCHAR(255) NOT NULL DEFAULT '',
        created DATETIME NOT NULL DEFAULT UTC_TIMESTAMP(), seen DATETIME NOT NULL DEFAULT UTC_TIMESTAMP(), KEY (seen),
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE)""",
    """CREATE TABLE IF NOT EXISTS audit (
        id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY, created DATETIME NOT NULL DEFAULT UTC_TIMESTAMP(), user VARCHAR(64) NOT NULL,
        ip VARCHAR(64) NOT NULL DEFAULT '', action VARCHAR(64) NOT NULL, detail VARCHAR(1000) NOT NULL DEFAULT '', KEY (created))""",
    """CREATE TABLE IF NOT EXISTS samples (
        t INT UNSIGNED PRIMARY KEY, boot VARCHAR(40) NOT NULL DEFAULT '', types TEXT NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS routers (
        id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY, name VARCHAR(64) NOT NULL, host VARCHAR(255) NOT NULL, port INT UNSIGNED NOT NULL,
        mode ENUM('api-ssl','rest','api') NOT NULL, username VARCHAR(100) NOT NULL, secret TEXT NOT NULL, fingerprint CHAR(64) NOT NULL DEFAULT '',
        enabled TINYINT NOT NULL DEFAULT 1, every INT UNSIGNED NOT NULL DEFAULT 5, last_try DATETIME NULL, last_ok DATETIME NULL,
        error VARCHAR(500) NOT NULL DEFAULT '', identity VARCHAR(100) NOT NULL DEFAULT '', version VARCHAR(100) NOT NULL DEFAULT '',
        data LONGTEXT NULL)""",
    "CREATE TABLE IF NOT EXISTS settings (k VARCHAR(40) PRIMARY KEY, v TEXT NOT NULL)",
    """CREATE TABLE IF NOT EXISTS scan_hosts (
        ip VARCHAR(45) PRIMARY KEY, net VARCHAR(45) NOT NULL, mac VARCHAR(17) NOT NULL DEFAULT '', via VARCHAR(40) NOT NULL, ports VARCHAR(255) NOT NULL DEFAULT '',
        name VARCHAR(100) NOT NULL DEFAULT '', title VARCHAR(100) NOT NULL DEFAULT '', rtt FLOAT NULL, first DATETIME NOT NULL, last DATETIME NOT NULL, KEY (last))""",
    "CREATE TABLE IF NOT EXISTS qnames (id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY, name VARCHAR(255) NOT NULL, UNIQUE KEY (name))",
    """CREATE TABLE IF NOT EXISTS qlog (
        id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY, t INT UNSIGNED NOT NULL, us INT UNSIGNED NULL, client VARCHAR(45) NOT NULL, name_id INT UNSIGNED NOT NULL,
        type SMALLINT UNSIGNED NOT NULL, rcode TINYINT UNSIGNED NOT NULL, own TINYINT NOT NULL, proto CHAR(3) NOT NULL, answer VARCHAR(200) NOT NULL DEFAULT '',
        KEY (t), KEY (client, id), KEY (name_id, id))""",
    """CREATE TABLE IF NOT EXISTS qhour (
        hour INT UNSIGNED NOT NULL, kind CHAR(1) NOT NULL, k VARCHAR(255) NOT NULL, n INT UNSIGNED NOT NULL, PRIMARY KEY (hour, kind, k))""",
    """CREATE TABLE IF NOT EXISTS cloud_zones (
        id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY, domain_id BIGINT UNSIGNED NOT NULL UNIQUE, name VARCHAR(255) NOT NULL UNIQUE, data LONGTEXT NOT NULL,
        records INT NOT NULL DEFAULT 0, read_at DATETIME NULL, tried DATETIME NULL, error VARCHAR(500) NOT NULL DEFAULT '', pending TEXT NULL)""",
    "CREATE TABLE IF NOT EXISTS scan_nets (net VARCHAR(45) PRIMARY KEY, at DATETIME NOT NULL, up INT UNSIGNED NOT NULL)",
    "ALTER TABLE routers ADD COLUMN IF NOT EXISTS since DATETIME NULL",
    """CREATE TABLE IF NOT EXISTS sightings (
        ip VARCHAR(45) NOT NULL, mac CHAR(17) NOT NULL, first DATETIME NOT NULL DEFAULT UTC_TIMESTAMP(), last DATETIME NOT NULL DEFAULT UTC_TIMESTAMP(),
        PRIMARY KEY (ip, mac), KEY (last))""",
    "ALTER TABLE settings MODIFY v MEDIUMTEXT NOT NULL",
    """CREATE TABLE IF NOT EXISTS ipam_nets (
        net VARCHAR(49) PRIMARY KEY, vlan SMALLINT UNSIGNED NULL, gateway VARCHAR(45) NOT NULL DEFAULT '', color VARCHAR(12) NOT NULL DEFAULT '',
        name VARCHAR(100) NOT NULL DEFAULT '', customer VARCHAR(100) NOT NULL DEFAULT '', contact VARCHAR(200) NOT NULL DEFAULT '', address VARCHAR(200) NOT NULL DEFAULT '',
        acl VARCHAR(100) NOT NULL DEFAULT '', speed VARCHAR(60) NOT NULL DEFAULT '', note TEXT NOT NULL DEFAULT '', user VARCHAR(64) NOT NULL DEFAULT '', updated DATETIME NOT NULL DEFAULT UTC_TIMESTAMP())""",
    """CREATE TABLE IF NOT EXISTS ipam_ips (
        ip VARCHAR(45) PRIMARY KEY, state VARCHAR(12) NOT NULL DEFAULT '',
        name VARCHAR(100) NOT NULL DEFAULT '', customer VARCHAR(100) NOT NULL DEFAULT '', contact VARCHAR(200) NOT NULL DEFAULT '', address VARCHAR(200) NOT NULL DEFAULT '',
        acl VARCHAR(100) NOT NULL DEFAULT '', speed VARCHAR(60) NOT NULL DEFAULT '', note TEXT NOT NULL DEFAULT '', user VARCHAR(64) NOT NULL DEFAULT '', updated DATETIME NOT NULL DEFAULT UTC_TIMESTAMP())""",
    "CREATE TABLE IF NOT EXISTS ipam_vlans (vid SMALLINT UNSIGNED PRIMARY KEY, name VARCHAR(100) NOT NULL DEFAULT '', note TEXT NOT NULL DEFAULT '')",
    # fields a person took over from the router, separated by commas; NULL in rows of older versions means those that are filled in
    "ALTER TABLE ipam_nets ADD COLUMN IF NOT EXISTS own VARCHAR(60) NULL",
    "ALTER TABLE ipam_ips ADD COLUMN IF NOT EXISTS own VARCHAR(60) NULL",
    "ALTER TABLE ipam_vlans ADD COLUMN IF NOT EXISTS own VARCHAR(60) NULL",
]


@contextlib.contextmanager
def connect():
    user = os.environ.get("AERIE_DB_USER") or ("root" if os.geteuid() == 0 else cfg.db_user)
    c = pymysql.connect(unix_socket=cfg.db_socket, user=user, database=cfg.db_name, charset="utf8mb4",
                        cursorclass=DictCursor, autocommit=False, connect_timeout=5)
    try:
        yield DB(c)
        c.commit()
    except BaseException:
        c.rollback()
        raise
    finally:
        c.close()


class DB:
    def __init__(self, conn):
        self.conn = conn

    def q(self, sql: str, *a) -> list[dict]:
        with self.conn.cursor() as c:
            c.execute(sql, a or None)
            return list(c.fetchall())

    def one(self, sql: str, *a) -> dict | None:
        r = self.q(sql, *a)
        return r[0] if r else None

    def x(self, sql: str, *a) -> int:
        with self.conn.cursor() as c:
            c.execute(sql, a or None)
            return c.lastrowid

    def many(self, sql: str, rows: list) -> None:
        if rows:
            with self.conn.cursor() as c:
                c.executemany(sql, rows)

    # ---------------------------------------------------------------- files

    def files(self) -> dict[str, dict]:
        return {f["path"]: f for f in self.q("SELECT * FROM files ORDER BY pos")}

    def render(self, f: dict) -> str:
        """Generates the file from its rows."""
        t = "records" if f["kind"] == "zone" else "statements"
        return "".join(r["raw"] for r in self.q(f"SELECT raw FROM {t} WHERE file_id=%s ORDER BY pos", f["id"]))

    def load_zone(self, f: dict) -> Zone:
        rows = self.q("SELECT id, raw FROM records WHERE file_id=%s ORDER BY pos", f["id"])
        z = Zone("".join(r["raw"] for r in rows), f["zone"])
        if len(z.items) != len(rows):
            raise RuntimeError(f"{f['path']}: database rows do not match the parsed file")
        for i, r in zip(z.items, rows):
            i.id = r["id"]
        return z

    def save_file(self, path: str, kind: str, zone: str, text: str, encoding: str, sha: str, writable: bool = True,
                  pos: int | None = None) -> int:
        f = self.one("SELECT * FROM files WHERE path=%s", path)
        if f:
            fid = f["id"]
            self.x("UPDATE files SET kind=%s, zone=%s, encoding=%s, sha=%s, writable=%s, pos=%s, updated=IF(sha=%s, updated, UTC_TIMESTAMP()) "
                   "WHERE id=%s", kind, zone, encoding, sha, writable, f["pos"] if pos is None else pos, sha, fid)
            if f["sha"] == sha and f["kind"] == kind and f["zone"] == zone:
                return fid
        else:
            fid = self.x("INSERT INTO files (path, kind, zone, encoding, sha, writable, pos) VALUES (%s,%s,%s,%s,%s,%s,%s)",
                         path, kind, zone, encoding, sha, writable, pos or 0)
        if kind == "zone":
            z = Zone(text, zone)
            new = [(i.kind, i.raw, i.name, i.fqdn, i.ttl, i.klass, i.rtype, i.value(z.zone), i.comment) for i in z.items]
            self._sync_rows("records", fid, ["kind", "raw", "name", "fqdn", "ttl", "klass", "rtype", "rdata", "comment"], new, 1, z.zone)
        else:
            try:
                ch = conffile.chunks(text)
            except conffile.ConfError:
                ch = [(text, None)]
            new = [(s.key[:64] if s else "", s.arg(1)[:255] if s else "", raw) for raw, s in ch]
            self._sync_rows("statements", fid, ["keyword", "label", "raw"], new, 2)
        if self.render({"id": fid, "kind": kind}) != text:
            raise RuntimeError(f"{path}: the database would not reproduce the file exactly")
        return fid

    def _sync_rows(self, table: str, fid: int, cols: list[str], new: list[tuple], rawcol: int, zone: str = "") -> None:
        """Updates rows so unchanged and edited lines keep their ids.

        An id must never move to a different record, unpublished changes refer to it. BIND sorts and rewrites the files of dynamic zones."""
        old = self.q(f"SELECT id, pos, raw{', kind, fqdn, rtype, rdata' if zone else ''} FROM {table} WHERE file_id=%s ORDER BY pos", fid)
        sm = difflib.SequenceMatcher(None, [r["raw"] for r in old], [r[rawcol] for r in new], autojunk=False)
        gone, upd, ins = [], [], []
        if zone:
            def same(kind, fqdn, rtype, rdata):
                return (fqdn.lower(), rtype, "" if rtype == "SOA" else qualify(rtype, rdata, zone).lower()) if kind == "record" else None
            pair, left = {}, {}
            blocks = [(a1, a2, b1, b2) for tag, a1, a2, b1, b2 in sm.get_opcodes() if tag != "equal" or pair.update(zip(range(b1, b2), range(a1, a2)))]
            for a1, a2, _, _ in blocks:
                for a in range(a1, a2):
                    left.setdefault(same(*(old[a][k] for k in ("kind", "fqdn", "rtype", "rdata"))), []).append(a)
            left.pop(None, None)
            for _, _, b1, b2 in blocks:                         # the same record elsewhere or written differently
                for b in range(b1, b2):
                    if l := left.get(same(new[b][0], new[b][3], new[b][6], new[b][7])):
                        pair[b] = l.pop(0)
            used = set(pair.values())
            for a1, a2, b1, b2 in blocks:                       # an edited line
                for a, b in zip(range(a1, a2), range(b1, b2)):
                    o, n = old[a], new[b]
                    if a not in used and b not in pair and o["kind"] == n[0] and (o["kind"] != "record" or o["rtype"] == n[6] and (
                            o["fqdn"].lower() == n[3].lower() or o["rdata"] == n[7]) or o["fqdn"].lower() == n[3].lower() and o["rdata"] == n[7]):
                        pair[b] = a
                        used.add(a)
            gone = [(o["id"],) for a, o in enumerate(old) if a not in used]
            for b, n in enumerate(new):
                if b in pair:
                    upd.append((*n, b, old[pair[b]]["id"]))
                else:
                    ins.append((fid, b, *n))
            sm = None
        for tag, a1, a2, b1, b2 in sm.get_opcodes() if sm else []:
            for k in range(max(a2 - a1, b2 - b1)):
                a, b = a1 + k, b1 + k
                if a < a2 and b < b2:
                    upd.append((*new[b], b, old[a]["id"]))
                elif a < a2:
                    gone.append((old[a]["id"],))
                else:
                    ins.append((fid, b, *new[b]))
        self.many(f"DELETE FROM {table} WHERE id=%s", gone)
        self.many(f"UPDATE {table} SET {', '.join(c + '=%s' for c in cols)}, pos=%s WHERE id=%s", upd)
        self.many(f"INSERT INTO {table} (file_id, pos, {', '.join(cols)}) VALUES ({', '.join(['%s'] * (len(cols) + 2))})", ins)

    def rebuild_zones(self, directory: str, resolve) -> None:
        """Refreshes the zone list from the stored configuration files."""
        files = self.files()
        seen, pos = [], 0
        for f in files.values():
            if f["kind"] != "conf":
                continue
            try:
                zs = conffile.zones(self.render(f))
            except conffile.ConfError:
                continue
            for z in zs:
                zf = files.get(resolve(z["file"], directory)) if z["file"] else None
                serial = count = 0
                if zf and zf["kind"] == "zone":
                    r = self.one("SELECT rdata FROM records WHERE file_id=%s AND rtype='SOA' ORDER BY pos LIMIT 1", zf["id"])
                    p = r["rdata"].split() if r else []
                    serial = p[2] if len(p) > 2 else ""
                    count = self.one("SELECT COUNT(*) n FROM records WHERE file_id=%s AND kind='record'", zf["id"])["n"]
                self.x("INSERT INTO zones (name, view, klass, type, file, file_id, conf_file_id, path, options, serial, records, pos) "
                       "VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) ON DUPLICATE KEY UPDATE type=VALUES(type), file=VALUES(file), "
                       "file_id=VALUES(file_id), conf_file_id=VALUES(conf_file_id), path=VALUES(path), options=VALUES(options), "
                       "serial=VALUES(serial), records=VALUES(records), pos=VALUES(pos)",
                       z["name"], z["view"], z["klass"], z["type"], z["file"], zf["id"] if zf and zf["kind"] == "zone" else None,
                       f["id"], json.dumps(z["path"]), json.dumps(z["options"]), serial or "", count, pos)
                seen.append((z["name"].lower(), z["view"], z["klass"]))
                pos += 1
        for z in self.q("SELECT id, name, view, klass FROM zones"):
            if (z["name"].lower(), z["view"], z["klass"]) not in seen:
                self.x("DELETE FROM zones WHERE id=%s", z["id"])

    # -------------------------------------------------------------- history

    def change(self, user: str, source: str, message: str) -> int:
        return self.x("INSERT INTO changes (user, source, message) VALUES (%s,%s,%s)", user, source, message[:500])

    def version(self, change: int, path: str, kind: str, encoding: str, sha: str, text: str | None, old: str | None) -> None:
        a = r = 0
        for l in difflib.unified_diff((old or "").splitlines(), (text or "").splitlines(), n=0, lineterm=""):
            a += l[:1] == "+" and l[:3] != "+++"
            r += l[:1] == "-" and l[:3] != "---"
        self.x("INSERT INTO versions (change_id, path, kind, encoding, sha, content, added, removed) VALUES (%s,%s,%s,%s,%s,%s,%s,%s)",
               change, path, kind, encoding, sha, None if text is None else zlib.compress(text.encode("utf-8"), 6), a, r)

    def audit(self, user: str, ip: str, action: str, detail: str = "") -> None:
        self.x("INSERT INTO audit (user, ip, action, detail) VALUES (%s,%s,%s,%s)", user, ip, action, detail[:1000])


def version_text(v: dict) -> str:
    return zlib.decompress(v["content"]).decode("utf-8") if v["content"] is not None else ""


def init_schema() -> None:
    with connect() as db:
        for s in SCHEMA:
            db.x(s + (" ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin" if s.startswith("CREATE") else ""))
