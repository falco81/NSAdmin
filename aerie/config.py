"""Settings from /etc/aerie/aerie.toml with defaults that match AlmaLinux/RHEL."""
import os
import tomllib
from types import SimpleNamespace

DEFAULTS = {
    "named_conf": "/etc/named.conf",
    "conf_dirs": ["/etc/named", "/var/named"],
    "conf_prefixes": ["/etc/named."],
    "read_dirs": ["/etc/crypto-policies/back-ends", "/usr/share/crypto-policies"],
    "zone_dir": "/var/named",
    "named_user": "named",
    "named_group": "named",
    "service": "named",
    "rndc": "/usr/sbin/rndc",
    "checkconf": "/usr/sbin/named-checkconf",
    "checkzone": "/usr/sbin/named-checkzone",
    "compilezone": "/usr/sbin/named-compilezone",
    "named_bin": "/usr/sbin/named",
    "agent_socket": "/run/aerie-agent/agent.sock",
    "web_user": "aerie",
    "db_socket": "/var/lib/mysql/mysql.sock",
    "db_name": "aerie",
    "db_user": "aerie",
    "session_hours": 12,
    "query_server": "127.0.0.1",
    "query_port": 53,
}


def load(path: str | None = None) -> SimpleNamespace:
    path = path or os.environ.get("AERIE_CONFIG", "/etc/aerie/aerie.toml")
    d = dict(DEFAULTS)
    if os.path.exists(path):
        with open(path, "rb") as f:
            d.update(tomllib.load(f))
    return SimpleNamespace(**d)


cfg = load()
