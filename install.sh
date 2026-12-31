#!/bin/bash
# Aerie: installs and upgrades on AlmaLinux/RHEL 9.
set -euo pipefail
usage() {
  cat <<'E'
Installs Aerie, the web administration for BIND 9, on AlmaLinux/RHEL 9. Run as root.

Usage: install.sh             first installation
       install.sh --upgrade   upgrade of an installed version
       install.sh --help      this text

The first installation adds the packages, database, services, a site in nginx, a certificate and a firewall rule,
and prints the password of the user admin. After a failure it can be run again.

The upgrade replaces the application and its services. Settings, data, the certificate, nginx, firewall rules and
DNS files stay as they are. It works from any version, also to an older one, and does not check signatures.

Environment:
  HOST=ns.example.com   name of the web site for the first installation (default: name of this server)
E
}
UPGRADE=
case "$#:${1:-}" in
  0:) ;;
  1:--upgrade) UPGRADE=1 ;;
  1:--help|1:-h) usage; exit 0 ;;
  *) printf 'Unknown parameters: %s\n\n' "$*" >&2; usage >&2; exit 2 ;;
esac
export LC_ALL=C.UTF-8
umask 022
SRC=$(cd "$(dirname "$0")" && pwd)
HOST=${HOST:-$(sed -n 's/^ *server_name \([^ ;]*\);.*/\1/p' /etc/nginx/conf.d/aerie.conf 2>/dev/null | head -1)}
HOST=${HOST:-$(hostname -f)}
APP=/opt/aerie ETC=/etc/aerie STATE=/var/lib/aerie
say() { printf '\n\033[1m%s\033[0m\n' "$*"; }
die() { printf '\033[31mError: %s\033[0m\n' "$*" >&2; exit 1; }
trap 'die "installation stopped at line $LINENO, the web may not work yet. DNS keeps running unchanged."' ERR

[ "$(id -u)" = 0 ] || die "run this as root"
# the account admin is created at the very end, so an unfinished installation can be repeated
installed() { [ -f /etc/systemd/system/aerie-web.service ] && [ "$(mariadb -NBe 'SELECT COUNT(*) FROM aerie.users' 2>/dev/null || echo unknown)" != 0 ]; }
if [ -n "$UPGRADE" ]; then [ -d $APP/app/aerie ] || die "Aerie is not installed yet, run install.sh without parameters"
elif installed; then die "Aerie is already installed, use install.sh --upgrade"; fi
[[ "$HOST" =~ ^[A-Za-z0-9.-]+$ ]] || die "invalid name $HOST"
. /etc/os-release
[[ "${VERSION_ID%%.*}" = 9 || -n "${AERIE_ANY_OS:-}$UPGRADE" ]] || die "only AlmaLinux/RHEL 9 is supported"
[ -f /etc/named.conf ] || die "/etc/named.conf not found"
CHECKCONF=$(command -v named-checkconf) || die "named-checkconf not found"
"$CHECKCONF" -z /etc/named.conf >/tmp/aerie-check.txt 2>&1 || { cat /tmp/aerie-check.txt; die "the BIND configuration has an error, fix it first"; }

say "1/7 Packages"
newest() { # enables the newest module stream unless the package is already installed
  rpm -q "$2" >/dev/null 2>&1 && return 0
  local s; s=$(dnf -q module list "$1" 2>/dev/null | awk -v m="$1" '$1==m{print $2}' | sort -V | tail -1)
  if [ -n "$s" ]; then dnf -y -q module enable "$1:$s"; fi
}
FRESH_DB=0; rpm -q mariadb-server >/dev/null 2>&1 || FRESH_DB=1
newest mariadb mariadb-server
newest nginx nginx
PKGS="python3.14 python3.14-pip mariadb-server nginx openssl openssh-clients hwdata"
rpm -q $PKGS >/dev/null 2>&1 || dnf -y install $PKGS
rpm -q samba-client >/dev/null 2>&1 || dnf -y install samba-client || echo "samba-client could not be installed, backups to SMB shares will not work until it is"

say "2/7 Database"
if [ "$FRESH_DB" = 1 ]; then
  cat > /etc/my.cnf.d/aerie.cnf <<'E'
# MariaDB for the local application only: no network, little memory
[mysqld]
skip-networking
innodb_buffer_pool_size=64M
performance_schema=OFF
E
fi
systemctl enable --now mariadb
SOCK=$(mariadb -NBe 'SELECT @@socket')
mariadb <<'E'
CREATE DATABASE IF NOT EXISTS aerie CHARACTER SET utf8mb4;
CREATE USER IF NOT EXISTS aerie@localhost IDENTIFIED VIA unix_socket;
GRANT SELECT, INSERT, UPDATE, DELETE ON aerie.* TO aerie@localhost;
E

say "3/7 Application"
install -d -m 755 $ETC; install -d -m 700 $ETC/original
for f in update iptables ip6tables; do # version 1.0 kept them in the web application's folder
  if [ -f "$STATE/$f.original" ] && [ ! -L "$STATE/$f.original" ]; then mv "$STATE/$f.original" "$ETC/original/$f"; fi
done
id aerie >/dev/null 2>&1 || useradd -r -d $STATE -s /sbin/nologin aerie
usermod -aG aerie nginx
install -d -m 755 $APP $STATE $STATE/acme/.well-known/acme-challenge
rm -rf $APP/app.new; mkdir $APP/app.new; cp -r "$SRC/aerie" $APP/app.new/
find $APP/app.new -name __pycache__ -prune -exec rm -rf {} +
chown -R root:root $APP/app.new; chmod -R u=rwX,go=rX $APP/app.new
[ -x $APP/venv/bin/python ] || python3.14 -m venv $APP/venv
$APP/venv/bin/python -m pip install -q --disable-pip-version-check --require-hashes --only-binary :all: -r "$SRC/deploy/requirements.txt"
rm -rf $APP/app; mv $APP/app.new $APP/app
# the whole package stays on the server, backups carry it so that a new server can be installed without a download
rm -rf $APP/package.new; mkdir $APP/package.new
for f in aerie deploy install.sh uninstall.sh LICENSE.md THIRD-PARTY-NOTICES.md; do if [ -e "$SRC/$f" ]; then cp -r "$SRC/$f" $APP/package.new/; fi; done
find $APP/package.new -name __pycache__ -prune -exec rm -rf {} +
chown -R root:root $APP/package.new; chmod -R u=rwX,go=rX $APP/package.new
rm -rf $APP/package.old; if [ -d $APP/package ]; then mv $APP/package $APP/package.old; fi; mv $APP/package.new $APP/package; rm -rf $APP/package.old
if [ ! -f $ETC/aerie.toml ]; then
  cat > $ETC/aerie.toml <<E
db_socket = "$SOCK"
rndc = "$(command -v rndc)"
checkconf = "$CHECKCONF"
checkzone = "$(command -v named-checkzone)"
compilezone = "$(command -v named-compilezone || echo /usr/sbin/named-compilezone)"
named_bin = "$(command -v named)"
E
fi
cat > /usr/local/sbin/aerie <<'E'
#!/bin/sh
PYTHONPATH=/opt/aerie/app PYTHONDONTWRITEBYTECODE=1 exec /opt/aerie/venv/bin/python -m aerie.cli "$@"
E
chmod 755 /usr/local/sbin/aerie
/usr/local/sbin/aerie init

say "4/7 Script /var/named/update"
if [ -f /var/named/update ] && ! grep -q /opt/aerie /var/named/update; then cp -p /var/named/update $ETC/original/update; fi
install -o root -g root -m 744 "$SRC/deploy/update" /var/named/update
[ -n "$UPGRADE" ] || /usr/local/sbin/aerie sync

say "5/7 Certificate and nginx"
install -d -m 700 $ETC/tls
if [ ! -f $ETC/tls/privkey.pem ]; then
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 825 -subj "/CN=$HOST" -addext "subjectAltName=DNS:$HOST" \
    -addext "basicConstraints=critical,CA:FALSE" -addext "extendedKeyUsage=serverAuth" -keyout $ETC/tls/privkey.pem -out $ETC/tls/fullchain.pem 2>/dev/null
  chmod 600 $ETC/tls/privkey.pem
fi
if [ ! -f /etc/nginx/conf.d/aerie.conf ]; then
  sed "s/@HOST@/$HOST/g" "$SRC/deploy/nginx.conf" > /etc/nginx/conf.d/aerie.conf
  if [ "$(printf '%s\n' 1.25.1 "$(nginx -v 2>&1 | grep -oE '[0-9]+\.[0-9]+\.[0-9]+')" | sort -V | head -1)" = 1.25.1 ]; then
    sed -i 's/ ssl http2;/ ssl;/; s/^    ssl_certificate  /    http2 on;\n&/' /etc/nginx/conf.d/aerie.conf
  fi
fi
if [ -z "$UPGRADE" ] && [ ! -e /proc/net/if_inet6 ]; then           # IPv6 is turned off in the kernel, nginx would not start
  sed -i 's/^\( *\)\(listen *\[::\]\)/\1#\2/' /etc/nginx/conf.d/aerie.conf /etc/nginx/nginx.conf
fi
nginx -t 2>/dev/null || { nginx -t; die "the nginx configuration is not valid"; }

say "6/7 Services"
install -m 644 "$SRC"/deploy/aerie-*.service /etc/systemd/system/
systemctl daemon-reload
# ping without special rights, only if the system does not already allow it to the aerie group
read -r LO HI < /proc/sys/net/ipv4/ping_group_range; GID=$(id -g aerie)
if [ "$GID" -lt "$LO" ] || [ "$GID" -gt "$HI" ]; then echo "net.ipv4.ping_group_range = $GID $GID" > /etc/sysctl.d/60-aerie-ping.conf; sysctl -q -p /etc/sysctl.d/60-aerie-ping.conf; fi
systemctl enable aerie-agent aerie-web nginx
if [ -n "$UPGRADE" ]; then systemctl restart aerie-agent aerie-web; else systemctl restart aerie-agent aerie-web nginx; fi

say "7/7 Firewall"
fw() { # file, service, test command: ports 80 and 443 are open from anywhere
  local f=$1 svc=$2 cmd=$3 new
  [ -z "$UPGRADE" ] && [ -f "$f" ] && systemctl is-enabled -q "$svc" 2>/dev/null || return 0
  new=$(mktemp)
  # older versions opened the ports per network, one common rule replaces those
  awk '/^-A INPUT -s .* --dports 80,443 -j ACCEPT$/ {next}
       /^-A INPUT -p tcp .*--dports 80,443 -j ACCEPT$/ {d=1}
       /^-A INPUT -j (REJECT|DROP)/ && !d {print "-A INPUT -p tcp -m state --state NEW -m multiport --dports 80,443 -j ACCEPT"; d=1} {print}' "$f" > "$new"
  if ! grep -q -- '^-A INPUT -p tcp .*--dports 80,443' "$new"; then echo "$f: no place found for the rule, open ports 80 and 443 by hand"
  elif cmp -s "$new" "$f"; then echo "$f: ports 80 and 443 are already open from anywhere"
  elif $cmd --test < "$new"; then
    [ -f "$ETC/original/$(basename "$f")" ] || cp -p "$f" "$ETC/original/$(basename "$f")"
    cat "$new" > "$f"; systemctl restart "$svc"; echo "$f: ports 80 and 443 opened from anywhere"
  else echo "$f: the rules did not pass the test, the file was not changed"; fi
  rm -f "$new"
}
fw /etc/sysconfig/iptables iptables iptables-restore
fw /etc/sysconfig/ip6tables ip6tables ip6tables-restore

for _ in $(seq 20); do CODE=$(curl -sk --noproxy '*' -o /dev/null -w '%{http_code}' --resolve "$HOST:443:127.0.0.1" "https://$HOST/api/me" || true); [ "$CODE" = 401 ] && break; sleep 1; done
[ "$CODE" = 401 ] || { journalctl -u aerie-web -u aerie-agent -n 30 --no-pager || true; die "the web does not answer (code $CODE)"; }
printf '\n\033[32m\033[1mDone:\033[0m https://%s\n' "$HOST"
if [ "$(mariadb -NBe 'SELECT COUNT(*) FROM aerie.users')" = 0 ]; then printf 'User:      admin\nPassword:  %s\nChange the password in Settings after signing in.\n' "$(/usr/local/sbin/aerie passwd admin --role admin --random)"; fi
