#!/bin/bash
# Removes Aerie. BIND files, certificates in /etc/aerie/tls and the database stay; --purge also deletes the database and settings.
set -u
[ "$(id -u)" = 0 ] || exit 1
systemctl disable --now aerie-web aerie-agent
rm -f /etc/systemd/system/aerie-web.service /etc/systemd/system/aerie-agent.service /etc/systemd/system/aerie-update.service /etc/nginx/conf.d/aerie.conf /etc/sysctl.d/60-aerie-ping.conf /usr/local/sbin/aerie
systemctl daemon-reload; systemctl reload nginx
if [ -f /etc/aerie/original/update ]; then cp -p /etc/aerie/original/update /var/named/update; echo "The original /var/named/update is back."; else echo "Warning: /var/named/update does not work now, the original version was not found."; fi
for f in iptables ip6tables; do [ -f /etc/sysconfig/$f ] && grep -q -- '--dports 80,443' /etc/sysconfig/$f && sed -i '/--dports 80,443/d' /etc/sysconfig/$f && systemctl restart $f; done
rm -rf /opt/aerie
if [ "${1:-}" = --purge ]; then mariadb -e 'DROP DATABASE IF EXISTS aerie; DROP USER IF EXISTS aerie@localhost;'; rm -rf /etc/aerie; find /var/lib/aerie -mindepth 1 -maxdepth 1 ! -name backups -exec rm -rf {} +; chown -R root: /var/lib/aerie; userdel aerie; rmdir /var/lib/aerie/backups /var/lib/aerie 2>/dev/null || echo "Backups were kept in /var/lib/aerie/backups."; fi
echo "Aerie was removed. The packages mariadb-server, nginx and python3.14 are still installed."
