# NSAdmin: Aerie

**Web administration for BIND 9 that leaves your files alone.** Zones, records, reverse records, DNSSEC and the whole `named.conf` in a browser, while editing the files by hand keeps working.

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE.md)
[![Checks](https://github.com/falco81/NSAdmin/actions/workflows/check.yml/badge.svg)](https://github.com/falco81/NSAdmin/actions/workflows/check.yml)

NSAdmin is the name of the repository. The application, its services and its folders are called Aerie.

![Overview](docs/screenshots/overview.png)

## What it does

- **Keeps your files.** Comments, blank lines, order and column alignment stay byte for byte the same except for what you change.
- **Draft, preview, publish.** Changes collect in a draft. They are visible at once in the search, maps and lists, marked as not published yet. Before publishing you see the exact difference in each file. If BIND refuses the result, everything goes back.
- **All record types** with a form for each one, from A and MX to SRV, CAA, TLSA, SVCB and DKIM, or a plain text line.
- **Address map** of IPv4 and IPv6 networks. An IPv6 network is shown in sections of 256 addresses around the addresses in use, and any typed address opens the section around it. Click an address to see and edit every A, AAAA and PTR record that belongs to it.
- **IP plan.** Subnets, VLANs, gateways and broadcasts of IPv4 and IPv6 in ten looks, from a coloured sheet to a map. MikroTik, DHCP and DNS fill it in, you add customers, contacts and notes.
- **Public domains** kept at domena.cz or Webglobe: import, edit, publish and undo their records next to the local zones, clearly marked as public.
- **Server configuration.** Every option of `named.conf` that BIND knows, with a description.
- **Zone check** finds missing reverse records, targets that do not exist, secondary servers that are not told about changes and more.
- **Statistics and query log** through dnstap: who asks, for what, how often and how fast.
- **MikroTik, read only.** DHCP leases, ARP, IPv6 neighbours, VLAN names and static DNS shown next to DNS data.
- **Network scan** finds devices that use an address nobody wrote down.
- **History and backups.** Every published change can be restored. Scheduled locked backups of everything to SFTP, SCP, SMB, FTPS, FTP or a folder, with retention, tests and restore on an empty server.
- **English and Czech**, dark and light theme, usable on a phone.

| | |
|---|---|
| ![Address map](docs/screenshots/addresses.png) | ![One address with its A and PTR records](docs/screenshots/address.png) |
| ![Records of a zone](docs/screenshots/zone.png) | ![Record types](docs/screenshots/new-record.png) |
| ![IP plan as a coloured sheet](docs/screenshots/ipam-sheet.png) | ![IP plan as blocks by size](docs/screenshots/ipam-blocks.png) |
| ![Statistics](docs/screenshots/statistics.png) | ![Devices on the network](docs/screenshots/network.png) |

The screenshots show an invented network.

## Requirements

- AlmaLinux or RHEL 9 with a working BIND 9 (`/etc/named.conf`, zones in `/var/named`). It runs on AlmaLinux 9.9 with BIND 9.18.
- The packages `python3.14`, `mariadb-server` and `nginx` from the system repositories. The installer adds them.
- Internet access during installation, for Python packages with fixed checksums.
- Root access.

SELinux in enforcing mode has not been tested. The installer does not add any SELinux rules.

## Install

Back up `/etc/named.conf`, `/etc/named.*` and `/var/named` first.

```bash
git clone https://github.com/falco81/NSAdmin.git
cd NSAdmin
sudo HOST=ns.example.com bash install.sh
```

`HOST` is the name under which you open the web site. At the end the installer prints the address, the user `admin` and a random password. Change it in Settings after signing in.

What the installer changes on the server:

- creates the database `aerie`, the user `aerie`, two services (`aerie-web`, `aerie-agent`) and a site in nginx,
- creates a self-signed certificate, see [Your own certificate](#your-own-certificate),
- puts its own script in `/var/named/update` and keeps the original one,
- if the server uses the `iptables` service, opens ports 80 and 443 from anywhere.

With firewalld open the ports yourself:

```bash
sudo firewall-cmd --permanent --add-service=http --add-service=https
sudo firewall-cmd --reload
```

> [!IMPORTANT]
> The web site can change your DNS. If it does not have to be reachable from the internet, limit ports 80 and 443 in the firewall.

## Upgrade

An administrator opens Settings, tab Updates, and clicks Check for updates. Newer versions are listed with their changes and a button to install them. The web is unavailable for a few seconds, BIND and nginx keep running, and files edited by hand stay as they are. If the new version does not start, the previous one comes back.

A regular check, daily or weekly, can be turned on there. It only looks for new versions and shows their number next to Settings, it never installs anything.

The application downloads the list of versions and packages from the folder `release` of this repository. If the releases move elsewhere, change the update address on the same page. It is the address of the folder that contains `index.json`.

Every package is signed with Ed25519. `aerie-agent` installs it only if the signature matches the key in `/opt/aerie/app/aerie/release.pub` and the version is newer than the installed one. A different update address cannot get around this. `journalctl -u aerie-update` shows the log.

Versions up to 1.5.1 cannot be updated from the web to the current format of packages. Upgrade them once from the command line, which also works any time later. An upgrade from the command line never checks signatures:

```bash
cd NSAdmin
git pull
sudo bash install.sh --upgrade
```

Settings, data, the certificate, nginx, firewall rules and DNS files stay as they are. `bash install.sh --help` lists all parameters. Reload the page with Ctrl+F5.

## Remove

```bash
sudo bash uninstall.sh            # keeps the database and settings
sudo bash uninstall.sh --purge    # deletes them too, backups stay
```

DNS files stay as they are and the original `/var/named/update` comes back. If ports 80 and 443 are used by another site, check the `iptables` rules afterwards, because the script removes the common rule for them.

## Editing by hand

Both directions work at any time. Edit the zone files, add zones or change `named.conf` as you always did. The web notices it within a few seconds, loads the change and keeps the previous text in the history. An edit that BIND would refuse is not loaded until it is repaired.

To raise the serials and give the change to BIND, run:

```bash
/var/named/update
```

The web offers the same with one button when it finds a zone that was edited without a new serial.

| Command | What it does |
|---|---|
| `/var/named/update` | raises the serial in all zones |
| `/var/named/update --changed` | raises the serial only in zones edited since their last serial |
| `/var/named/update --no-bump` | leaves serials alone |
| `/var/named/update -m "text"` | adds a note to the history |
| `aerie status` | shows differences between files and the database |
| `aerie passwd admin` | sets a new password, also a forgotten one |
| `journalctl -u aerie-web -u aerie-agent` | shows the application log |

## Going back

History lists every change record by record, no matter if it was made in the web, in the files or by BIND. **Undo** takes back one change or only the ticked part of it and leaves later changes alone. **Return to this point** brings all zones and the configuration back to the state after a chosen change. Both are checked by BIND first, get a new serial and are stored as a new change, so they can be undone as well.

## Dynamic updates

Certbot, Traefik, a DHCP server or a router can change records by themselves when they have a TSIG key. Open a zone, tab Settings, and click **Add a key**. The key may change the whole zone, only TXT records for certificates, or only names you choose. It can be exported for the common programs at any time. All keys of the server are in Server configuration, tab TSIG keys.

BIND then writes the file of that zone by itself, sorts it and drops comments. Edit such a zone in the web, or in the file between `rndc freeze ZONE` and `rndc thaw ZONE`. Every export of a key is written to the audit log.

## How it works

```mermaid
flowchart LR
    B[Browser] -->|HTTPS| N[nginx]
    N -->|local socket| W[aerie-web<br/>no rights to DNS files]
    W --> D[(MariaDB)]
    W -->|local socket| A[aerie-agent<br/>root, listed operations only]
    A --> F[named.conf and zone files]
    A -->|check, reload| I[BIND]
```

Every line of a zone file and every statement of `named.conf` is a row in the database. Files are made by joining the rows. Publishing means: database, files, `named-checkconf -z`, reload.

## Optional parts

### Statistics and query log

Statistics, tab Collection, turns on detailed collection. It adds `dnstap` and `dnstap-output` to `options` in `named.conf`, and you see the change before you publish it. BIND must be built with dnstap, the package in AlmaLinux 9 is.

The log keeps single queries for 7 days and hourly summaries for 400 days. Both can be changed and client addresses can be shortened. Without the collection the page shows only the counters of BIND.

### MikroTik

Settings, tab MikroTik, shows the commands that prepare the router. The application only reads (`print`) and never changes DNS by itself. An account with `read,api` is enough.

You confirm the router's certificate on the first connection and no other is accepted later. The password is encrypted with the key `/var/lib/aerie/secret.key`.

### Network scan

Settings, tab Scan. The server pings its own networks, tries a few common TCP ports and reads the ARP tables. It scans only private IPv4 networks and IPv6 networks that DNS manages. A scheduled scan is off until you turn it on. A device that stops answering stays in the address map as offline and is forgotten after 30 days; the time can be changed there, and a single address can be forgotten from its panel.

### IP plan

The plan joins three sources: networks, VLANs, gateways and devices from MikroTik routers and their DHCP servers, names and reverse zones from DNS, and what people write into it. A network known only from a router or a reverse zone is there without any work; editing it stores your name, customer or note, and those have precedence.

- **Plan** draws one network in the look chosen in Settings for the whole application, others are one click away like sheets of a spreadsheet. The list of all networks and VLANs is on its own tabs.
- **Add an address** needs only the end of the address, tells at once whether it is free and offers free ones. It works the same for IPv4 and IPv6.
- **Fields from MikroTik** (name, VLAN and gateway of a network, name of a VLAN, description of an address) follow the router. A field that is changed or cleared keeps its own value, *Reset to the router* gives it back.
- **Networks** can be created, divided into equal parts, merged, or found by size with *Find free space*. A network inside another one becomes its subnet by itself.
- **Addresses** open the same panel as the address map, with DNS records and the notes of the plan together.
- **IPv6** is shown in sections of 256 addresses. IPv6 has no broadcast, so the last address of a block is marked instead.
- **Looks** are chosen in Settings, IP plan, or above each network. The choice belongs to the account.

The plan never changes DNS or a router. It is stored in the database and is a part of whole backups.

### Public domains at Webglobe

Domains kept at domena.cz or Webglobe are managed through the Webglobe API, next to the zones of this server and separate from them. Both may have the same name.

1. Create an API key for your user account at Webglobe and add the public IP address of this server to its allowed addresses.
2. Connect the account in Settings, Webglobe. A password works only for an account without two-step sign-in. The token is stored encrypted.
3. On the Zones page choose **Import from Webglobe**. Import only reads.

- **Editing** uses the same form, draft, search and deleting as local zones. Public changes have their own line and button in the bar with unpublished changes, local DNS never changes with them.
- **Publishing** first reads the domain again. When a record was changed at Webglobe meanwhile, nothing is written. Only the changed records are sent, one by one, and when one fails, the finished ones are returned.
- **Warnings** before publishing: private addresses, names without a public record, deleting many records.
- **Large changes** (5 or more deleted records, half of the domain, or 10 or more changes at once) need a tick, the typed name of the domain and a last confirmation. This applies to undo and return as well, and the server refuses them without it.
- **Only shown:** name servers of the domain itself, SOA, DNSSEC and record types the form does not know.
- **Changes made at Webglobe** are loaded every 15 minutes, when the page of the domain is opened, or with *Read again*. They appear in the history and can be undone as well.
- **Backups** contain the connection, the last read records and their history. Restoring a backup never writes to Webglobe. To return a whole domain, open its history after the restore and choose *Return to this point*.

### Backups

**Backups** in the menu makes one file with everything a new server needs, and sends it to other places. The file is always locked with the password of the backups (AES-256, PBKDF2). Nobody can open it without that password, so keep it outside this server too.

| In the backup | Not in the backup |
|---|---|
| the whole database: users, settings, history, IP plan, routers | programs of the system |
| the key that opens stored passwords, the certificate of the web, `aerie.toml` | log files |
| the BIND configuration, all zones, `rndc` and DNSSEC keys | accounts of the system with their passwords |
| settings of the server: network, firewall, name resolution, cron, nginx, SSH service, system services | private keys of the SSH service |
| the installation package of Aerie and a list of installed packages, addresses, routes and disks | files over 512 MB, they are named in the result |

- **Places:** a folder on this server or a mounted disk, SFTP, SCP, FTPS, FTP, SMB. A backup goes to every place that is switched on. **Try** signs in, writes, reads and removes a small file. It also shows the key or the certificate of a new server, so that it can be trusted.
- **When:** every day or every week. A failed backup is repeated every hour, at most three times. The menu shows a mark when the last backup or its test failed.
- **Try backups:** the newest backup is fetched and everything a restore needs is checked, including that BIND can read every zone. Nothing is changed. It runs by hand, after every backup or once a week.
- **Restore:** from a place or from a file. The current state is saved first to `/var/lib/aerie/before-restore`, the last three are kept. If BIND refuses the restored files, the current ones come back. Settings of the server are never put back by themselves.

After a disaster, install a new server from the package inside the backup and put the data back from the command line. Every backup carries `RESTORE.md` with the exact steps, also for DNS without Aerie:

```bash
sudo aerie restore aerie-SERVER-DATE.tar.gz.enc
```

A new folder on this server is created for the account `aerie`. An existing one stays as it is, so give the account the right to write there. Home folders, system folders and folders of DNS cannot be used.

**Copies of DNS files** (Settings) are quick unlocked copies of zones and BIND configuration in `/var/lib/aerie/backups`, by default every day at 2:30, keeping 7 daily, 4 weekly and 6 monthly ones. They contain keys, but not users, history or the MikroTik connection.

### Your own certificate

Replace `/etc/aerie/tls/fullchain.pem` and `/etc/aerie/tls/privkey.pem`, then run `systemctl reload nginx`. The folder `/var/lib/aerie/acme` is ready for HTTP-01 validation.

## Where things are

| What | Where |
|---|---|
| Application | `/opt/aerie` |
| Settings | `/etc/aerie/aerie.toml` |
| Site in nginx | `/etc/nginx/conf.d/aerie.conf` |
| Original script and firewall rules | `/etc/aerie/original/` |
| Data, backups and the encryption key | `/var/lib/aerie` |

## Security

- The web runs as the user `aerie` without rights to DNS files. The service `aerie-agent` writes for it and can do only listed operations on files that the BIND configuration refers to.
- The database is reached through a local socket without a password. When the installer adds MariaDB, it also turns off its network port.
- Failed sign-ins are limited for each address and each name.

Do not put keys, passwords or a real `named.conf` in an issue. Report a security problem privately to the owner of the repository.

## Development

The server is Python (Starlette), the interface is Preact with htm and has no build step.

```
aerie/            application, the interface is in aerie/static
deploy/           services, nginx site, update script, Python packages
tests/            tests and an invented DNS server to run them on
tools/            BIND option list, translation check and building of releases
release/          signed packages for updates from the web
```

The tests do not need BIND or a database:

```bash
python3.14 -m venv .venv
.venv/bin/pip install --require-hashes -r deploy/requirements.txt
.venv/bin/python tests/test_core.py
.venv/bin/python tests/test_backup.py
.venv/bin/python tests/test_remote.py
.venv/bin/python tests/test_ipam.py
.venv/bin/python tests/test_related.py
.venv/bin/python tests/test_release.py
.venv/bin/python tools/check_i18n.py
```

The interface texts are in English in the code, the Czech translation is in `aerie/static/js/cs.js`.

### Releasing a version

Every change of the application gets a new version, and `tools/release.py check` in the automatic checks fails without it.

1. Raise `__version__` in `aerie/__init__.py`.
2. Describe the changes in English and Czech in `tools/changes.json`.
3. Build and sign the package, then commit everything including `release/`:

```bash
.venv/bin/python tools/release.py build --key /path/outside/the/repository/aerie-release-private.pem
```

The private key must never be in the repository. The tool refuses a key stored inside it and stops if it finds any private key among the files.

To replace the keys, run `tools/release.py keygen DIR`, copy the public key to `aerie/release.pub`, raise the version and build with `--new-keys`. Installed applications refuse the new signature, so upgrade each server once from the command line. That installs the new public key and updates from the web work again.

The installer does not need the repository, a package from `release` is enough. It contains one folder with the same name. Add `--upgrade` on a server that already has Aerie:

```bash
tar xzf nsadmin-1.6.0.tar.gz && sudo bash nsadmin-1.6.0/install.sh
```

A signature can also be verified without the application:

```bash
openssl pkeyutl -verify -pubin -inkey aerie/release.pub -rawin -in release/nsadmin-1.6.0.tar.gz -sigfile release/nsadmin-1.6.0.tar.gz.sig
```

## License

[MIT](LICENSE.md). Included components keep their own licenses, see [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).
