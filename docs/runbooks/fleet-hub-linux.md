# Fleet Hub on standalone Linux

This runbook installs the Python Fleet Hub directly on a generic systemd Linux
host. It pins the released `brigadestack==0.33.0` wheel, binds only to
`127.0.0.1`, and keeps the application, secret, and durable data in separate
locations. The Hub coordinates work and stores state. Install worker tools, harnesses,
and credentials separately on the machines that run them.

For a managed virtualization layout, use [Fleet Hub on a Proxmox
LXC](fleet-hub-proxmox.md). For image-based deployments, see the explicitly
preview-status [container recipes](fleet-hub-containers.md).

## Support and evidence boundary

The standalone systemd shape was tested in an isolated Fedora Cloud Base 45 VM
with Python 3.15.0 linked to SQLite 3.53.4, the pinned 0.33.0 wheel, a dedicated
non-root account, and the filesystem restrictions shown below. One event and
database integrity survived a reboot. See the [isolated VM evidence for
#1632](https://github.com/escoffier-labs/brigadestack/issues/1632#issuecomment-7327951094).

The VM used a temporary HTTPS proxy for its dashboard check. This guide
covers the loopback service. The VM rehearsal did not establish minimum
resource requirements. Backup and rollback were tested in a separate
disposable Python container.

## How the pieces connect

The Hub listens only on loopback (`127.0.0.1:3774`). For remote access, put a
separate frontend in front of it that handles authentication and transport
security. Each machine that runs Brigade reports events with its own node
token. When a report fails, the client keeps the event in a size-capped local
spool and sends it again on the next report or on `brigade fleet flush`. The
service reads its admin token, `BRIGADE_FLEET_TOKEN`, from the
`EnvironmentFile` created in section 2. Node tokens are separate credentials
from `brigade fleet nodes add`, and writes need one.

```mermaid
flowchart LR
    subgraph M["Each machine that runs Brigade"]
        C["brigade reports run events<br/>with its node token"]
        S["Local spool"]
    end
    C -->|"hub URL"| F["Separate frontend for remote access:<br/>authentication and transport security"]
    C -.->|"report fails"| S
    S -->|"next report or<br/>brigade fleet flush"| F
    F --> H["brigade fleet serve<br/>on 127.0.0.1:3774"]
    K["EnvironmentFile with the<br/>admin token BRIGADE_FLEET_TOKEN"] --> H
    H --> D["SQLite database in<br/>/var/lib/brigade-hub"]
```

## 1. Verify the runtime

Install Python 3.11 or newer, its `venv` support, and `curl` with the host's
package manager. The Python interpreter must load SQLite with the WAL-reset
fix. This check accepts SQLite 3.51.3 or later and the upstream backport
releases 3.50.7 and 3.44.6. For older version strings, the command prints the
linked version and exits nonzero, including on a distribution backport.
Use the [linked runtime check](fleet-hub-proxmox.md#check-the-sqlite-runtime-before-starting-the-hub)
to identify the package that supplied the library. If that package's changelog
confirms the WAL-reset fix, proceed to step 2. Otherwise, select a fixed
runtime and repeat this check.

```bash
python3 - <<'PY'
import sqlite3
import sys

print("Python:", sys.version.split()[0])
print("linked SQLite:", sqlite3.sqlite_version)
if sys.version_info < (3, 11):
    raise SystemExit("Python 3.11+ is required")
upstream_backports = {(3, 44, 6), (3, 50, 7)}
if sqlite3.sqlite_version_info < (3, 51, 3) and sqlite3.sqlite_version_info not in upstream_backports:
    raise SystemExit("verify a vendor WAL-reset backport or select a fixed SQLite runtime")
PY
```

Do not proceed by upgrading only the SQLite command-line program. Select or
build a Python interpreter linked to a fixed SQLite library, then rerun the
check.

## 2. Create the account, application, data, and secret

Run the provisioning commands as root on a fresh installation. During a
reinstall, preserve the existing environment file and data. The service
account has no login shell
and owns only its mode-0700 data directory. The root-owned application virtual
environment is readable and executable by the account but is not writable by
it.

```bash
useradd --system --home-dir /nonexistent --shell /usr/sbin/nologin brigade-hub
install -d -o root -g root -m 0755 /opt/brigade-hub
python3 -m venv /opt/brigade-hub/venv
/opt/brigade-hub/venv/bin/python -m pip install --only-binary=:all: 'brigadestack==0.33.0'
chown -R root:root /opt/brigade-hub
chmod -R go-w /opt/brigade-hub
install -d -o brigade-hub -g brigade-hub -m 0700 /var/lib/brigade-hub
install -d -o root -g root -m 0755 /etc/brigade-hub
umask 077
printf 'BRIGADE_FLEET_TOKEN=%s\n' "$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')" \
  > /etc/brigade-hub/hub.env
chown root:root /etc/brigade-hub/hub.env
chmod 0600 /etc/brigade-hub/hub.env
```

Confirm the installed release, permissions, interpreter, and the interpreter's
linked SQLite without printing the token:

```bash
/opt/brigade-hub/venv/bin/brigade --version
/opt/brigade-hub/venv/bin/python -c 'import sqlite3,sys; print(sys.version); print(sqlite3.sqlite_version)'
namei -l /opt/brigade-hub/venv/bin/brigade /var/lib/brigade-hub
stat -c '%U:%G %a %n' /etc/brigade-hub/hub.env /var/lib/brigade-hub
```

The final `stat` output must show `root:root 600` for the environment file and
`brigade-hub:brigade-hub 700` for the data directory. systemd reads the
`EnvironmentFile` before dropping privileges. The service account has no
read or write access to the file.

## 3. Test in the foreground

Stop any existing Hub using this database. Start the pinned executable as the
service account. The command starts with a clean environment and passes the
token to the Hub through that process's environment.

```bash
env -i PATH=/usr/bin:/bin HOME=/var/lib/brigade-hub /bin/bash -c '
  set -a
  . /etc/brigade-hub/hub.env
  set +a
  exec runuser --preserve-environment -u brigade-hub -- \
    /opt/brigade-hub/venv/bin/brigade fleet serve \
    --host 127.0.0.1 --port 3774 --db /var/lib/brigade-hub/fleet-hub.db
'
```

In another terminal, verify liveness:

```bash
curl --fail --silent --show-error http://127.0.0.1:3774/health
```

Press Ctrl+C in the first terminal. Do not run the foreground process and the
systemd service against the database at the same time.

## 4. Install the systemd service

Write `/etc/systemd/system/brigade-fleet-hub.service` as root:

```ini
[Unit]
Description=Brigade Fleet Hub
After=network.target

[Service]
Type=simple
User=brigade-hub
Group=brigade-hub
WorkingDirectory=/var/lib/brigade-hub
EnvironmentFile=/etc/brigade-hub/hub.env
Environment=BRIGADE_NO_UPDATE_CHECK=1
ExecStart=/opt/brigade-hub/venv/bin/brigade fleet serve --host 127.0.0.1 --port 3774 --db /var/lib/brigade-hub/fleet-hub.db
Restart=on-failure
RestartSec=5
UMask=0077
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
ProtectSystem=strict
ReadWritePaths=/var/lib/brigade-hub

[Install]
WantedBy=multi-user.target
```

The Hub listens only on loopback. For remote access, use a separate frontend
that handles authentication and transport security.

Load, enable, and start the service:

```bash
systemctl daemon-reload
systemctl enable --now brigade-fleet-hub.service
```

Routine operations are:

```bash
systemctl start brigade-fleet-hub.service
systemctl stop brigade-fleet-hub.service
systemctl status --no-pager brigade-fleet-hub.service
journalctl -u brigade-fleet-hub.service -n 100 --no-pager
journalctl -u brigade-fleet-hub.service -f
```

## 5. Verify before and after reboot

Use an enrolled node on your instance to submit an event through the Brigade
client. Record the service, HTTP, database integrity, and event count.

```bash
systemctl is-enabled brigade-fleet-hub.service
systemctl is-active brigade-fleet-hub.service
curl --fail --silent --show-error http://127.0.0.1:3774/health
runuser -u brigade-hub -- /opt/brigade-hub/venv/bin/python - <<'PY'
import sqlite3

db = sqlite3.connect('/var/lib/brigade-hub/fleet-hub.db')
print('integrity:', db.execute('PRAGMA integrity_check').fetchone()[0])
print('events:', db.execute('SELECT count(*) FROM events').fetchone()[0])
PY
```

Record the event count and confirm that it includes the event just submitted.
Reboot through the operator's normal VM procedure. After the host returns, run
the same block again and also inspect this boot's logs:

```bash
journalctl -b -u brigade-fleet-hub.service --no-pager
```

Pass means the unit is enabled and active, `/health` succeeds, integrity is
`ok`, and the pre-reboot event count is unchanged or higher. Investigate any
lower count or integrity result other than `ok` before relying on the data.

## Backup and schema-aware rollback

Use SQLite's online backup API while the Hub is running. In WAL mode, a copy
of the main database file alone can omit committed writes. Follow the Proxmox runbook's [online backup
procedure](fleet-hub-proxmox.md#8-back-up-the-sqlite-database) and its
[schema-aware upgrade and rollback guidance](fleet-hub-proxmox.md#upgrade-and-rollback),
adapting only the service, application, and data paths from this page.

A restore of a backup taken before the latest committed write loses every
post-backup event, claim, enrollment, revocation, and other write. Preserve the
current database and all `-wal` and `-shm` sidecars before a rollback attempt,
and stop the service before restoring. Check the older release's schema
support before opening the current database with it.

## Remove the application but preserve data

The following removes the unit, secret, application virtual environment, and
service account. It intentionally leaves `/var/lib/brigade-hub` untouched,
including the database and every SQLite sidecar. Take and verify an online
backup first.

```bash
systemctl disable --now brigade-fleet-hub.service
rm -f /etc/systemd/system/brigade-fleet-hub.service
systemctl daemon-reload
systemctl reset-failed brigade-fleet-hub.service || true
rm -f /etc/brigade-hub/hub.env
rmdir /etc/brigade-hub 2>/dev/null || true
rm -rf /opt/brigade-hub
userdel brigade-hub
find /var/lib/brigade-hub -maxdepth 1 -mindepth 1 -printf '%f\n'
```

Do not run `rm`, `git clean`, a package-manager purge hook, or a recursive
ownership change on `/var/lib/brigade-hub`. After account removal, record the
directory's numeric owner (`stat -c '%u:%g %a %n' /var/lib/brigade-hub`) so a
future reinstall can deliberately restore ownership without deleting data.
