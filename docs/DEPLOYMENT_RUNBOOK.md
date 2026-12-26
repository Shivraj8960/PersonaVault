# PERSONA Vault deployment runbook — Parrot OS self-hosted

**Status: PLAN ONLY — NOT APPROVED TO DEPLOY.** Commands below are templates for
a later, explicitly approved change window. None were run while preparing this
document. Do not stage, commit, push, or start the service as part of this
planning task.

## Readiness verdict

The local staging validation in
[`STAGING_VALIDATION_REPORT.md`](STAGING_VALIDATION_REPORT.md) passed, including
a loopback-only app, a temporary HTTPS proxy, secure cookies and headers,
synthetic account/profile/backup/recovery flows, and a same-version restore and
restart. **Production remains NOT READY.** No production Parrot OS host, public
domain/certificate, real backup destination, monitoring, service account, or
previous-release rollback artifact has been validated.

The staging report's binary hashes are **not production release artifacts**.
Those binaries were built with a temporary `CARGO_MANIFEST_DIR` and that
temporary tree has been removed. Build each production release from its final
immutable release directory so the binary's embedded frontend path points to
the matching `frontend/` tree. Do not copy a staging binary into production.

## Deployment shape and boundaries

- One PERSONA Vault process and its SQLite database on the same Parrot OS host.
  The app listens on `127.0.0.1:8001`; only Nginx is public. Do not put SQLite
  on NFS, a shared filesystem, or a remote block mount, and do not run multiple
  app workers against one database.
- Nginx terminates TLS, rejects unknown public hosts, and sends a fixed
  canonical `Host` upstream. The app does not trust forwarded host/protocol
  headers or provide its own public-host allowlist.
- Set production mode and `PERSONAVAULT_COOKIE_SECURE=true`. HSTS includes
  `includeSubDomains`; use the public domain only after confirming every
  subdomain is HTTPS-ready.
- Encryption is **server-side encryption at rest**, not client-side or
  zero-knowledge encryption. The service handles passwords/recovery keys and
  can process profile plaintext during authorized operations.
- `GET /api/health` is an unauthenticated readiness/database check, not an
  authentication or authorization mechanism.
- Keep the environment, TLS private key, backup passphrase, SSH key, logs, and
  backup artifacts outside the release checkout. Never put credentials,
  recovery keys, or passphrases in the environment file, command arguments,
  source tree, or logs.

## Decisions required before deployment

Fill these in and approve them before running any install/change commands:

| Required input | Needed decision |
| --- | --- |
| Parrot host | Parrot OS release, kernel, architecture (`x86_64`/`aarch64`), physical/VPS location, provider, available RAM/CPU/disk, filesystem, disk encryption, and whether the host already serves other sites |
| Public network | Canonical FQDN, public IPv4/IPv6 addresses, DNS operator, NAT/firewall owner, whether ports 80/443 are reachable, SSH/admin access restrictions, and whether a CDN/load balancer is in front |
| TLS | Certificate issuer and renewal owner, certificate/key paths, ACME challenge method if applicable, and confirmation that all subdomains can honor HSTS `includeSubDomains` |
| Nginx/systemd | Existing Nginx version and include layout, existing default virtual hosts, systemd version, service account/group availability, and approved change/restart window |
| Release | Approved commit/tag, release ID, build operator, pinned Rust toolchain (the validation used Rust/Cargo 1.99.1; SQLx 0.9.1 requires Rust 1.94+), package/checksum trust channel, and an actual previous known-good release at its own immutable path |
| Backup destination | Destination type and location (for the examples below, a separate SSH host), host key, restricted remote account/directory, network route, encryption-at-rest controls, retention, replication, and restoration access |
| Recovery custody | How the independent administrative backup passphrase is generated, delivered, stored out-of-band, rotated, and recovered by authorized operators. The passphrase must not be copied beside remote backup artifacts. |
| Service objectives | RPO, RTO, backup cadence, acceptable offline-backup outage, maintenance window, retention/deletion policy, expected users and traffic, and restore/rollback decision owner |
| Monitoring | Trusted health-check source, alert destination/on-call owner, disk/CPU/memory/file-descriptor thresholds, TLS-expiry threshold, backup-age threshold, and log retention/access policy |

The examples use `/opt/personavault`, `/var/lib/personavault`,
`/var/backups/personavault`, `personavault`, `vault.example.invalid`, and the
standard Debian-family Nginx paths as placeholders. Confirm Parrot's actual
layout and current configuration before adapting them. Do not blindly replace
or disable an existing Nginx default site. `tee` examples below overwrite their
target; use them only for first install after confirming the target does not
already exist. For an upgrade, inspect and back up the existing file, review a
diff, then apply an approved change. Re-enter shell variables if the steps are
run in separate terminal sessions.

Parrot OS is Debian-derived, but this plan does not assume its installed Nginx,
systemd, package versions, firewall, or include files. At runtime the app needs
the built Linux binary and release assets, not Node or Cargo. Building and
qualifying on the host needs a compatible Rust toolchain (SQLx 0.9.1 requires
Rust 1.94+; validation used 1.99.1), and the full browser qualification needs
Node 24 and Chrome in an isolated test environment. Reserve memory/CPU headroom
for SQLite, Argon2 work, and bounded image/backup KDF work; no Parrot capacity
or load test has been performed.

## 1. Read-only host preflight

Run only after the host and change window are selected. These inspect the host;
they do not install or alter services.

```sh
cat /etc/os-release
uname -m
systemd --version
nginx -v
command -v apt-get
df -h
free -h
sudo ss -ltnp
sudo nginx -t
```

Review the existing Nginx configuration/include tree and confirm there is no
conflicting `default_server` on the selected listeners before installing the
virtual host. If a CDN or another proxy is present, do not trust client
forwarding headers or open the origin directly; define the trusted network
boundary separately.

## 2. Create the service identity and private state paths

These are first-install commands. If the account/group already exists, inspect
its ownership and do not recreate or repurpose it.

```sh
getent group personavault
getent passwd personavault

sudo groupadd --system personavault
sudo useradd --system \
  --gid personavault \
  --home-dir /var/lib/personavault \
  --no-create-home \
  --shell /usr/sbin/nologin \
  personavault

sudo install -d -o root -g root -m 0755 /opt/personavault
sudo install -d -o root -g root -m 0755 /opt/personavault/releases
sudo install -d -o personavault -g personavault -m 0700 /var/lib/personavault
sudo install -d -o root -g root -m 0700 /var/backups/personavault
sudo install -d -o root -g root -m 0700 /var/backups/personavault/local
sudo install -d -o root -g personavault -m 0750 /etc/personavault
```

The service-owned state directory is local to the host. The app creates the
SQLite file and WAL sidecars as `0600` and rejects a database parent with
group/other access. Do not manually relax those modes. The local administrative
backup directory is root-only; the app process does not need access to backup
artifacts or the backup passphrase.

## 3. Install and build an immutable release with its frontend

Set the following values to the approved release and a clean, trusted checkout.
The release ID should uniquely identify the approved commit (for example, the
full commit hash); do not use a mutable branch name as the release identity.

```sh
ROOT=/opt/personavault
RELEASE_ID='REPLACE_WITH_APPROVED_COMMIT_OR_TAG'
CHECKOUT='/path/to/verified/personavault-checkout'
BUILD_USER='REPLACE_WITH_DEPLOYMENT_USER'
BUILD_GROUP='REPLACE_WITH_DEPLOYMENT_GROUP'
RELEASE_DIR="$ROOT/releases/$RELEASE_ID"

git -C "$CHECKOUT" rev-parse "$RELEASE_ID^{commit}"
sudo install -d -o "$BUILD_USER" -g "$BUILD_GROUP" -m 0750 "$RELEASE_DIR"
git -C "$CHECKOUT" archive --format=tar "$RELEASE_ID" |
  tar --extract --file=- --directory="$RELEASE_DIR" \
    --no-same-owner --no-same-permissions

test -f "$RELEASE_DIR/server/Cargo.toml"
test -f "$RELEASE_DIR/server/Cargo.lock"
test -d "$RELEASE_DIR/frontend"
```

`git archive` includes only tracked files at the selected commit; it does not
copy ignored local databases, backups, build output, or untracked task reports.
Verify the commit and package through the organization's trusted release
channel before extraction. The archive root must contain `server/` and
`frontend/` directly.

Build as the approved unprivileged deployment/build user, from the final
`RELEASE_DIR` path. Do not build in `/tmp` and move the binary afterward:

```sh
cd "$RELEASE_DIR/server"
rustc --version
cargo --version
cargo fmt --all -- --check
cargo check --all-targets --locked
cargo test --all-targets --locked
cargo clippy --all-targets --locked -- -D warnings
cargo audit
cargo build --release --locked

cd "$RELEASE_DIR"
node --check frontend/config.js
node --check frontend/api.js
node --check frontend/profiles.js
node --check frontend/sharing.js
node --check frontend/backups.js
node --check frontend/app.js
node --check frontend/tests/api.test.cjs
node --check frontend/tests/browser-smoke.mjs
node --check frontend/tests/backend-browser-integration.mjs
node --check frontend/tests/private-search-benchmark.mjs
node --test frontend/tests/*.test.cjs
node frontend/tests/browser-smoke.mjs
node frontend/tests/backend-browser-integration.mjs
```

Run browser checks in the approved isolated test environment with Chrome
available. Ensure no `PERSONAVAULT_DATABASE_PATH` or other inherited
`PERSONAVAULT_*` variable can point a test at a configured/live database. The
tests should use synthetic temporary data only. Do not run `cargo update` in a
release build. Current locked verification is documented in the staging report;
production qualification must still pass on the selected Parrot build
environment.

After verifying the release binary and `backup` tool, record their exact
checksums in the approved release manifest:

```sh
cd "$RELEASE_DIR"
sha256sum server/target/release/personavault server/target/release/backup \
  > release.sha256
sha256sum --check release.sha256
```

Do not publish only the executable. Retain the matching release tree (including
`frontend/`, source, `Cargo.lock`, migrations, and `backup` binary) at its
immutable `RELEASE_DIR`, with root ownership and service-group read/traverse
access:

```sh
sudo chown -R root:personavault "$RELEASE_DIR"
sudo find "$RELEASE_DIR" -type d -exec chmod 0750 {} +
sudo find "$RELEASE_DIR" -type f -exec chmod 0640 {} +
sudo chmod 0750 \
  "$RELEASE_DIR/server/target/release/personavault" \
  "$RELEASE_DIR/server/target/release/backup"
```

The app serves assets from the `frontend/` directory derived from compile-time
`CARGO_MANIFEST_DIR`. Nginx proxies to the app; it does not need a separate
frontend document root. Keep every release tree immutable and in place for as
long as its binary could be selected for rollback.

## 4. Configure runtime settings and systemd

Create a non-secret environment file. Replace values only after the inputs above
are approved:

```sh
sudo tee /etc/personavault/personavault.env >/dev/null <<'EOF'
PERSONAVAULT_ENVIRONMENT=production
PERSONAVAULT_HOST=127.0.0.1
PERSONAVAULT_PORT=8001
PERSONAVAULT_DATABASE_PATH=/var/lib/personavault/persona.db
PERSONAVAULT_DB_MAX_CONNECTIONS=5
PERSONAVAULT_SQLITE_BUSY_TIMEOUT_MS=5000
PERSONAVAULT_SESSION_TTL_SECONDS=86400
PERSONAVAULT_SESSION_IDLE_TTL_SECONDS=1800
PERSONAVAULT_COOKIE_SECURE=true
PERSONAVAULT_MAX_REQUEST_BODY_BYTES=2097152
PERSONAVAULT_LOG_LEVEL=info
EOF
sudo chown root:personavault /etc/personavault/personavault.env
sudo chmod 0640 /etc/personavault/personavault.env
```

Install the unit only after confirming the `StateDirectory` and hardening
directives are supported by the selected systemd version:

```sh
sudo tee /etc/systemd/system/personavault.service >/dev/null <<'EOF'
[Unit]
Description=PERSONA Vault
After=network.target

[Service]
Type=simple
User=personavault
Group=personavault
WorkingDirectory=/opt/personavault/current
EnvironmentFile=/etc/personavault/personavault.env
ExecStart=/opt/personavault/current/server/target/release/personavault
Restart=on-failure
RestartSec=3s
KillSignal=SIGTERM
TimeoutStopSec=60s
UMask=0077
StateDirectory=personavault
StateDirectoryMode=0700
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictSUIDSGID=true
LockPersonality=true
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
ReadWritePaths=/var/lib/personavault

[Install]
WantedBy=multi-user.target
EOF
sudo chown root:root /etc/systemd/system/personavault.service
sudo chmod 0644 /etc/systemd/system/personavault.service
sudo systemctl daemon-reload
```

The app automatically runs its embedded migrations at startup. The Task 10
SQLx 0.9.1 change altered no migration files; this is not approval to migrate
an existing database. If existing data or a schema change is involved, stop and
obtain a separate backup/migration plan.

## 5. Set the stable release pointer

Atomically point `current` at the already-built immutable release. Do not
replace files inside the current release directory:

```sh
ROOT=/opt/personavault
RELEASE_DIR="$ROOT/releases/$RELEASE_ID"
NEXT_LINK="$ROOT/.current.next.$$"

sudo test -x "$RELEASE_DIR/server/target/release/personavault"
sudo test -d "$RELEASE_DIR/frontend"
sudo ln -s "$RELEASE_DIR" "$NEXT_LINK"
sudo mv -Tf "$NEXT_LINK" "$ROOT/current"
sudo stat -c '%U:%G %a %n' "$ROOT/current" "$RELEASE_DIR" \
  "$RELEASE_DIR/server/target/release/personavault" "$RELEASE_DIR/frontend"
```

`current` may be used by systemd, but the executable's embedded frontend path
must continue to resolve to the immutable release it was built from. A
release-specific binary, its exact frontend tree, source, lockfile, and backup
tool form one rollback unit.

## 6. Configure Nginx HTTPS and canonical Host

Provision the TLS certificate through the approved host certificate workflow
before enabling the TLS virtual host. The certificate file and key path below
are placeholders; use the actual trusted certificate chain and private key.
Do not put the private key in `/opt/personavault`. The Nginx master should read
the root-owned private key (normally `0600`); do not make it readable by the
app service account. Confirm the certificate name and expiry:

```sh
DOMAIN='vault.example.invalid'
TLS_CERT='/etc/letsencrypt/live/vault.example.invalid/fullchain.pem'
TLS_KEY='/etc/letsencrypt/live/vault.example.invalid/privkey.pem'
sudo openssl x509 -in "$TLS_CERT" -noout -checkhost "$DOMAIN" -dates
sudo openssl x509 -in "$TLS_CERT" -noout -checkend 2592000
sudo stat -c '%U:%G %a %n' "$TLS_KEY"
```

Replace the example domain and certificate paths before use. The certificate
must be renewed by the approved workflow, and renewal must include a reviewed
`nginx -t` and reload.

First add HTTP-context policy settings. On the standard Debian-family Nginx
layout, files under `conf.d/` are included from the `http {}` block; verify this
with the read-only config review before use:

```sh
sudo tee /etc/nginx/conf.d/personavault-policy.conf >/dev/null <<'EOF'
server_tokens off;
log_format personavault '$time_iso8601 $request_method $status $request_time';
limit_req_zone $binary_remote_addr zone=personavault_client:10m rate=10r/s;
EOF
sudo chown root:root /etc/nginx/conf.d/personavault-policy.conf
sudo chmod 0644 /etc/nginx/conf.d/personavault-policy.conf
```

The `10r/s` plus burst below is only a starting point from the deployment
template, not a load-tested production limit. Tune it to the host and expected
clients. With a direct Nginx edge, `$binary_remote_addr` is the peer address. If
a CDN/load balancer is selected, separately define and restrict trusted proxy
ranges; do not accept arbitrary forwarded client addresses.

Create the virtual-host template after replacing `vault.example.invalid` and
the certificate paths. Ensure only one default server exists per listener:

```sh
sudo tee /etc/nginx/sites-available/personavault.conf >/dev/null <<'EOF'
server {
    listen 80 default_server;
    server_name _;
    return 444;
}

server {
    listen 80;
    server_name vault.example.invalid;
    access_log /var/log/nginx/personavault-access.log personavault;
    return 308 https://vault.example.invalid$request_uri;
}

server {
    listen 443 ssl default_server;
    server_name _;
    ssl_certificate     /etc/letsencrypt/live/vault.example.invalid/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/vault.example.invalid/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    return 444;
}

server {
    listen 443 ssl;
    server_name vault.example.invalid;
    ssl_certificate     /etc/letsencrypt/live/vault.example.invalid/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/vault.example.invalid/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    access_log /var/log/nginx/personavault-access.log personavault;
    error_log  /var/log/nginx/personavault-error.log warn;
    client_max_body_size 12m;

    location / {
        limit_req zone=personavault_client burst=30 nodelay;
        proxy_pass http://127.0.0.1:8001;
        proxy_http_version 1.1;
        proxy_set_header Host vault.example.invalid;
        proxy_set_header Connection "";
        proxy_set_header Forwarded "";
        proxy_set_header X-Forwarded-For "";
        proxy_set_header X-Forwarded-Host "";
        proxy_set_header X-Forwarded-Proto "";
        proxy_set_header X-Real-IP "";
        proxy_request_buffering off;
        proxy_buffering off;
        proxy_read_timeout 60s;
    }
}
EOF
sudo chown root:root /etc/nginx/sites-available/personavault.conf
sudo chmod 0644 /etc/nginx/sites-available/personavault.conf
```

The `12m` Nginx body cap is required for base64 portable-backup requests; the
application enforces stricter route-specific limits. The access format
intentionally omits paths, query strings, client IP, cookies, headers, and
bodies. Keep request/response body capture disabled in Nginx and all telemetry.
Protect the Nginx error log as it can contain request diagnostics.

After reviewing the existing config and installing the rendered file:

```sh
sudo ln -s /etc/nginx/sites-available/personavault.conf \
  /etc/nginx/sites-enabled/personavault.conf
sudo nginx -t
if systemctl is-active --quiet nginx; then
  sudo systemctl reload nginx
else
  sudo systemctl enable --now nginx
fi
```

Add IPv6 listeners and firewall rules only if public IPv6 is actually routed to
this host. Do not expose port `8001`; only the reviewed public ports (usually
80/443) should reach Nginx. Restrict SSH/admin access using the host's approved
firewall. Do not blindly install/enable a new firewall over existing Parrot
network rules.

## 7. Start and verify the service

After the release pointer, environment, unit, DNS, certificate, and Nginx config
are reviewed:

```sh
sudo systemctl enable --now personavault
sudo systemctl is-active --quiet personavault
sudo systemctl status --no-pager personavault
sudo ss -ltnp
sudo stat -c '%U:%G %a %n' /var/lib/personavault \
  /var/lib/personavault/persona.db

DOMAIN='vault.example.invalid'
curl --fail --silent --show-error --output /dev/null \
  --write-out 'local app health: HTTP %{http_code}\n' \
  http://127.0.0.1:8001/api/health
curl --fail --silent --show-error --output /dev/null \
  --write-out 'public HTTPS health: HTTP %{http_code}\n' \
  --resolve "$DOMAIN:443:127.0.0.1" "https://$DOMAIN/api/health"
curl --silent --show-error --output /dev/null \
  --write-out 'HTTP redirect: %{http_code} %{redirect_url}\n' \
  --resolve "$DOMAIN:80:127.0.0.1" "http://$DOMAIN/"
curl --silent --show-error --head \
  --resolve "$DOMAIN:443:127.0.0.1" "https://$DOMAIN/"
```

Do not use `-k` for the canonical production certificate check. A separate
unknown-host test can use `curl --insecure` only to complete TLS against the
default virtual host; expected behavior for `return 444` is a closed
connection/no valid HTTP response. Check that the app listener is loopback-only
and that Nginx is the only public listener.

Inspect service/log status without collecting account/profile data:

```sh
sudo systemctl show personavault -p ActiveState -p SubState -p NRestarts
sudo journalctl -u personavault --since '30 minutes ago' --no-pager
sudo tail -n 100 /var/log/nginx/personavault-error.log
sudo df -h /var/lib/personavault /var/backups/personavault
```

Use a trusted monitor to check `/api/health`, service restarts, disk capacity,
CPU/memory/file descriptors, TLS expiry, Nginx errors, and age/success of
off-host backup artifacts. Keep the health probe on an approved monitoring
network. Alert on failures without collecting profiles, passwords, recovery
keys, request bodies, cookies, or sensitive URLs. The app has no separate
liveness endpoint.

## 8. Encrypted off-host administrative backups

The `backup` binary is an explicit offline tool, not an HTTP endpoint. Its
passphrase file must be regular and mode `0600`; the backup artifact is also
`0600`. Never copy a live SQLite main file by itself. This procedure stops the
single app process so the operational model and backup are easy to reason
about; schedule the resulting outage to fit the approved RPO/RTO. The
administrative CLI runs as root in these examples so the app account cannot
read the passphrase or backup directory.

Provision an independently generated high-entropy passphrase file using the
approved secret-delivery mechanism. The placeholder below is a *file path*,
not the passphrase. Keep it root-only so the app account cannot read it:

```sh
sudo install -o root -g root -m 0600 \
  /securely/provisioned/path/backup-passphrase \
  /etc/personavault/backup-passphrase
sudo stat -c '%U:%G %a %n' /etc/personavault/backup-passphrase
```

Create a unique artifact while ensuring the service starts again even when the
backup command returns an error. The shell variables from this block are reused
by the following transfer block:

```sh
STAMP=$(date -u +%Y%m%dT%H%M%SZ)
BACKUP_NAME="persona-${STAMP}.pvdbbackup"
BACKUP_FILE="/var/backups/personavault/local/$BACKUP_NAME"
BACKUP_BIN=/opt/personavault/current/server/target/release/backup

sudo systemctl is-active --quiet personavault || exit 1
sudo systemctl stop personavault || exit 1
restart_personavault() { sudo systemctl start personavault; }
trap restart_personavault EXIT HUP INT TERM
BACKUP_STATUS=0
sudo "$BACKUP_BIN" create \
  --source /var/lib/personavault/persona.db \
  --output "$BACKUP_FILE" \
  --passphrase-file /etc/personavault/backup-passphrase || BACKUP_STATUS=$?
sudo systemctl start personavault || exit 1
trap - EXIT HUP INT TERM
sudo systemctl is-active --quiet personavault || exit 1
test "$BACKUP_STATUS" -eq 0 || exit "$BACKUP_STATUS"
sudo stat -c '%U:%G %a %s %n' "$BACKUP_FILE"
```

For the SSH example, first provision a remote account/directory restricted to
receiving this app's encrypted backup artifacts. Pin/verify its SSH host key
through the trusted channel. Store the client SSH key root-only and restrict it
to the backup destination. Do not disable host-key checking.

```sh
REMOTE_USER='REPLACE_WITH_RESTRICTED_BACKUP_USER'
REMOTE_HOST='REPLACE_WITH_APPROVED_BACKUP_HOST'
REMOTE_DIR='/REPLACE_WITH_PRIVATE_REMOTE_DIRECTORY'
SSH_KEY='/root/.ssh/personavault-backup'

sudo sh -c \
  'umask 077; cd /var/backups/personavault/local && sha256sum "$1" > "$1.sha256"' \
  sh "$BACKUP_NAME"
sudo rsync -a --chmod=F600,D700 \
  -e "ssh -i $SSH_KEY -o BatchMode=yes -o IdentitiesOnly=yes" \
  "$BACKUP_FILE" "$BACKUP_FILE.sha256" \
  "${REMOTE_USER}@${REMOTE_HOST}:${REMOTE_DIR}/"
sudo ssh -i "$SSH_KEY" -o BatchMode=yes -o IdentitiesOnly=yes \
  "${REMOTE_USER}@${REMOTE_HOST}" \
  "cd '$REMOTE_DIR' && sha256sum -c '$BACKUP_NAME.sha256'"
```

Verify the copied checksum on the destination over the verified SSH connection
and record the artifact ID, time, checksum, and destination in the operator
backup log. Keep the passphrase separately from both local and remote backup
copies. Approve retention, pruning, restore permissions, and an out-of-band
passphrase recovery process before automating this sequence. Do not add a timer
until service restart-on-failure behavior and the scheduled outage are designed
and tested.

## 9. Restore to a new path and controlled database switch

Never restore over the configured database. Download/copy one chosen encrypted
artifact to a private local staging directory, verify its checksum, then use
the matching release's `backup` binary to restore to a **new, nonexistent**
file. The tool authenticates/decrypts in a private workspace and checks SQLite
integrity and foreign keys before publishing the destination.

```sh
RESTORE_ID='REPLACE_WITH_UTC_RESTORE_ID'
RESTORE_DIR=/var/lib/personavault/restore
RESTORED_DB="$RESTORE_DIR/persona-$RESTORE_ID.sqlite3"
BACKUP_NAME='REPLACE_WITH_ARTIFACT.pvdbbackup'
BACKUP_FILE="/var/backups/personavault/local/$BACKUP_NAME"
BACKUP_BIN=/opt/personavault/current/server/target/release/backup

sudo rsync -a --chmod=F600,D700 \
  -e "ssh -i $SSH_KEY -o BatchMode=yes -o IdentitiesOnly=yes" \
  "${REMOTE_USER}@${REMOTE_HOST}:${REMOTE_DIR}/${BACKUP_NAME}" "$BACKUP_FILE"
sudo rsync -a --chmod=F600,D700 \
  -e "ssh -i $SSH_KEY -o BatchMode=yes -o IdentitiesOnly=yes" \
  "${REMOTE_USER}@${REMOTE_HOST}:${REMOTE_DIR}/${BACKUP_NAME}.sha256" \
  "$BACKUP_FILE.sha256"
sudo sh -c \
  'cd /var/backups/personavault/local && sha256sum -c "$1.sha256"' \
  sh "$BACKUP_NAME"

sudo install -d -o root -g root -m 0700 "$RESTORE_DIR"
sudo test ! -e "$RESTORED_DB" || { echo 'restore target already exists; refusing' >&2; exit 1; }
sudo "$BACKUP_BIN" restore \
  --backup "$BACKUP_FILE" \
  --output "$RESTORED_DB" \
  --passphrase-file /etc/personavault/backup-passphrase
sudo stat -c '%U:%G %a %s %n' "$RESTORED_DB"
```

Review the restore result and recorded source/checksum before an approved
switch. To switch, use a maintenance window and preserve the previous database
and any WAL/SHM sidecars as a protected recovery set. Do not delete them during
the rollback window:

```sh
set -eu
DB=/var/lib/personavault/persona.db
HOLD_DIR="/var/lib/personavault/pre-restore-$RESTORE_ID"

sudo test ! -e "$HOLD_DIR" || { echo 'hold path already exists; refusing' >&2; exit 1; }
sudo systemctl stop personavault || exit 1
sudo install -d -o root -g root -m 0700 "$HOLD_DIR"
sudo mv "$DB" "$HOLD_DIR/persona.db"
for suffix in -wal -shm; do
  if sudo test -e "$DB$suffix"; then
    sudo mv "$DB$suffix" "$HOLD_DIR/persona.db$suffix"
  fi
done
sudo mv "$RESTORED_DB" "$DB"
sudo chown personavault:personavault "$DB"
sudo chmod 0600 "$DB"
sudo systemctl start personavault || exit 1
sudo systemctl is-active --quiet personavault || exit 1
if ! curl --fail --silent --show-error --output /dev/null \
  http://127.0.0.1:8001/api/health; then
  sudo systemctl stop personavault
  echo 'restored database health check failed; service stopped for operator review' >&2
  exit 1
fi
```

This is a planned maintenance operation, not a command block to run without an
approved restore decision and a tested recovery path. If any switch step fails,
leave the service stopped and follow the recorded file-switch rollback
procedure. Restore drills should use synthetic or explicitly authorized data.
Do not inspect profile content to validate a backup.

## 10. Application rollback

Application rollback is separate from restoring a database. Before a release,
retain a tested previous immutable tree containing that version's binary,
frontend, source, lockfile, migrations, and backup tool. Confirm schema
compatibility before starting an older binary. The Task 10.3 drill used a copy
of the same release only; no actual previous release was supplied, so
cross-version rollback is still unproven.

For a compatible previous release, after preserving service/error-log evidence:

```sh
PREVIOUS_RELEASE='/opt/personavault/releases/REPLACE_WITH_VERIFIED_PREVIOUS_RELEASE'
NEXT_LINK="/opt/personavault/.current.rollback.$$"

sudo test -x "$PREVIOUS_RELEASE/server/target/release/personavault" || exit 1
sudo test -d "$PREVIOUS_RELEASE/frontend" || exit 1
sudo systemctl stop personavault || exit 1
sudo ln -s "$PREVIOUS_RELEASE" "$NEXT_LINK"
sudo mv -Tf "$NEXT_LINK" /opt/personavault/current
sudo systemctl start personavault || exit 1
sudo systemctl is-active --quiet personavault || exit 1
if ! curl --fail --silent --show-error --output /dev/null \
  http://127.0.0.1:8001/api/health; then
  sudo systemctl stop personavault
  echo 'rollback health check failed; service stopped for operator review' >&2
  exit 1
fi
```

Do not roll back by replacing only the executable or lockfile. Do not restore a
database snapshot unless the approved recovery decision requires it; an older
binary may not understand a newer schema. No down-migrations are provided.
Future schema changes require their own migration, backup, compatibility, and
rollback plan.

## Acceptance checklist before public use

- [ ] The selected Parrot release, architecture, systemd/Nginx versions, package
      sources, storage, and firewall behavior are recorded and approved.
- [ ] A clean approved commit is built from its final immutable release path;
      checks, tests, audit, checksum, and matching frontend are verified.
- [ ] The dedicated service account has no interactive login; release files are
      read-only to it and state/backup directories are private.
- [ ] The app binds only to loopback; port 8001 is unreachable from external
      networks.
- [ ] DNS, certificate chain/renewal, HTTP redirect, unknown-host rejection,
      canonical upstream Host, secure cookies, security headers, and HSTS
      subdomain readiness are checked.
- [ ] Same-origin/CSRF and forwarded-header behavior is tested against the
      selected real proxy using synthetic data in staging.
- [ ] Nginx access logs omit URLs, query strings, client IP, cookies, headers,
      and bodies; body capture is disabled and log access/retention is approved.
- [ ] Graceful SIGTERM, service restart behavior, health check, resource
      headroom, disk alerts, TLS-expiry alert, and backup-age alert are tested.
- [ ] Synthetic end-to-end registration/login/unlock/profile/recovery/portable
      backup flows pass in staging; no real account/profile data is used for
      this acceptance test.
- [ ] An encrypted administrative backup is created after a clean service stop,
      restored to a new path, and integrity/foreign-key checks pass.
- [ ] A copy is verified at the approved off-host destination; its passphrase
      is separately recoverable by authorized operators.
- [ ] Backup cadence, RPO/RTO, retention, maintenance outage, restore owner, and
      emergency contacts are documented and approved.
- [ ] A prior release and its matching frontend/source/lockfile are available,
      and rollback to that actual version is tested in staging.
- [ ] The production owner explicitly accepts the residual server-side
      encryption, availability, host-compromise, and operator-access risks.

Until every required gate is approved, keep the service private and do not
deploy publicly.
