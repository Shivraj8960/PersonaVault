# PERSONA Vault public VPS deployment plan

**Status: PLAN ONLY — NOT APPROVED TO DEPLOY.** This is a copyable runbook for
a later, explicitly approved change window on a new, dedicated VPS. No hosting
was purchased and none of the commands below were executed while writing this
document. Do not stage, commit, push, or run a deployment from this planning
task.

## Readiness verdict

The isolated Task 10.3 staging report records passing locked Rust checks,
synthetic browser/backend flows, a temporary Nginx/TLS proxy, and encrypted
administrative backup/restore to a new synthetic database path. It does **not**
validate public DNS, a publicly trusted certificate or its renewal, an actual
VPS firewall, production monitoring, load-tested edge limits, or rollback to an
actual previous release. **PERSONA Vault is not approved for public exposure.**

The current app is a single-process Rust/Axum service with local SQLite and a
static vanilla-JavaScript frontend. Its executable embeds the frontend location
from `CARGO_MANIFEST_DIR`; build each release from its final immutable path and
retain that release's matching `frontend/` directory. The Task 10.3 temporary
binary hashes are not production release artifacts.

## 1. Recommended VPS and operating system

Start with one x86_64 VM close to the expected users. These are capacity
recommendations, not measured user limits or an availability guarantee:

| Option | Suggested provision | Good for | Main constraints |
| --- | --- | --- | --- |
| Small | **2 vCPU, 4 GiB RAM, 80 GiB SSD/NVMe** | A private service for a small user group and modest, bursty traffic | Single VM is a single point of failure. Concurrent Argon2, image decoding, SQLite writes, backups, and builds compete for CPU and memory. |
| Growing | **4 vCPU, 8 GiB RAM, 160 GiB SSD/NVMe** | More users, larger local release history, and more headroom for concurrent work | Still one app process and one SQLite file. This is vertical capacity, not high availability or multi-worker scale-out. |

Do not choose a 1–2 GiB plan for public production without a representative,
isolated load test and explicit memory monitoring. Application work is bounded,
but it is not free: password KDF work uses 19 MiB Argon2id profiles and at most
two KDF jobs; portable-backup KDF work is 64 MiB; image decoding can allocate
64 MiB per job with two image jobs allowed. The runtime, Nginx, OS, SQLite, page
cache, and build/test tools need additional memory. Avoid swap as a substitute
for sufficient RAM.

Keep at least 20 GiB free for OS updates, logs, immutable release trees, build
output, and backup staging; alert before the free space is exhausted. Database
growth must be tracked separately. The administrative backup tool currently
caps the SQLite source plus WAL at **256 MiB**; exceeding that needs a separately
reviewed backup design, not a larger VPS alone. No performance/load test has
established a supported account count or request rate.

**OS recommendation:** Debian 13 stable (Trixie) or Ubuntu 26.04 LTS, 64-bit,
using the provider's maintained server image. Ubuntu 24.04 LTS remains an
alternative if that is the provider's supported image and standard security
maintenance is sufficient. Prefer a stable/LTS server release over a rolling
security distribution for a public service. Confirm the selected image's
security-support window, architecture, kernel, Nginx, systemd, and package
versions before purchase. This plan recommends x86_64; qualify aarch64
separately before using it.

### Dated cost guide

Prices below are provider-listing observations accessed **2026-12-26**. They
are compute-only examples, not an offer or a full operating budget. Region,
availability, IPv4 billing, taxes/VAT, currency, bandwidth overages, and
provider pricing can change. Off-host backup storage, domain registration,
monitoring, support, and operator time are not included.

| Size | Example listing | Approximate listed monthly price |
| --- | --- | ---: |
| Small | Hetzner Cloud CPX22, 2 vCPU / 4 GB / 80 GB NVMe, listed for EU-Central NBG1 | €16.99, excluding VAT |
| Small | DigitalOcean Basic Droplet, 2 vCPU / 4 GiB / 80 GiB | US$24 |
| Growing | Hetzner Cloud CPX32, 4 vCPU / 8 GB / 160 GB NVMe, listed for EU-Central NBG1 | €30.49, excluding VAT |
| Growing | DigitalOcean Basic Droplet, 4 vCPU / 8 GiB / 160 GiB | US$48 |

Treat these as comparable size examples, not a provider endorsement. Recheck the
provider's checkout and regional availability before choosing; Hetzner's prices
vary by location and its page identifies separate network/IP resources. Digital
Ocean says its Droplet figures are effective January 1, 2026. Let's Encrypt
certificates are free; DNS/domain registration is still separately priced.

### Operator maintenance estimate

Budget an initial **one to two operator-days** for a carefully reviewed first
install, DNS/TLS validation, backup custody, alert setup, and acceptance checks.
Afterward, plan for at least **2–4 operator-hours per month**, plus on-call time:
review security updates and provider notices weekly; apply urgent security
patches promptly; perform a planned monthly patch/reboot window and verify
health; inspect disk, service, TLS, and backup alerts; and conduct a quarterly
restore/access/rollback drill. This is an operational planning estimate, not a
vendor SLA or a substitute for an on-call owner.

## 2. Architecture and security boundary

```text
Browser
  └── DNS A/AAAA → public VPS firewall → Nginx :80/:443
        ├── :80: ACME webroot challenge, otherwise canonical HTTPS redirect
        ├── :443: trusted certificate, unknown-host rejection, edge request limit
        └── fixed canonical Host → 127.0.0.1:8001
              └── one Rust/Axum process (systemd user: personavault)
                    └── local SQLite under /var/lib/personavault (0700/0600)

Stopped-service administrative backup CLI
  └── encrypted .pvdbbackup (root-only staging) → restricted off-host destination
```

- Expose only reviewed public TCP ports 80 and 443. Permit SSH only from an
  approved admin CIDR, VPN, or bastion. Do not expose `8001` publicly.
- Use one app process on the same host and local filesystem as SQLite. SQLite
  WAL, process-local sessions, rate-limit state, CSRF signing key, and unlocked
  vault keys are not a multi-worker design. Do not use NFS/network-mounted
  SQLite and do not add another app replica.
- Nginx terminates TLS, rejects unknown public hosts, and supplies a fixed
  canonical `Host` upstream. The app does not trust forwarded host/protocol/IP
  headers and has no configurable public-host or trusted-origin allowlist.
- Set `PERSONAVAULT_ENVIRONMENT=production` and
  `PERSONAVAULT_COOKIE_SECURE=true`. The app enforces secure session cookies in
  production. Its HSTS response includes `includeSubDomains`; use the public
  hostname only if every subdomain is HTTPS-ready.
- Application mutation requests require a signed CSRF token and same-origin
  checks: an `Origin` must match the request `Host`, cross-site fetches are
  rejected, and there is no permissive CORS policy. Recovery also requires an
  HTTPS Origin when secure cookies are enabled. Preserve the public canonical
  Host at Nginx. Do not treat `X-Forwarded-*` as trusted application input.
- Application login and registration limits are process-local and see Nginx as
  the TCP peer. Current limits include 30 login attempts per peer IP and 10
  per normalized username per minute, five registrations per peer IP per hour,
  and unlock/password-change limits of 10 per account and 30 per peer IP per
  minute. Recovery reset/rotation admit six attempts per canonical username
  per operation, 20 per TCP peer, and 80 process-wide per 60-second window.
  These counters reset on restart. Nginx's per-client-IP limits are an
  additional edge control, not a replacement for app controls. Tune and
  load-test them; the staging rate directive was not load-tested. If a
  CDN/load balancer is added, define trusted source ranges and origin isolation
  separately; never trust arbitrary client-supplied forwarding headers.
- The general JSON request-body default is 256 KiB; this plan sets it to 2 MiB.
  Portable-backup inspect/import has a separate fixed 12 MiB JSON cap for an
  8 MiB encrypted file encoded as base64. Profile/photo limits and image decode
  allocations are also bounded; Nginx's 12 MiB cap is not permission to raise
  the app limits.
- **Encryption is application-level, server-side encryption at rest, not
  end-to-end or zero-knowledge encryption.** Profile/photo documents are
  protected with ChaCha20-Poly1305 under a DEK; SQLite still contains account
  metadata, password verifiers, key envelopes, and profile metadata such as
  IDs, versions, sizes, and timestamps. The server receives passwords and
  recovery keys, unwraps the DEK, and handles profile/photo plaintext in
  process memory during authorized operations. A compromised host, app process,
  TLS endpoint, or same-origin browser execution can expose data in use.

## 3. Inputs to supply and pre-deployment gates

Fill in and approve these values before the later install/change window:

| Input | Required decision |
| --- | --- |
| VPS and OS | Provider/region, exact SKU, OS image/version, x86_64 architecture, disk/filesystem, provider firewall and console access, backup/restore support, and whether this VM is truly dedicated to PERSONA Vault |
| Public network | Canonical FQDN, public IPv4 and whether IPv6 is routed, DNS operator, admin CIDR/VPN/bastion, SSH port/key policy, and whether any CDN or proxy is in front |
| TLS | ACME account email, HTTP-01/webroot availability on port 80, certificate-renewal owner, and confirmation that `includeSubDomains` is acceptable |
| Release | Approved immutable commit/tag, trusted source/package channel, build operator, pinned Rust toolchain (staging used Rust/Cargo 1.99.1; SQLx 0.9.1 requires Rust 1.94+), and a tested previous release plus its matching frontend, source, lockfile, and backup binary |
| Backups | Off-host destination/region, restricted account and path, verified SSH host key or equivalent, encryption-at-rest policy, retention, recovery access, and independent passphrase custody |
| Service objectives | RPO, RTO, backup cadence, permitted offline backup outage, expected users/traffic, retention/deletion policy, incident owner, and maintenance window |
| Monitoring | Trusted probe network, alert destination/on-call owner, thresholds, log access/retention, backup-age alert, TLS alert, and provider billing/capacity alert |

The sample paths and names below are placeholders. The examples assume a fresh
Debian/Ubuntu VPS with a standard Debian-family Nginx layout. First inspect any
existing files and services. Do not use the examples unchanged on a shared VPS,
overwrite a site, replace an existing firewall, or change SSH remotely without
a separately approved plan and working provider console access. `tee` examples
overwrite their target. For an upgrade, preserve the current file, review a
diff, and approve the change first.

Never put user passwords, recovery keys, backup passphrases, private SSH keys,
TLS private keys, or other secrets in shell history, command arguments,
environment variables, Git, application logs, or telemetry. The values below
are names and paths only. Provision secret files with the approved secret
delivery/password-manager process.

## 4. Read-only VPS preflight

Run only after a VPS has been explicitly selected. These commands inspect; they
do not install software or start PERSONA Vault:

```bash
cat /etc/os-release
uname -m
id
systemd --version
command -v apt-get
command -v nginx || true
sudo ss -ltnp
df -h
free -h
sudo sshd -T | grep -E '^(port|permitrootlogin|passwordauthentication|pubkeyauthentication)'
```

Confirm an x86_64 Debian/Ubuntu server image, a working out-of-band console,
available disk/memory, the currently used SSH port, and existing listeners.
Keep two authenticated SSH sessions and provider console access during later
firewall/SSH work. Do not expose diagnostic output publicly.

## 5. Initial host packages and security administration

On a **new, dedicated** Debian/Ubuntu image, after confirming the provider
firewall and maintenance window, install build/runtime administration tools:

```bash
set -euo pipefail
sudo apt-get update
sudo apt-get install --yes --no-install-recommends \
  ca-certificates curl git build-essential pkg-config sqlite3 openssl \
  nginx certbot rsync openssh-client less ufw unattended-upgrades
```

This package operation changes the OS and may start Nginx through package
post-install scripts. It is included as a future command only; do not run it
during this planning task. If Nginx, a firewall, or another site already
exists, stop and review that host's exact state instead of following a
fresh-server recipe. Rust is installed for the non-root build operator in the
next section; `libssl-dev` and a system SQLite server are not required by this
project's bundled-SQLite/Rustls runtime.

### Firewall and SSH policy

Prefer a provider firewall as the first perimeter, allowing inbound TCP 80/443
and SSH only from the approved admin CIDR/VPN/bastion. Configure IPv6 too if it
is routed; remove an unused AAAA record rather than leave an unprotected path.
On a clean host where UFW is explicitly selected as the OS firewall, the
following is a template. Replace both placeholders and confirm the SSH
allow-rule before enabling UFW:

```bash
set -euo pipefail
ADMIN_CIDR='REPLACE_WITH_APPROVED_ADMIN_IPV4_CIDR'
SSH_PORT='REPLACE_WITH_CURRENT_SSH_PORT'

sudo ufw default deny incoming
sudo ufw default allow outgoing
sudo ufw allow from "$ADMIN_CIDR" to any port "$SSH_PORT" proto tcp \
  comment 'restricted administrative SSH'
sudo ufw allow 80/tcp
sudo ufw allow 443/tcp
sudo ufw status verbose
```

Only after checking the rule and provider console, confirming a second SSH
session can connect, and approving the firewall change, enable it:

```bash
set -euo pipefail
sudo ufw --force enable
sudo ufw status verbose
```

Do not install/enable UFW over an existing firewall policy. Disable SSH password
login and direct root login only after verified key-based admin access and a
break-glass route exist; validate the effective SSH configuration and use a
second session before closing the first. Keep the provider account protected by
MFA and restrict console/API credentials.

### Rust build toolchain

Build as a non-root operator. Use a toolchain that satisfies SQLx 0.9.1's
Rust 1.94+ minimum; the staging validation used Rust/Cargo 1.99.1. Prefer an
organization-approved, checksum-verified Rust installer. If rustup is not
already installed, the official installer can be fetched and reviewed as
follows; do not run it as root:

```bash
test "$(id -u)" -ne 0 || { echo 'use a non-root build operator' >&2; exit 1; }
RUSTUP_SCRIPT="$HOME/rustup-init-personavault.sh"
test ! -e "$RUSTUP_SCRIPT" || {
  echo 'installer path already exists; inspect it and choose a new path' >&2
  exit 1
}
curl --proto '=https' --tlsv1.2 --fail --show-error --location \
  https://sh.rustup.rs --output "$RUSTUP_SCRIPT"
less "$RUSTUP_SCRIPT"
sh "$RUSTUP_SCRIPT" -y --no-modify-path \
  --default-toolchain 1.99.1 --profile minimal
rm -- "$RUSTUP_SCRIPT"
. "$HOME/.cargo/env"
rustup component add rustfmt clippy --toolchain 1.99.1
rustc --version
cargo --version
```

Use the organization's verified installer process if source review/checksum
requirements differ. The installed toolchain should report 1.99.1 for both
Rust and Cargo. Do not run `cargo update` for a release. Node 24 and Chrome are
needed for the full browser qualification, but should be in the isolated
release-qualification environment, not installed solely for production runtime.

## 6. Create service account and private paths

First-install commands only; if the user or group exists, inspect its identity
and ownership rather than recreate or repurpose it:

```bash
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
sudo install -d -o personavault -g personavault -m 0700 \
  /var/lib/personavault
sudo install -d -o root -g root -m 0700 /var/backups/personavault
sudo install -d -o root -g root -m 0700 /var/backups/personavault/local
sudo install -d -o root -g personavault -m 0750 /etc/personavault
```

The app owns only its local state directory. SQLite creates database and WAL
sidecars as `0600`; the app rejects a database parent with group/other
permissions. Root owns the backup path so the app process cannot read backup
artifacts or the administrative passphrase. Keep release trees root-owned and
read/traverse-only to the service group after building.

## 7. Build and install an immutable release

Use a clean, trusted source checkout and an approved commit/tag. Do not use
ignored local build output, a mutable branch as the release ID, an unreviewed
working tree, or Task 10.3's temporary hashes. Build from the exact final
release directory because the binary embeds
`server/../frontend` from `CARGO_MANIFEST_DIR`.

The operator's checkout path and identity below are placeholders. Run as that
non-root operator, not from a root shell:

```bash
set -euo pipefail
test "$(id -u)" -ne 0 || { echo 'use a non-root build operator' >&2; exit 1; }

ROOT=/opt/personavault
RELEASE_ID='REPLACE_WITH_APPROVED_FULL_COMMIT_OR_TAG'
CHECKOUT='/path/to/verified/personavault-checkout'
BUILD_USER="$(id -un)"
RELEASE_DIR="$ROOT/releases/$RELEASE_ID"

git -C "$CHECKOUT" rev-parse --verify "$RELEASE_ID^{commit}"
test ! -e "$RELEASE_DIR" && test ! -L "$RELEASE_DIR" || {
  echo 'release path already exists; refusing to overwrite it' >&2
  exit 1
}
sudo install -d -o root -g root -m 0755 "$ROOT" "$ROOT/releases"
sudo install -d -o "$BUILD_USER" -g personavault -m 0750 "$RELEASE_DIR"
git -C "$CHECKOUT" archive --format=tar "$RELEASE_ID" |
  tar --extract --file=- --directory="$RELEASE_DIR" \
    --no-same-owner --no-same-permissions

test -f "$RELEASE_DIR/server/Cargo.toml"
test -f "$RELEASE_DIR/server/Cargo.lock"
test -f "$RELEASE_DIR/frontend/index.html"
```

`git archive` contains tracked files from that commit and excludes untracked or
ignored local databases, backups, and build output. Verify the commit and its
source/package checksums through the approved trust channel before extracting.
If the checkout has an uncommitted change or release document, do not silently
include it; authorize and produce a proper immutable release first.

Compilation can be memory-intensive on the small VPS. Prefer a trusted,
isolated build host if available, but construct the full release tree at the
same absolute `RELEASE_DIR` that will exist on the VPS and transfer it without
relocating that path. Never compile in a temporary directory and move only the
binary; its embedded frontend path would be wrong.

Build and test from this final path with all inherited app settings cleared.
Tests must use their synthetic temporary databases only:

```bash
set -euo pipefail
cd "$RELEASE_DIR/server"
export CARGO_BUILD_JOBS=2
env -u PERSONAVAULT_HOST \
  -u PERSONAVAULT_PORT \
  -u PERSONAVAULT_DATABASE_PATH \
  -u PERSONAVAULT_DB_MAX_CONNECTIONS \
  -u PERSONAVAULT_SQLITE_BUSY_TIMEOUT_MS \
  -u PERSONAVAULT_SESSION_TTL_SECONDS \
  -u PERSONAVAULT_SESSION_IDLE_TTL_SECONDS \
  -u PERSONAVAULT_COOKIE_SECURE \
  -u PERSONAVAULT_MAX_REQUEST_BODY_BYTES \
  -u PERSONAVAULT_LOG_LEVEL \
  -u PERSONAVAULT_ENVIRONMENT \
  cargo fmt --all -- --check
env -u PERSONAVAULT_HOST \
  -u PERSONAVAULT_PORT \
  -u PERSONAVAULT_DATABASE_PATH \
  -u PERSONAVAULT_DB_MAX_CONNECTIONS \
  -u PERSONAVAULT_SQLITE_BUSY_TIMEOUT_MS \
  -u PERSONAVAULT_SESSION_TTL_SECONDS \
  -u PERSONAVAULT_SESSION_IDLE_TTL_SECONDS \
  -u PERSONAVAULT_COOKIE_SECURE \
  -u PERSONAVAULT_MAX_REQUEST_BODY_BYTES \
  -u PERSONAVAULT_LOG_LEVEL \
  -u PERSONAVAULT_ENVIRONMENT \
  cargo check --all-targets --locked
env -u PERSONAVAULT_HOST \
  -u PERSONAVAULT_PORT \
  -u PERSONAVAULT_DATABASE_PATH \
  -u PERSONAVAULT_DB_MAX_CONNECTIONS \
  -u PERSONAVAULT_SQLITE_BUSY_TIMEOUT_MS \
  -u PERSONAVAULT_SESSION_TTL_SECONDS \
  -u PERSONAVAULT_SESSION_IDLE_TTL_SECONDS \
  -u PERSONAVAULT_COOKIE_SECURE \
  -u PERSONAVAULT_MAX_REQUEST_BODY_BYTES \
  -u PERSONAVAULT_LOG_LEVEL \
  -u PERSONAVAULT_ENVIRONMENT \
  cargo test --all-targets --locked
env -u PERSONAVAULT_HOST \
  -u PERSONAVAULT_PORT \
  -u PERSONAVAULT_DATABASE_PATH \
  -u PERSONAVAULT_DB_MAX_CONNECTIONS \
  -u PERSONAVAULT_SQLITE_BUSY_TIMEOUT_MS \
  -u PERSONAVAULT_SESSION_TTL_SECONDS \
  -u PERSONAVAULT_SESSION_IDLE_TTL_SECONDS \
  -u PERSONAVAULT_COOKIE_SECURE \
  -u PERSONAVAULT_MAX_REQUEST_BODY_BYTES \
  -u PERSONAVAULT_LOG_LEVEL \
  -u PERSONAVAULT_ENVIRONMENT \
  cargo clippy --all-targets --locked -- -D warnings
env -u PERSONAVAULT_HOST \
  -u PERSONAVAULT_PORT \
  -u PERSONAVAULT_DATABASE_PATH \
  -u PERSONAVAULT_DB_MAX_CONNECTIONS \
  -u PERSONAVAULT_SQLITE_BUSY_TIMEOUT_MS \
  -u PERSONAVAULT_SESSION_TTL_SECONDS \
  -u PERSONAVAULT_SESSION_IDLE_TTL_SECONDS \
  -u PERSONAVAULT_COOKIE_SECURE \
  -u PERSONAVAULT_MAX_REQUEST_BODY_BYTES \
  -u PERSONAVAULT_LOG_LEVEL \
  -u PERSONAVAULT_ENVIRONMENT \
  cargo build --release --locked
```

The isolated release qualification must also run the project's frontend
syntax/unit/browser checks with Node 24 and Chrome, and `cargo audit` against
the exact lockfile. Do not skip those checks because Node or `cargo-audit` is
not installed on the VPS; run them in the approved isolated build environment.
Do not point tests or tools at any configured/live database. Current Task 10.3
results are evidence for the validated checkpoint, not automatic approval of a
later release.

Record and verify the binary hashes, then make the release immutable/read-only
to the service account. Keep the full release tree, including source,
`Cargo.lock`, migrations, frontend, app, backup binary, and hash manifest:

```bash
cd "$RELEASE_DIR"
sha256sum server/target/release/personavault \
  server/target/release/backup > release.sha256
sha256sum --check release.sha256

sudo chown -R root:personavault "$RELEASE_DIR"
sudo find "$RELEASE_DIR" -type d -exec chmod 0750 {} +
sudo find "$RELEASE_DIR" -type f -exec chmod 0640 {} +
sudo chmod 0750 \
  "$RELEASE_DIR/server/target/release/personavault" \
  "$RELEASE_DIR/server/target/release/backup"
sudo stat -c '%U:%G %a %n' \
  "$RELEASE_DIR" "$RELEASE_DIR/frontend" \
  "$RELEASE_DIR/server/target/release/personavault" \
  "$RELEASE_DIR/server/target/release/backup"
```

The binary serves its static frontend from the absolute path embedded at build
time. Retain that `RELEASE_DIR` and its `frontend/` in place for as long as the
binary can be selected for rollback. Nginx proxies to the app; it does not need
a separate frontend document root.

## 8. Runtime environment and systemd unit

The environment file contains non-secret settings only. Do not put any
password, recovery key, TLS private key, or backup passphrase in it:

```bash
set -euo pipefail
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

Install the unit only after checking the selected systemd version supports
these directives. `systemd-analyze verify` is run after
`/opt/personavault/current` has been created in §10:

```bash
set -euo pipefail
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

Do **not** enable or start the unit until the explicit start gate in §12.
At startup, the application automatically runs embedded migrations. No
migration changes are proposed here; this is not permission to migrate an
existing database. A schema upgrade requires a separately approved backup,
compatibility, and rollback plan.

## 9. Canonical DNS, ACME certificate, and Nginx

Choose exactly one canonical public name, for example
`vault.example.invalid`, and replace every occurrence in the templates before
use. Point its A record to the approved public IPv4; create an AAAA record only
when routed IPv6, firewall rules, and Nginx IPv6 listeners are all ready. Wait
for DNS propagation and confirm port 80 is reachable before an HTTP-01
certificate request. Do not request a certificate for the example name.

### Nginx preflight and policy

Inspect the installed configuration and enabled sites before adding a default
server. On a fresh Debian/Ubuntu image, the package may enable its own default
site. Only if inspection confirms this is the unused distribution default
symlink and not a site for another project, preserve the target and remove that
symlink in the approved window:

```bash
set -euo pipefail
sudo nginx -T
sudo ls -la /etc/nginx/sites-enabled /etc/nginx/sites-available

if sudo test -L /etc/nginx/sites-enabled/default &&
  [ "$(sudo readlink /etc/nginx/sites-enabled/default)" = \
    '/etc/nginx/sites-available/default' ]; then
  STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
  sudo cp -a /etc/nginx/sites-available/default \
    "/root/personavault-default-site-$STAMP"
  sudo unlink /etc/nginx/sites-enabled/default
else
  echo 'default site is not the expected vendor symlink; stop and review' >&2
  exit 1
fi
```

Do not run that guarded example on a shared host or when the symlink/target
differs. Review the Nginx include tree to confirm `/etc/nginx/conf.d/*.conf`
loads inside `http {}`. Then add an access format that omits URL paths,
query strings, client IPs, cookies, headers, and request bodies:

```bash
set -euo pipefail
sudo tee /etc/nginx/conf.d/personavault-policy.conf >/dev/null <<'EOF'
server_tokens off;
log_format personavault '$time_iso8601 $request_method $status $request_time';
limit_req_zone $binary_remote_addr zone=personavault_client:10m rate=10r/s;
EOF
sudo chown root:root /etc/nginx/conf.d/personavault-policy.conf
sudo chmod 0644 /etc/nginx/conf.d/personavault-policy.conf
```

The `10r/s` plus burst below is only a starting point, not a validated
production limit. Nginx error logs may contain request diagnostics; keep
read/retention access restricted. Do not enable request/response-body capture
or log cookies, authorization headers, or sensitive URLs in proxy or telemetry.

### HTTP-only ACME bootstrap

Before a certificate exists, install a temporary HTTP-only site for the
ACME webroot challenge and the canonical redirect. Replace the example domain
in all lines:

```bash
set -euo pipefail
sudo install -d -o root -g root -m 0755 /var/www/personavault-acme
sudo tee /etc/nginx/sites-available/personavault.conf >/dev/null <<'EOF'
server {
    listen 80 default_server;
    server_name _;
    access_log off;
    return 444;
}

server {
    listen 80;
    server_name vault.example.invalid;
    access_log /var/log/nginx/personavault-access.log personavault;
    error_log /var/log/nginx/personavault-error.log warn;

    location ^~ /.well-known/acme-challenge/ {
        root /var/www/personavault-acme;
        default_type text/plain;
        try_files $uri =404;
    }

    location / {
        return 308 https://vault.example.invalid$request_uri;
    }
}
EOF
sudo chown root:root /etc/nginx/sites-available/personavault.conf
sudo chmod 0644 /etc/nginx/sites-available/personavault.conf
sudo test ! -e /etc/nginx/sites-enabled/personavault.conf
sudo ln -s /etc/nginx/sites-available/personavault.conf \
  /etc/nginx/sites-enabled/personavault.conf
sudo nginx -t
sudo systemctl enable --now nginx
```

Confirm the DNS name resolves to this VPS, the provider/host firewall allows
80/tcp, and the ACME challenge path is reachable. Then issue the certificate
using the public FQDN and a monitored administrative email. These are not
secrets:

```bash
set -euo pipefail
DOMAIN='vault.example.invalid'
ACME_EMAIL='REPLACE_WITH_MONITORED_CERTIFICATE_EMAIL'
sudo certbot certonly --non-interactive --agree-tos --no-eff-email \
  --email "$ACME_EMAIL" --webroot \
  --webroot-path /var/www/personavault-acme \
  --domain "$DOMAIN"
sudo certbot certificates
sudo openssl x509 \
  -in "/etc/letsencrypt/live/$DOMAIN/fullchain.pem" \
  -noout -checkhost "$DOMAIN" -dates
sudo openssl x509 \
  -in "/etc/letsencrypt/live/$DOMAIN/fullchain.pem" \
  -noout -checkend 2592000
sudo stat -c '%U:%G %a %n' \
  "/etc/letsencrypt/live/$DOMAIN/privkey.pem"
```

The certificate/key must remain under the OS certificate-management boundary,
not in the app checkout or readable by the `personavault` account. Use the
root-owned key permissions maintained by certbot.

### Final HTTPS site

After the certificate has been issued and its name/expiry verified, replace the
bootstrap site with the final configuration. Keep exactly one default server
per listener and retain a fixed canonical upstream `Host`. Replace all
`vault.example.invalid` placeholders first:

```bash
set -euo pipefail
sudo tee /etc/nginx/sites-available/personavault.conf >/dev/null <<'EOF'
server {
    listen 80 default_server;
    server_name _;
    access_log off;
    error_log /var/log/nginx/personavault-error.log warn;
    return 444;
}

server {
    listen 80;
    server_name vault.example.invalid;
    access_log /var/log/nginx/personavault-access.log personavault;
    error_log /var/log/nginx/personavault-error.log warn;

    location ^~ /.well-known/acme-challenge/ {
        root /var/www/personavault-acme;
        default_type text/plain;
        try_files $uri =404;
    }

    location / {
        return 308 https://vault.example.invalid$request_uri;
    }
}

server {
    listen 443 ssl default_server;
    server_name _;
    access_log off;
    error_log /var/log/nginx/personavault-error.log warn;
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
    limit_req_status 429;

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
sudo nginx -t
sudo systemctl reload nginx
```

The proxy's 12 MiB body ceiling accommodates the base64 portable-backup route;
the app applies stricter route-specific bounds. HSTS is emitted by the app, not
Nginx. Keep `includeSubDomains` only when every subdomain is ready for HTTPS.
Do not add a CDN or trust new forwarded headers without a separate review.

### Certificate renewal

Retain a deploy hook that validates and reloads Nginx after a successful
renewal, and verify the Certbot timer is active:

```bash
set -euo pipefail
sudo install -d -o root -g root -m 0755 \
  /etc/letsencrypt/renewal-hooks/deploy
sudo tee \
  /etc/letsencrypt/renewal-hooks/deploy/50-personavault-nginx-reload \
  >/dev/null <<'EOF'
#!/bin/sh
set -eu
nginx -t
systemctl reload nginx
EOF
sudo chown root:root \
  /etc/letsencrypt/renewal-hooks/deploy/50-personavault-nginx-reload
sudo chmod 0750 \
  /etc/letsencrypt/renewal-hooks/deploy/50-personavault-nginx-reload
sudo systemctl enable --now certbot.timer
sudo systemctl list-timers --all certbot.timer
sudo certbot renew --dry-run
```

Confirm the provider's Certbot package uses the expected timer and that the
dry-run succeeds through the public DNS/firewall path. Alert before certificate
expiry (for example, at 30 days and 14 days). Do not assume installation alone
proves renewals work.

## 10. Set the immutable release pointer

After verifying the built release and exact frontend tree, atomically point the
service at it. Do not replace files inside a release:

```bash
set -euo pipefail
ROOT=/opt/personavault
RELEASE_ID='REPLACE_WITH_APPROVED_FULL_COMMIT_OR_TAG'
RELEASE_DIR="$ROOT/releases/$RELEASE_ID"
NEXT_LINK="$ROOT/.current.next.$$"

sudo test -x "$RELEASE_DIR/server/target/release/personavault"
sudo test -x "$RELEASE_DIR/server/target/release/backup"
sudo test -f "$RELEASE_DIR/frontend/index.html"
if sudo test -e "$NEXT_LINK" || sudo test -L "$NEXT_LINK"; then
  echo 'temporary release pointer already exists; refusing' >&2
  exit 1
fi
sudo ln -s "$RELEASE_DIR" "$NEXT_LINK"
sudo mv -Tf "$NEXT_LINK" "$ROOT/current"
sudo systemd-analyze verify /etc/systemd/system/personavault.service
sudo systemctl daemon-reload
sudo stat -c '%U:%G %a %n' \
  "$ROOT/current" "$RELEASE_DIR" "$RELEASE_DIR/frontend"
```

The executable's embedded frontend path remains the immutable `RELEASE_DIR`,
even when systemd follows `/opt/personavault/current`. The binary, frontend,
source, lockfile, migrations, and backup utility are one release/rollback unit.

## 11. Backup, custody, and disaster recovery

### Secret custody and permissions

- A user-generated recovery key is a bearer recovery credential delivered once
  by the app over HTTPS. The user must store it separately from the account
  password. Losing both applicable credentials can make the vault unrecoverable;
  a stolen current recovery key can permit account takeover. The server does
  not provide an administrator reset or plaintext key retrieval.
- The administrative `.pvdbbackup` passphrase is a different, independent
  high-entropy secret from the account password, recovery key, and portable
  profile-backup passphrase. Deliver it to a root-only regular file with mode
  `0600` using the approved secret manager or break-glass process. Do not type
  it into a command, shell variable, environment, Git, or a file beside the
  backup.
- Keep passphrase custody independent of both VPS and off-host backup
  credentials. Use the approved protected password manager/offline escrow, with
  recovery access for authorized operators. Record only a non-secret key
  version/identifier with backup metadata. Retain old passphrases until every
  backup encrypted under them has expired or been re-encrypted and verified.
- Protect the local database directory `personavault:personavault 0700`, its
  database and WAL files `0600`, local backup directory root-only `0700`, and
  encrypted artifacts and passphrase file root-only `0600`. Restrict SSH keys,
  Nginx error logs, journald, and off-host backup account to authorized admins.

Provision the passphrase file by copying from a securely delivered **file
path**, not by putting the secret in the command:

```bash
set -euo pipefail
sudo install -o root -g root -m 0600 \
  /securely/provisioned/path/admin-backup-passphrase \
  /etc/personavault/backup-passphrase
sudo stat -c '%F %U:%G %a %n' /etc/personavault/backup-passphrase
```

### Create an encrypted administrative backup

The administrative CLI is offline and not an HTTP endpoint. It snapshots
SQLite with committed WAL content, verifies integrity/foreign keys, encrypts a
distinct `PVDBACK1` `.pvdbbackup` artifact using Argon2id and
ChaCha20-Poly1305, and refuses to overwrite an existing output. The source plus
WAL is capped at 256 MiB. Restore uses a private temporary workspace; deleting
temporary plaintext is not guaranteed secure erasure on flash, journaled, or
copy-on-write storage.
Because the planned process is single-instance, the following conservative
procedure briefly stops the app. Set backup cadence/outage from the approved
RPO/RTO; never copy the active SQLite main file by itself.

```bash
set -euo pipefail
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
BACKUP_NAME="persona-$STAMP.pvdbbackup"
BACKUP_FILE="/var/backups/personavault/local/$BACKUP_NAME"
BACKUP_BIN=/opt/personavault/current/server/target/release/backup

if sudo test -e "$BACKUP_FILE" || sudo test -L "$BACKUP_FILE"; then
  echo 'backup output already exists; refusing' >&2
  exit 1
fi
sudo systemctl is-active --quiet personavault
restart_personavault() { sudo systemctl start personavault; }
trap restart_personavault EXIT HUP INT TERM
sudo systemctl stop personavault
BACKUP_STATUS=0
sudo "$BACKUP_BIN" create \
  --source /var/lib/personavault/persona.db \
  --output "$BACKUP_FILE" \
  --passphrase-file /etc/personavault/backup-passphrase || BACKUP_STATUS=$?
sudo systemctl start personavault
trap - EXIT HUP INT TERM
sudo systemctl is-active --quiet personavault
test "$BACKUP_STATUS" -eq 0
sudo stat -c '%F %U:%G %a %s %n' "$BACKUP_FILE"
```

If the command fails, investigate and verify the service state before any
further operation. The trap is a safeguard, not a substitute for monitoring.
Create a checksum and transfer only the encrypted artifact and checksum to an
off-host destination. Provision a dedicated restricted SSH account/path,
pin/verify its host key through a trusted channel, and keep the client private
key root-only. Re-enter the exact created artifact basename from the preceding
block; these placeholders contain no credentials:

```bash
set -euo pipefail
BACKUP_NAME='REPLACE_WITH_EXACT_CREATED_ARTIFACT_BASENAME.pvdbbackup'
BACKUP_FILE="/var/backups/personavault/local/$BACKUP_NAME"
REMOTE_USER='REPLACE_WITH_RESTRICTED_BACKUP_USER'
REMOTE_HOST='REPLACE_WITH_VERIFIED_BACKUP_HOST'
REMOTE_DIR='/REPLACE_WITH_PRIVATE_REMOTE_DIRECTORY'
SSH_KEY='/root/.ssh/personavault-backup'
REMOTE="${REMOTE_USER}@${REMOTE_HOST}"

case "$BACKUP_NAME" in
  *[!A-Za-z0-9._-]*|'')
    echo 'backup name must be a simple basename' >&2
    exit 1
    ;;
esac
sudo test -f "$BACKUP_FILE"
sudo sh -c \
  'umask 077; cd /var/backups/personavault/local && sha256sum "$1" > "$1.sha256"' \
  sh "$BACKUP_NAME"
sudo rsync -a --chmod=F600,D700 \
  -e "ssh -i $SSH_KEY -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile=/root/.ssh/known_hosts" \
  "$BACKUP_FILE" "$BACKUP_FILE.sha256" \
  "$REMOTE:$REMOTE_DIR/"
sudo ssh -i "$SSH_KEY" -o BatchMode=yes -o IdentitiesOnly=yes \
  -o StrictHostKeyChecking=yes \
  -o UserKnownHostsFile=/root/.ssh/known_hosts \
  "$REMOTE" "cd '$REMOTE_DIR' && sha256sum -c '$BACKUP_NAME.sha256'"
```

Keep the remote directory private and, if possible, separately protected by
destination-side at-rest encryption/immutability. Verify the remote checksum
over the pinned SSH connection, then record artifact ID, timestamp, checksum,
destination, and passphrase-key identifier without recording the passphrase.
Use a simple absolute remote directory path with no spaces or quote characters
for the `REMOTE_DIR` placeholder.
Check alerting for backup success and artifact age; the app itself has no
scheduler or backup endpoint.

### Retention and restore drill

Use a starting policy such as 14 daily, 8 weekly, and 12 monthly encrypted
artifacts only if it satisfies the approved RPO/RTO, legal/data-deletion needs,
and storage budget. Retention must be enforced at the backup destination with
an owner and audit trail. Do not delete the only verified copy or use a broad
unreviewed `find ... -delete` command. Ensure the oldest retained artifact is
still restorable with a separately available passphrase.

The Task 10.3 synthetic drill already validated a same-version encrypted admin
backup, restore to a new path, SQLite `integrity_check=ok`, zero foreign-key
violations, and app restart using restored synthetic data. It did not test an
actual production backup or previous release. For a repeatable synthetic
performance drill, run this only in an isolated checked-out test environment
with no inherited `PERSONAVAULT_*` settings; it creates a temporary synthetic
database and does not use a configured/live database:

```bash
cd /path/to/isolated/personavault/server
env -u PERSONAVAULT_HOST \
  -u PERSONAVAULT_PORT \
  -u PERSONAVAULT_DATABASE_PATH \
  -u PERSONAVAULT_DB_MAX_CONNECTIONS \
  -u PERSONAVAULT_SQLITE_BUSY_TIMEOUT_MS \
  -u PERSONAVAULT_SESSION_TTL_SECONDS \
  -u PERSONAVAULT_SESSION_IDLE_TTL_SECONDS \
  -u PERSONAVAULT_COOKIE_SECURE \
  -u PERSONAVAULT_MAX_REQUEST_BODY_BYTES \
  -u PERSONAVAULT_LOG_LEVEL \
  -u PERSONAVAULT_ENVIRONMENT \
  cargo test --lib \
  security::admin_database_backup::tests::synthetic_database_backup_restore_benchmark \
  -- --ignored --nocapture
```

For an approved disaster recovery, retrieve a selected encrypted artifact and
its checksum over the verified off-host channel. Never restore over the live
database; restore to a new, nonexistent, root-only path with the matching
release's backup utility:

```bash
set -euo pipefail
RESTORE_ID='REPLACE_WITH_UNIQUE_UTC_RESTORE_ID'
RESTORE_DIR=/var/backups/personavault/restore
BACKUP_NAME='REPLACE_WITH_VERIFIED_ARTIFACT.pvdbbackup'
BACKUP_FILE="$RESTORE_DIR/$BACKUP_NAME"
RESTORED_DB="/var/lib/personavault/restore/persona-$RESTORE_ID.sqlite3"
BACKUP_BIN=/opt/personavault/current/server/target/release/backup
REMOTE_USER='REPLACE_WITH_RESTRICTED_BACKUP_USER'
REMOTE_HOST='REPLACE_WITH_VERIFIED_BACKUP_HOST'
REMOTE_DIR='/REPLACE_WITH_PRIVATE_REMOTE_DIRECTORY'
REMOTE="${REMOTE_USER}@${REMOTE_HOST}"
SSH_KEY='/root/.ssh/personavault-backup'

case "$BACKUP_NAME" in
  *[!A-Za-z0-9._-]*|'')
    echo 'backup name must be a simple basename' >&2
    exit 1
    ;;
esac
sudo install -d -o root -g root -m 0700 "$RESTORE_DIR" \
  /var/lib/personavault/restore
if sudo test -e "$BACKUP_FILE" || sudo test -L "$BACKUP_FILE" ||
  sudo test -e "$BACKUP_FILE.sha256" || sudo test -L "$BACKUP_FILE.sha256"; then
  echo 'restore staging file already exists; refusing' >&2
  exit 1
fi
sudo rsync -a --chmod=F600,D700 \
  -e "ssh -i $SSH_KEY -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile=/root/.ssh/known_hosts" \
  "$REMOTE:$REMOTE_DIR/$BACKUP_NAME" "$BACKUP_FILE"
sudo rsync -a --chmod=F600,D700 \
  -e "ssh -i $SSH_KEY -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile=/root/.ssh/known_hosts" \
  "$REMOTE:$REMOTE_DIR/$BACKUP_NAME.sha256" "$BACKUP_FILE.sha256"
sudo sh -c \
  'cd /var/backups/personavault/restore && sha256sum -c "$1.sha256"' \
  sh "$BACKUP_NAME"
if sudo test -e "$RESTORED_DB" || sudo test -L "$RESTORED_DB"; then
  echo 'restore destination already exists; refusing' >&2
  exit 1
fi
sudo "$BACKUP_BIN" restore \
  --backup "$BACKUP_FILE" \
  --output "$RESTORED_DB" \
  --passphrase-file /etc/personavault/backup-passphrase
sudo sqlite3 -readonly "$RESTORED_DB" \
  'PRAGMA integrity_check; PRAGMA foreign_key_check;'
sudo stat -c '%F %U:%G %a %s %n' "$RESTORED_DB"
```

Expected SQLite output is `ok` for `integrity_check` and no rows from
`foreign_key_check`. Do not query or display profile contents to validate a
backup. Restore verification checks file integrity, not that an older binary
is compatible with a newer schema.

### Controlled live-database switch

Only an incident owner may approve this outage/file switch. Keep the old
database and any WAL/SHM files in a root-only hold directory until the recovery
window closes. If any step fails, leave the service stopped and escalate; do
not improvise around a partial move.

```bash
set -euo pipefail
RESTORE_ID='REPLACE_WITH_THE_SAME_UNIQUE_UTC_RESTORE_ID'
RESTORED_DB="/var/lib/personavault/restore/persona-$RESTORE_ID.sqlite3"
DB=/var/lib/personavault/persona.db
HOLD_DIR="/var/backups/personavault/pre-restore-$RESTORE_ID"

if sudo test -e "$HOLD_DIR" || sudo test -L "$HOLD_DIR"; then
  echo 'database hold directory already exists; refusing' >&2
  exit 1
fi
sudo systemctl is-active --quiet personavault
sudo systemctl stop personavault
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
sudo systemctl start personavault
sudo systemctl is-active --quiet personavault
curl --fail --silent --show-error --output /dev/null \
  http://127.0.0.1:8001/api/health
```

Do not remove the held database/WAL set until the incident owner approves
recovery and retention. If startup or health fails, stop the service and use a
reviewed database-switch rollback with the preserved files; do not delete the
restored copy or blindly rename files while the app is running.

## 12. Start gate and health checks

Starting PERSONA Vault is a production change. Do so only after the deployment
owner has explicitly authorized the host, release, maintenance window, DNS/TLS,
firewall, backup custody, and acceptance plan; the operator has checked every
prior step; and the user has approved deployment. Until then, do not enable or
start this unit.

After that later authorization, set the approved canonical name and start the
service:

```bash
set -euo pipefail
DOMAIN='vault.example.invalid'
sudo systemctl enable --now personavault
sudo systemctl is-active --quiet personavault
sudo systemctl status --no-pager personavault
sudo ss -ltnp
sudo stat -c '%U:%G %a %n' \
  /var/lib/personavault /var/lib/personavault/persona.db

curl --fail --silent --show-error --output /dev/null \
  --write-out 'loopback health: HTTP %{http_code}\n' \
  http://127.0.0.1:8001/api/health
curl --fail --silent --show-error --output /dev/null \
  --write-out 'public HTTPS health: HTTP %{http_code}\n' \
  "https://$DOMAIN/api/health"
curl --silent --show-error --output /dev/null \
  --write-out 'HTTP redirect: %{http_code} %{redirect_url}\n' \
  "http://$DOMAIN/"
curl --silent --show-error --head "https://$DOMAIN/"
```

Do not use `curl -k` for the canonical production certificate check. Verify
port 8001 is listening only on `127.0.0.1` and is unreachable from an external
network. An unknown-host probe should be closed/rejected by Nginx; it may
produce no HTTP status because `return 444` closes the connection.

## 13. Monitoring, patching, and logs

Use a trusted external monitor or an approved private monitoring system. Probe
`GET /api/health` from an approved network; it checks database connectivity but
is not an authentication check and there is no separate liveness endpoint.
Alert on:

- failed health checks and systemd restarts; review service state and recent
  restart count;
- filesystem free space and inode pressure (warn around 20%/20 GiB free and
  escalate before 10 GiB), plus database growth against the 256 MiB backup cap;
- sustained CPU/memory pressure, OOM events, file-descriptor exhaustion, and
  Nginx errors, with thresholds tuned after measurement;
- missing/failed backup transfer or an artifact older than the approved
  cadence, and failed checksum/restore drills;
- certificate expiry, failed Certbot timer/renewal, DNS drift, and provider
  billing/traffic limits.

Useful operator checks (not a substitute for alerting):

```bash
sudo systemctl show personavault \
  -p ActiveState -p SubState -p NRestarts -p MainPID
sudo journalctl -u personavault --since '30 minutes ago' --no-pager
sudo tail -n 100 /var/log/nginx/personavault-error.log
sudo df -h /var/lib/personavault /var/backups/personavault
free -h
uptime
sudo systemctl list-timers --all certbot.timer
sudo certbot certificates
```

Application logs are category-oriented and avoid profile values, credentials,
and SQL details. Still protect journal, Nginx error logs, backups, and
monitoring access; never capture request/response bodies, cookies, passwords,
recovery keys, profiles, or sensitive URL query strings. Apply supported OS
security updates promptly, review provider/security notices at least weekly,
schedule disruptive patches/reboots, and verify health and backups afterward.
Do not install an automatic-reboot policy without an approved maintenance and
alert plan.

## 14. Application rollback

Rollback is not a down-migration. Before each release, keep the actual previous
immutable tree with its matching binary, `frontend/`, source, `Cargo.lock`,
migrations, and backup utility. Confirm schema compatibility. The current
staging evidence tested only a same-version restore/restart; it did **not**
prove cross-version rollback.

For an incident, preserve relevant service/error evidence first. After the
incident owner approves application rollback and confirms compatibility:

```bash
set -euo pipefail
PREVIOUS_RELEASE='/opt/personavault/releases/REPLACE_WITH_TESTED_PREVIOUS_RELEASE'
NEXT_LINK="/opt/personavault/.current.rollback.$$"

sudo test -x "$PREVIOUS_RELEASE/server/target/release/personavault"
sudo test -x "$PREVIOUS_RELEASE/server/target/release/backup"
sudo test -f "$PREVIOUS_RELEASE/frontend/index.html"
sudo sh -c 'cd "$1" && sha256sum --check release.sha256' \
  sh "$PREVIOUS_RELEASE"
sudo systemctl stop personavault
if sudo test -e "$NEXT_LINK" || sudo test -L "$NEXT_LINK"; then
  echo 'temporary rollback pointer already exists; refusing' >&2
  exit 1
fi
sudo ln -s "$PREVIOUS_RELEASE" "$NEXT_LINK"
sudo mv -Tf "$NEXT_LINK" /opt/personavault/current
sudo systemctl start personavault
sudo systemctl is-active --quiet personavault
curl --fail --silent --show-error --output /dev/null \
  http://127.0.0.1:8001/api/health
```

Do not replace just the executable or lockfile. Do not restore an older
database unless the incident decision requires it and the release/schema
compatibility plan supports it. No down-migrations are provided. Test rollback
to the actual previous release with synthetic data in staging before go-live.

## 15. Acceptance checklist

- [ ] Provider, region, OS support, 2/4 vCPU and 4/8 GiB RAM option, SSD size,
      firewall, console access, SSH CIDR, disk encryption, RPO/RTO, and costs
      are approved.
- [ ] DNS A/AAAA is correct; unused IPv6 is not advertised; unknown HTTP/TLS
      hostnames are rejected.
- [ ] Certificate chain/hostname/expiry validate without `-k`; Certbot timer,
      renewal dry-run, deploy hook, and expiry alerts work.
- [ ] Only reviewed inbound ports are reachable; SSH is restricted; app port
      8001 is loopback-only and externally unreachable.
- [ ] The approved source commit was built in its final immutable path with the
      matching frontend; locked checks, tests, Clippy, audit, and checksums
      passed; no migrations were changed.
- [ ] Dedicated service user cannot log in; release files are read-only to it;
      environment, database, TLS key, logs, backup directory, artifacts, and
      passphrase permissions are checked.
- [ ] Production environment has `PERSONAVAULT_COOKIE_SECURE=true`; synthetic
      staging tests confirm secure cookies, CSRF/Origin behavior, fixed
      canonical Host, forwarded-header clearing, request-size handling, and
      edge rate limits.
- [ ] Public HTTPS health and static frontend pass; synthetic register/login,
      unlock, profile, recovery, and portable-backup flows pass in staging.
      Do not create a real account as an acceptance test.
- [ ] Error/access logging and telemetry omit secrets, profile data, request
      bodies, cookies, authorization headers, and sensitive URLs.
- [ ] Disk, CPU/memory, service-failure, TLS-expiry, backup-age, checksum, and
      provider billing/traffic alerts have owners and have been tested.
- [ ] An encrypted administrative backup is created after a clean app stop,
      verified off-host by checksum, and restorable with separately recoverable
      passphrase custody.
- [ ] A synthetic restore drill verifies integrity and foreign keys to a new
      path; a controlled disaster-recovery owner and procedure are documented.
- [ ] A real prior release is retained and actual cross-version rollback is
      tested in isolated staging with synthetic data.
- [ ] The service owner accepts the single-VM availability limit, server-side
      encryption trust boundary, backup outage, recovery-key risks, and
      operator-access risks.

Until all deployment inputs and gates are approved, keep the service private
and do not deploy publicly.

## Sources

Official sources checked **2026-12-26**:

- Debian release status and lifecycle: <https://www.debian.org/releases/>
- Ubuntu release/support lifecycle: <https://ubuntu.com/about/release-cycle>
- Hetzner Cloud Regular Performance plan/specs/prices:
  <https://www.hetzner.com/cloud/regular-performance/>
- Hetzner Cloud Cost-Optimized plan/specs/prices:
  <https://www.hetzner.com/cloud/cost-optimized/>
- Hetzner Cloud billing, backup/IP/traffic billing notes (FAQ last changed
  2026-12-07): <https://docs.hetzner.com/cloud/billing/faq/>
- DigitalOcean Droplet pricing (page states Droplet rates effective
  2026-01-01): <https://www.digitalocean.com/pricing/droplets>
- Let's Encrypt issuance/renewal and free CA description (last updated
  2025-08-02): <https://letsencrypt.org/how-it-works/>
- PERSONA Vault staging evidence: [`STAGING_VALIDATION_REPORT.md`](STAGING_VALIDATION_REPORT.md)
- Existing deployment, recovery, and systemd/Nginx patterns:
  [`DEPLOYMENT_RUNBOOK.md`](DEPLOYMENT_RUNBOOK.md),
  [`PRODUCTION_DEPLOYMENT.md`](PRODUCTION_DEPLOYMENT.md),
  [`CONFIGURATION.md`](CONFIGURATION.md), [`SECURITY.md`](SECURITY.md),
  [`ACCOUNT_RECOVERY.md`](ACCOUNT_RECOVERY.md),
  [`BACKUP_RECOVERY.md`](BACKUP_RECOVERY.md), and [`THREAT_MODEL.md`](THREAT_MODEL.md).
