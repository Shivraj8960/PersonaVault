# Production deployment and release checklist

This is a deployment template, not approval to deploy. The built-in server is
plain HTTP; expose it only through a reviewed HTTPS reverse proxy. The current
release is **not production-ready** until the blockers in
[`TASK_10_IMPLEMENTATION_REPORT.md`](TASK_10_IMPLEMENTATION_REPORT.md) are
resolved.

## Runtime and trust boundary

Run one application process on the same host as its SQLite file. The app binds
to `127.0.0.1:8001` by default. SQLite WAL, session state, abuse counters, and
unlocked vault keys are process-local; do not run multiple workers against one
database or put the database on a network/shared filesystem.

The application has no public-host allowlist or configurable list of trusted
origins. Mutating requests with an Origin are checked against the Host header;
recovery also checks `https` when `PERSONAVAULT_COOKIE_SECURE=true`. The app
does not trust `Forwarded`, `X-Forwarded-Host`, or `X-Forwarded-Proto`.
Configure the proxy to reject unknown public Hosts and pass a fixed canonical
Host upstream. Bind the app to loopback so clients cannot bypass the proxy.

With one reverse proxy, the app sees the proxy's TCP address as the peer for its
IP-based rate limits. Apply carefully tuned per-client edge limits at the proxy.
If another CDN/load balancer is added, accept forwarded client IPs only from its
documented, authenticated/trusted source ranges; this app does not consume them.

### Example environment file

Store non-secret runtime settings in a root-managed file such as
`/etc/personavault/personavault.env`, owned by `root:personavault` and mode
`0640`. These are placeholder values, not credentials:

```sh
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
```

Production mode rejects `PERSONAVAULT_COOKIE_SECURE=false`. There is no
application master password or static encryption secret to configure. Do not
put user passwords, recovery keys, TLS private keys, or backup passphrases in
the environment file. Keep TLS key material under the operating system's
certificate-management boundary. Do not enable `debug` or `trace` logging in
production without a separate review.

### Example systemd unit

This example assumes source and assets are installed at `/opt/personavault`
before building there. The binary resolves the static `frontend/` directory
from the compile-time `CARGO_MANIFEST_DIR`; moving only the binary after build
will make the asset path stale.

```ini
[Unit]
Description=PERSONA Vault
After=network.target

[Service]
Type=simple
User=personavault
Group=personavault
WorkingDirectory=/opt/personavault
EnvironmentFile=/etc/personavault/personavault.env
ExecStart=/opt/personavault/server/target/release/personavault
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
```

SIGTERM and Ctrl-C now trigger Axum graceful shutdown; it stops accepting
requests and drains in-flight HTTP work. `TimeoutStopSec` is an outer bound,
not a guarantee that every operation completes. Review service-manager
permissions and all hardening options on the target OS before installation.
The app creates the database directory/file as mode `0700`/`0600` on Unix and
requires an existing database parent to have no group/other permissions.

### Example Nginx HTTPS virtual host

Provision TLS certificates through the host's normal certificate workflow. The
placeholder host below must be replaced consistently. Configure a separate
default virtual host on ports 80 and 443 to reject unknown hostnames.

```nginx
# http {} context. Omits path, query, cookies, and request bodies from access logs.
log_format personavault '$time_iso8601 $request_method $status $request_time';
# Tune to the deployment; do not use this as a replacement for app controls.
limit_req_zone $binary_remote_addr zone=personavault_client:10m rate=10r/s;

server {
    listen 80;
    server_name vault.example.invalid;
    access_log /var/log/nginx/personavault-access.log personavault;
    return 308 https://vault.example.invalid$request_uri;
}

server {
    listen 443 ssl;
    server_name vault.example.invalid;
    ssl_certificate     /etc/letsencrypt/live/vault.example.invalid/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/vault.example.invalid/privkey.pem;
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
```

The 12 MiB proxy body cap covers the portable-backup JSON route; the app applies
its own stricter route-specific limits. The sanitized access format intentionally
omits client IP, paths, and query strings, which can carry identifiers or
sensitive data.
Do not enable request/response body capture in Nginx, observability agents, or
support tooling. The application emits HSTS with `includeSubDomains` when secure
cookies are enabled; use that setting only if every subdomain is HTTPS-ready.

## Health, resource limits, and observability

`GET /api/health` runs `SELECT 1` and returns the app version plus database
connectivity. It is a readiness check, not a separate liveness endpoint. Probe
it from the trusted monitoring network; do not use it as an authentication
check. The API emits generic errors and category-only internal failure logs.
Keep proxy logs free of URL query strings, cookies, authorization headers, and
request/response bodies. Never send database errors or profile payloads to
third-party telemetry.

The application bounds Argon2 work, backup work, image decoding, request sizes,
profile payloads, and database connections. Choose conservative OS memory/CPU
and file-descriptor limits and leave headroom for the 64 MiB image decoder,
64 MiB portable-backup KDF, Argon2 login workers, and SQLite. Avoid arbitrary
limits that can kill an authenticated recovery or backup operation mid-flight.
SQLite has one writer; raising the pool maximum does not make it multi-writer.

## Reproducible release build

Build from the final installation tree so the embedded frontend path resolves
there. Use the committed lockfile and a Rust toolchain meeting the selected
dependencies' MSRV:

```sh
cd /opt/personavault/server
rustc --version
cargo --version
cargo fmt --all -- --check
cargo check --all-targets --locked
cargo test --all-targets --locked
cargo clippy --all-targets -- -D warnings
cargo audit
cargo build --release --locked
sha256sum target/release/personavault target/release/backup
```

Do not run `cargo update` as part of a release build. Review and authorize
dependency/lockfile changes separately. Run the frontend syntax, unit, mocked
Chrome, and isolated real-backend browser checks from the repository root as
listed in [`DEVELOPMENT.md`](DEVELOPMENT.md). Verify that `frontend/` is present
at the baked-in project root and that no test or release command uses a
configured database. The current audit and Clippy checks pass, but production
rollout still requires the staging and operational checks below; a successful
release build alone does not establish deployment readiness.

## Backup, restore, and rollback

- Restrict `/var/lib/personavault` to the service account, mode `0700`; SQLite
  database and WAL sidecars are mode `0600`. Store encrypted `.pvdbbackup`
  artifacts separately with restrictive permissions and off-host redundancy.
- Use the explicit offline `backup` binary and its passphrase-file interface.
  On Unix, use a regular file mode `0600`; do not put the passphrase in argv or
  an environment variable. Keep the passphrase separately from backup copies.
- Schedule backups at a documented cadence that meets the operator's recovery
  point objective, and perform restore drills to a **new, nonexistent path**.
  Verify integrity and foreign keys before any approved production file switch.
  Do not copy a live SQLite main file without its WAL; the tool's SQLite
  snapshot workflow includes committed WAL content.
- For application rollback, stop through the service manager, preserve the
  failed binary/log evidence, restore the previously verified binary and its
  matching frontend tree, and restart only under an approved operational
  change. SQLx 0.9.1 is now applied; this upgrade changed no migrations. If
  rolling back the dependency upgrade, restore the prior application source,
  binary, and matching lockfile/artifact together. Keep a verified encrypted
  backup before any future schema migration. No production rollback or service
  operation was performed in this task.

## Release checklist and limitations

- [x] Rust format, all-target check and tests pass with `--locked`.
- [x] Clippy passes with `-D warnings`.
- [x] `cargo audit` reports no unresolved vulnerabilities; no advisories are
      suppressed.
- [x] Release-mode build passes.
- [ ] The installed binary and its exact frontend layout are tested from the
      intended final installation path.
- [ ] HTTPS, canonical Host, secure cookies, same-origin behavior, and proxy
      rate limits are verified in a staging environment.
- [ ] Database, environment file, certificates, logs, and backup/passphrase
      permissions are reviewed.
- [ ] Health monitoring, resource ceilings, backup cadence, and restore drill
      are documented and approved.
- [ ] Rollback owner, prior artifact, and recovery procedure are known.

Current blockers and exact results are recorded in the Task 10 report. The
service is not approved for public exposure by this document.
