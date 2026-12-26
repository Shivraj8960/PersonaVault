# Configuration

Configuration is read once at startup from environment variables. The application
does not load `.env` files. `.env.example` contains only non-secret development
defaults and is safe to copy as a starting point. Keep local environment files
untracked and private.

| Variable | Default | Validation / purpose |
| --- | --- | --- |
| `PERSONAVAULT_HOST` | `127.0.0.1` | IP literal used to bind the listener |
| `PERSONAVAULT_PORT` | `8001` | Integer from 1 through 65535 |
| `PERSONAVAULT_DATABASE_PATH` | `storage/persona.db` | Absolute path or path relative to the repository root |
| `PERSONAVAULT_DB_MAX_CONNECTIONS` | `5` | Integer from 1 through 32 |
| `PERSONAVAULT_SQLITE_BUSY_TIMEOUT_MS` | `5000` | Integer from 100 through 60000 |
| `PERSONAVAULT_SESSION_TTL_SECONDS` | `86400` | Integer from 60 through 2592000 |
| `PERSONAVAULT_SESSION_IDLE_TTL_SECONDS` | `1800` | Integer from 60 through the absolute session TTL; default is capped at the absolute TTL |
| `PERSONAVAULT_COOKIE_SECURE` | `false` | `true` or `false`; must be true in production |
| `PERSONAVAULT_MAX_REQUEST_BODY_BYTES` | `262144` | Integer from 1024 through 10485760; general JSON request-body limit |
| `PERSONAVAULT_LOG_LEVEL` | `info` | One of `off`, `error`, `warn`, `info`, `debug`, `trace` |
| `PERSONAVAULT_ENVIRONMENT` | `development` | `development`, `test`, or `production` |

Profile-specific limits are fixed in the application and do not add configuration
variables: the full serialized plaintext is at most 1 MiB; list pages return at
most 50 records; photo input is at most 128 KiB decoded and normalized JPEG output
at most 96 KiB. Image decoding is bounded to 4096 pixels per side, 8 million
pixels, and 64 MiB of decoder allocation. Two image-normalization jobs may run
concurrently per process; excess simultaneous photo work is rejected with a
retryable response. The general request-body limit is still applied first and
must be large enough for the base64 photo plus profile JSON. See
[Profile management](PROFILE_MANAGEMENT.md).
Portable backup inspect/import requests use a fixed 12 MiB JSON body cap so an
8 MiB encrypted file can be base64-encoded. This route-specific bound is
independent of `PERSONAVAULT_MAX_REQUEST_BODY_BYTES`; the backup file and decoded
payload have their own stricter limits. See [Backup and recovery](BACKUP_RECOVERY.md).

Example for a local shell:

```sh
export PERSONAVAULT_HOST=127.0.0.1
export PERSONAVAULT_PORT=8001
export PERSONAVAULT_DATABASE_PATH=storage/persona.db
cd server
cargo run
```

For production behind an HTTPS-terminating proxy, set
`PERSONAVAULT_ENVIRONMENT=production` and `PERSONAVAULT_COOKIE_SECURE=true`. The
production environment rejects an insecure session-cookie setting. The app does
not terminate TLS, trust forwarding headers, or provide a configurable trusted
origin or public-host allowlist. It checks mutation Origins against the request
Host and recovery Origins against the scheme selected by the secure-cookie
setting. The proxy must reject unknown public Hosts and pass a fixed canonical
Host upstream. See [Production deployment](PRODUCTION_DEPLOYMENT.md).

Example production values (replace the hostname and paths; these are not secrets):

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

Bind only to loopback behind a local proxy. Use an absolute database path inside
a dedicated service-owned directory with mode `0700`; the application creates
the database and SQLite WAL sidecars with mode `0600` on Unix and refuses an
existing group/other-accessible parent directory. Do not put the database on a
shared/network filesystem or run multiple app processes against it. SQLite WAL,
vault-key state, and abuse limits are designed for one process. Keep TLS private
keys outside the application repository. This app has no static master-secret
setting; do not invent one or put passwords, recovery keys, or backup passphrases
in the environment.

Invalid configuration fails startup with the setting name only. Values are not
included in validation errors.

## Recovery

No new environment settings or migrations are required. The recovery request-body
limit is `min(PERSONAVAULT_MAX_REQUEST_BODY_BYTES, 8192)`. Recovery mutations expect
the browser's `Origin` to match the public `Host` and the scheme determined by
`PERSONAVAULT_COOKIE_SECURE` (`true` → HTTPS, `false` → HTTP). Preserve Host at the
reviewed TLS proxy; client-supplied forwarding headers are not trusted for limits.
Disable request/response body capture at that proxy and in telemetry.

Reset and rotation each admit six requests per canonical username per minute, with
shared limits of 20 per TCP peer and 80 per process per minute. Fixed windows,
limiter state, CSRF signing keys and unlocked vault keys are process-local. KDF
work uses the existing two-slot worker limit. See [Account recovery](ACCOUNT_RECOVERY.md)
for `Retry-After` behavior and [Security](SECURITY.md) for release blockers.
