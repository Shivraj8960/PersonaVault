# Security

## Implemented controls

- Default listener is loopback (`127.0.0.1:8001`); binding elsewhere requires an
  explicit configuration change.
- Password-only registration requires 15–128 Unicode code points and at most 1,024
  UTF-8 bytes. Login keeps the 1,024-byte compatibility limit and accepts shorter
  passwords for accounts created by earlier versions. Passwords are not normalized
  or silently truncated.
- Password hashing uses Argon2id v1.3 with 19 MiB memory, two passes, one lane,
  32-byte output, and a cryptographically random salt. Verification accepts bounded
  legacy Argon2id PHC hashes, rejects malformed or excessive parameters, and upgrades
  weaker hashes after successful login. Unknown users and malformed stored hashes
  receive dummy-hash work. Hashing and verification run on Tokio's blocking pool
  behind a two-job semaphore; password strings are zeroized when practical.
- Login attempts are limited to 30 per peer IP and 10 per normalized username per
  minute; successful authentication clears that username's failed-attempt bucket.
  Registration is limited to five attempts per peer IP per hour. The in-memory
  limiter has a bounded bucket table. It is process-local and resets on restart;
  multi-process deployments need a shared limiter at a trusted edge.
- Vault unlock and password changes share additional account/IP limits (10 per
  account and 30 per peer IP per minute) and the same two-job KDF semaphore.
- Session tokens contain 256 random bits. Only their SHA-256 digests are stored.
  Session cookies are HttpOnly, SameSite=Strict, scoped to `/`, and cleared on
  per-session or all-session logout. Sessions have a configurable absolute lifetime
  and a sliding idle lifetime; the absolute bound is based on the persisted creation
  time. `Secure` is configurable and required in production.
- Every mutating API request requires a signed CSRF token in both an HttpOnly
  same-site cookie and the `X-CSRF-Token` header. Tokens are bound to the presented
  session cookie, except login, registration and recovery reset, which use an anonymous scope.
  Tokens expire after one hour and are invalidated when the process-local signing
  key changes on restart.
- Mutating API requests with an `Origin` header must match the request Host. Requests
  marked `Sec-Fetch-Site: cross-site` are rejected. No permissive CORS policy is
  enabled. JSON endpoints reject unsupported content types.
- JSON request bodies have a configurable bounded size. API responses receive
  structured errors without SQL, stack traces, or filesystem paths.
- Responses set a restrictive Content Security Policy, `X-Frame-Options: DENY`,
  `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, a restrictive
  Permissions Policy, and API `Cache-Control: no-store`.
- SQLite initialization enables foreign keys, WAL, a busy timeout, and parameterized
  SQL. New Unix database files are mode `0600`; newly-created parent directories
  are mode `0700`. An existing database parent directory with group/other access is
  rejected instead of having its permissions changed.
- The UI shows the registration recovery key in the page, provides a user-initiated
  copy action, warns before navigation while the key is pending, and clears its
  in-memory/DOM display after acknowledgment. It does not use localStorage or
  sessionStorage for credentials or key material.
- Registration inserts the password hash, PVPK envelope, and unchanged PVRE recovery
  envelope in one transaction. Password envelopes are account-unique, constrained to
  the supported 82-byte v1 format, and versioned in both the envelope and row metadata.
- `/api/vault/status`, `/api/vault/unlock`, and `/api/vault/lock` require an
  authenticated session; mutations also require signed CSRF. Unlock performs bounded
  password verification and PVPK unwrap. The DEK remains only in a process-local,
  zeroizing session-digest-bound store with a 15-minute idle lock and the remaining
  session absolute lifetime as its cap.
- Password change verifies the current password, unwraps and rewraps the same DEK
  using a fresh PVPK salt, then atomically updates the login hash, password envelope,
  and revokes all account sessions. The recovery envelope and encrypted profile
  payloads are not modified. The user must sign in again.
- Recovery reset requires successful account-bound PVRE authentication, retains the
  original DEK, supports missing legacy PVPK rows and revokes all account sessions.
  Conditional transactions, guarded session issuance and process-local key eviction
  prevent stale credentials or an earlier unlock from restoring access.
- Rotation requires a live session and fresh password/PVPK verification. Only the
  newly committed recovery key is delivered once. [Account recovery](ACCOUNT_RECOVERY.md)
  describes origin, CSRF, throttling and lost-response behavior.
- Profile CRUD requires an authenticated, unexpired session and an unlocked vault
  key bound to that exact session and account. Every repository query is owner-scoped;
  create/update/delete mutations also pass the shared CSRF and origin checks.
- Profile JSON and normalized photographs are encrypted with ChaCha20-Poly1305
  before persistence. The encrypted document carries its revision and is bound by
  AAD to the owner ID, profile ID, and crypto version. Update/delete writes compare
  the exact stored ciphertext, nonce, and version to reject stale operations.
- JPEG, PNG, and WebP uploads are decoded under bounded dimensions, pixel count,
  decoder allocation and concurrency, then metadata-stripped and re-encoded as
  JPEG (maximum normalized size 96 KiB) inside the encrypted document. Profile
  responses, including the photo endpoint, are `no-store`.
  See [Profile management](PROFILE_MANAGEMENT.md) and
  [Profile data model](PROFILE_DATA_MODEL.md) for the exact API and validation
  contract.
- Dashboard statistics, category/tag organization, favorites, and private search
  use existing encrypted profile fields. Search terms go in an authenticated,
  CSRF-protected, no-store POST body, never a URL; no plaintext index or query log
  is created. Search decrypts at most 50 profiles per request, uses owner/session/
  criteria-bound authenticated continuations, and stops at 10,000 profiles or
  64 MiB of aggregate plaintext. Dashboard scans are all-or-error under the same
  collection cap. Lock/logout clears search terms, filters, results, and
  dashboard summaries from the browser UI. See [Dashboard](DASHBOARD.md) and
  [Private search](PRIVATE_SEARCH.md).

## Cryptographic behavior and limitations

The source implements ChaCha20-Poly1305 with a 256-bit key, a 96-bit random nonce,
and authenticated associated data. The existing version-1 `PVRE` recovery-envelope
format is unchanged and remains bound to the account identifier. A separate,
versioned `PVPK` password-wrapping primitive derives a wrapping key using Argon2id
v1.3 (19 MiB, two passes, one lane, 32-byte output) and a fresh 16-byte salt. The
password envelope binds the account identifier and contains no plaintext data key.
Version-1 profile encryption binds the owner ID, profile ID, and crypto version as
length-prefixed authenticated data and rejects plaintext larger than 1 MiB.

This is **not end-to-end encryption or zero-knowledge storage**. The server verifies
passwords, unwraps DEKs, and accesses plaintext in process memory during profile
operations. A compromised application process, host account, memory dump, malicious
browser extension, or XSS can expose unlocked data. Profile IDs, owner IDs, crypto
version, nonce, record size, and timestamps remain visible outside the ciphertext.

The issued recovery key is included in the successful registration or rotation HTTP response. It is delivered by
the application server over the current transport; this application does not
provide client-side key generation or end-to-end registration. Use loopback for
development. Production use requires HTTPS termination and `PERSONAVAULT_COOKIE_SECURE=true`.

## Known risks and incomplete controls

- Rate limits are process-local, use the direct TCP peer IP, and are not shared
  across workers or restarts. Forwarded headers are deliberately not trusted. Place
  a multi-instance deployment behind a reviewed rate-limiting edge and define trusted
  proxy behavior before relying on client IPs.
- Dummy Argon2 work reduces, but cannot eliminate, login timing differences from
  database/network variance and legacy hash parameter differences.
- The CSRF signing key is process-local. Restarting the server invalidates outstanding
  CSRF tokens; clients must fetch a fresh token before their next mutation. A
  multi-instance deployment also needs shared signing-key/session-affinity behavior.
- Sessions created before sliding idle expiry was introduced have no persisted last
  activity timestamp. At rollout, either require users to sign in again or accept
  that their first successful request establishes the new idle deadline. Strict
  retrospective idle enforcement would require a schema change.
- The built-in server is plain HTTP. HTTPS/reverse-proxy deployment and trusted
  proxy handling are not configured.
- A current recovery key enables account takeover if stolen. A password reset does
  not invalidate that key; rotation does. Rotation cannot revoke backup copies of
  the old envelope. No plaintext key retrieval or recovery without an applicable
  credential is supported.
- The process-local vault reaper checks expired in-memory keys every 30 seconds.
  Explicit lock/revocation cancels pre-lock unlock work. Any key copy already held by
  an in-progress profile operation can only be zeroized when that operation drops it.
- Profile deletion removes the active SQLite row but does not guarantee physical
  erasure from WAL pages, filesystem snapshots, or backups.
- Portable profile backup uses independent Argon2id (64 MiB, three passes) and
  ChaCha20-Poly1305 protection, a strict bounded versioned container, authenticated
  headers, and one KDF/operation slot per process. Export requires fresh account
  password verification and is owner-scoped. Import validates the full payload,
  generates new destination-owned IDs/revisions, re-encrypts under the destination
  DEK, and inserts the batch transactionally without replacing destination data.
  The server sees profile plaintext during authorized operations; this is not
  client-side or zero-knowledge encryption. File and passphrase together permit
  offline decryption.
- Administrative SQLite backup/restore is a separate standalone workflow, never
  an HTTP API. It requires explicit paths, uses read-only consistent `VACUUM INTO`
  snapshots, checks SQLite integrity/foreign keys, encrypts with a distinct
  `PVDBACK1` artifact, caps source+WAL size at 256 MiB, and restores only to a
  new verified path. It does not overwrite or switch the configured live database.
  Temporary plaintext staging is private but deletion is not secure erasure.
- Sharing remains distinct from portable export: received shares, invitations,
  permissions, recipient keys, and snapshots are not exported. Private search is
  not a database snapshot across continuation requests; concurrent profile changes
  can affect a scan. An authorized server and browser still see query terms and
  decrypted profile content in memory while work is active.
- Registration and rotation return a recovery key exactly once in the successful response.
  An interrupted or lost HTTP response can still leave an account without a
  user-held copy; the browser requires explicit acknowledgment before leaving the
  recovery-key view, but this is not a server-side two-phase registration flow.
  No real account was created for tests.
- The administrative utility was tested only with temporary synthetic SQLite
  databases. Never point it at configured or live data without a separately
  authorized operational request. Treat artifacts and passphrase files as
  protected user data.

## Dependency advisories and Task 10.1 remediation

The previously reported `RUSTSEC-2026-0459` (CVE-2026-119375) affected
`libsqlite3-sys 0.30.1`; RustSec lists `>=0.39.0` as patched. The previously
reported `RUSTSEC-2023-0071` (CVE-2023-49092) affected `rsa 0.9.10` in SQLx's
optional MySQL lockfile graph. Both were reported by the Task 10 baseline audit.

After explicit authorization in Task 10.1, the main project was upgraded to
SQLx 0.9.1 and its lockfile resolved `libsqlite3-sys 0.39.0`. `rsa 0.9.10` is
removed from the SQLite-only lockfile. No advisory was suppressed. The current
audit result is recorded in `TASK_10_IMPLEMENTATION_REPORT.md`.

The applied SQLx feature list is
`runtime-tokio`, `tls-rustls-ring`, `sqlite-bundled`, `sqlite-unlock-notify`,
`macros`, and `migrate` (retaining SQLx's current default features). Using
`sqlite-bundled` rather than the SQLx 0.9.1 umbrella `sqlite` feature avoids
turning on the newly separated SQLite deserialize and extension-loading APIs;
`sqlite-unlock-notify` preserves the current unlock-notify behavior. The old
combined `runtime-tokio-rustls` feature is not in SQLx 0.9.1.

The applied manifest entry is:

```toml
sqlx = { version = "=0.9.1", features = [
    "runtime-tokio",
    "tls-rustls-ring",
    "sqlite-bundled",
    "sqlite-unlock-notify",
    "macros",
    "migrate",
] }
```

The targeted lockfile resolution was:

```sh
cargo update -p sqlx --precise 0.9.1
cargo update -p libsqlite3-sys --precise 0.39.0
```

This was a 0.x breaking upgrade, not a lockfile-only patch. SQLx 0.9 changes
query APIs to require an explicit SQL-safety wrapper for non-static SQL strings.
The Task 10 compatibility assessment found generated SQL in the sharing
repository (built only from internal SQL fragments and static query text) and
the synthetic rollback trigger in `server/src/app/tests/backups.rs`. These
queries were manually reviewed and adapted with `sqlx::AssertSqlSafe(...)`;
all user data remains in bind parameters. For the test's owned `String`, use
`sqlx::AssertSqlSafe(trigger)` or `sqlx::AssertSqlSafe(trigger.as_str())`.
`sqlx::AssertSqlSafe(&trigger)` does not compile because SQLx does not
implement `SqlSafeStr` for `&String`.

The application migration call (`sqlx::migrate!().run(&pool)`) compiled and all
synthetic migration tests passed; no custom `Migrate` implementation is present.
SQLx 0.9.1 also raises MSRV to Rust 1.94;
the installed Rust 1.99.1 satisfies it, but older downstream toolchains may not.
The applied lockfile selected `libsqlite3-sys 0.39.0` and removed `rsa 0.9.10`;
with the applied SQLite features, `rsa` is not selected at all.
SQLx 0.9.1's separate optional `mysql-rsa` feature accepts patched stable
`rsa 0.10.0`, but that feature is not enabled by this app. Therefore do not run
`cargo update -p rsa` for the applied SQLite-only graph: the package is absent.
Task 9 and the initial Task 10 assessment left SQLx unchanged. Task 10.1 applied
the authorized upgrade and retained the graceful-shutdown Tokio signal feature.
Migrations `0001`–`0005` remain immutable. The final compatibility, test, audit,
and Clippy results are recorded in `TASK_10_IMPLEMENTATION_REPORT.md`.

## Logging and error handling

API clients receive generic public messages. Internal operational logs record a
failure category only; they do not interpolate SQLx errors, passwords, tokens,
recovery keys, request bodies, or user profile values. Startup/configuration errors
identify the setting name but do not echo its configured value.

## Safe development

Use temporary synthetic databases for tests. Never copy an existing database,
backup, `.env`, or profile record into fixtures. Do not run backup or restore
commands against the user's existing data without an explicit request.
