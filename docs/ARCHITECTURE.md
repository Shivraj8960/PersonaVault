# Architecture

## Runtime components

```text
Browser (HTML/CSS/vanilla JS)
        │ same-origin JSON + HttpOnly session cookie
        ▼
Axum router and security middleware
        │
        ├── API handlers: health, CSRF, authentication, vault, password change, recovery, profiles/search
        ├── authentication middleware: session cookie validation and principal
        ├── authorization middleware: server-sourced resource-owner check
        ├── services: username/password validation and abuse guard
        ├── repositories: atomic account/envelope/password/session/profile operations
        ├── security: bounded Argon2id, session/CSRF tokens, zeroizing session-key
        │            store, key envelopes, profile crypto, bounded private search
        └── SQLx SQLite pool
                 └── versioned SQL migrations
```

`server/src/main.rs` loads validated configuration, initializes logging and SQLite,
binds the listener, and starts Axum. `server/src/lib.rs` exports the independently
testable application modules. `app.rs` assembles routing and middleware; `state.rs`
holds the shared pool and configuration. Database initialization and secure file
creation are isolated in `db.rs`. `state.rs` also owns the process-local CSRF signing
key and bounded in-memory vault-key store; neither persists plaintext key material.

HTTP-facing request parsing and error responses live in `error.rs`; response headers,
body limits, content-type checks, and same-origin mutation checks live in
`app.rs`. Health monitoring is separate in `health.rs`.

Authentication handlers are separated into
`security/{register,login,session,csrf}.rs`;
`authentication.rs` validates sessions and inserts the authenticated principal.
Password hashing and verification are centralized in `security/password.rs`, while
`security/abuse.rs` limits attempts and `AppState` bounds KDF concurrency.
They use validation in `services/auth.rs` and parameterized account/session
operations in `repositories/`. `authorization.rs` provides route middleware that
requires a server-sourced owner context. Profile handlers additionally require an
unlocked, session-bound DEK. Profile sharing is implemented in separate
owner/recipient-scoped handlers and repositories; profile CRUD remains
owner-only.

## Database

SQLite access uses a SQLx pool configured with foreign keys, WAL mode, and a
configurable busy timeout. The default pool has five connections; a limit of 32 is
enforced. Database and newly-created parent-directory permissions are restricted
on Unix. Existing database parent directories must already be private; startup
fails rather than changing their permissions. The SQL schema remains as defined by
the existing migrations:

- `0001_initial.sql`: accounts, profiles, profile shares, recovery envelopes
- `0002_sessions.sql`: sessions (present in the existing uncommitted worktree)
- `0003_password_key_envelopes.sql`: one constrained, account-owned PVPK v1
  password-wrapped DEK row with explicit crypto/KDF metadata and timestamps
- `0004_profile_sharing.sql`: recipient-key envelopes and read-only share grants
- `0005_share_disclosure_mask.sql`: persisted owner-approved share selection

Migration 0003 was authorized for creation and was applied only to newly created
synthetic test databases. It contains no backfill and does not rewrite `accounts`,
`recovery_envelopes`, or historical migrations. Existing accounts with recovery
envelopes only remain in the explicit `migration_required` state. Application
initialization applies pending migrations on the configured database; no configured
or live database was opened or migrated during this task.

Migrations `0004` and `0005` are present and tested on fresh synthetic
databases. They preserve legacy `profile_shares` rows and do not migrate or
backfill them; no configured or live database was opened or migrated for Task 7.

## API surface

| Route | Purpose | Authentication |
| --- | --- | --- |
| `GET /api/health` | Process/database health | No |
| `GET /api/csrf` | Issue a signed CSRF token cookie and response token | No |
| `POST /api/register` | Register an account and deliver the one-time recovery key | No |
| `POST /api/login` | Verify credentials and create a session | No |
| `GET /api/me` | Return the authenticated account identity | Session cookie |
| `POST /api/logout` | Revoke the current session and clear its cookie | Session cookie if present |
| `POST /api/logout-all` | Revoke every account session and clear the current cookie | Session cookie |
| `GET /api/vault/status` | Return locked/unlocked/migration-required state | Session cookie |
| `POST /api/vault/unlock` | Verify password, unwrap PVPK, retain DEK in process memory | Session + CSRF |
| `POST /api/vault/lock` | Zeroize this session's stored DEK | Session + CSRF |
| `POST /api/password/change` | Rehash and rewrap same DEK; revoke all sessions | Session + CSRF |
| `POST /api/recovery/reset-password` | Verify PVRE, reset password and PVPK (including legacy), revoke all sessions | Recovery key + anonymous CSRF |
| `POST /api/recovery/rotate-key` | Rewrap the same DEK in PVRE; deliver a new recovery key once | Session + CSRF + current password |
| `GET /api/recovery/status` | Return structural recovery/migration/rotation availability | Session |
| `POST /api/profiles` | Create an encrypted owner-bound profile | Session + unlocked vault + CSRF |
| `GET /api/profiles` | List owner-scoped profile summaries with bounded pagination | Session + unlocked vault |
| `GET /api/profiles/{profile_id}` | Read an owner-scoped full profile | Session + unlocked vault |
| `PUT /api/profiles/{profile_id}` | Compare-and-swap an encrypted profile update | Session + unlocked vault + CSRF |
| `DELETE /api/profiles/{profile_id}` | Compare-and-swap profile deletion | Session + unlocked vault + CSRF |
| `GET /api/profiles/dashboard` | Decrypt bounded owner-scoped aggregates and recent summaries | Session + unlocked vault |
| `POST /api/profiles/search` | Search bounded encrypted-profile batches with authenticated continuation | Session + unlocked vault + CSRF |
| `PATCH /api/profiles/{profile_id}/favorite` | Compare-and-swap encrypted favorite update | Session + unlocked vault + CSRF |
| `GET /api/profiles/{profile_id}/photo` | Read the normalized image stored in an encrypted profile | Session + unlocked vault |
| `POST /api/profiles/{profile_id}/shares/preview` | Preview a selected, server-projected disclosure for a registered account | Session + unlocked vault + CSRF |
| `POST /api/profiles/{profile_id}/shares` | Publish an encrypted read-only invitation snapshot | Session + unlocked vault + CSRF |
| `GET /api/shares/outgoing` / `GET /api/shares/incoming` | List separately scoped share metadata | Session |
| `POST /api/shares/{share_id}/accept` / `decline` | Recipient invitation decision | Session + CSRF |
| `POST /api/shares/{share_id}/revoke` / `remove` | Owner revoke or recipient removal | Session + CSRF |
| `POST /api/shares/{share_id}/refresh` | Explicitly republish the original selected fields | Session + unlocked vault + CSRF |
| `GET /api/shares/{share_id}/snapshot` | Read an accepted encrypted snapshot | Session + unlocked vault |

Successful response shapes are preserved. Errors use
`{"error":{"code":"…","message":"…"}}`. Unknown API routes and unsupported methods
also return structured JSON errors.

## Frontend

The browser interface is static HTML, CSS, and vanilla JavaScript served from
`frontend/`. `config.js` centralizes the API base path, `api.js` provides same-origin
JSON requests and structured error parsing, `app.js` owns authentication, vault
lock/unlock, password-change, and idle-lock view state, and `profiles.js` manages
profile CRUD, dashboard organization, private search, photo forms, and
`sharing.js` manages separate incoming/outgoing collections and lifecycle
actions.
User-provided profile values are inserted using `textContent`; external links are
limited to HTTP(S), and no user-controlled HTML is inserted. Profile state,
search terms, filters, and previews are cleared when the vault locks or the
session ends. Search reuses existing ciphertext and does not create plaintext
indexes or put query terms in URLs.
Share content is omitted from persistent browser storage and cleared on vault
lock, logout, session loss, and detected access failure. The server returns
snapshot content with `no-store`; sharing does not add public links or onward
sharing.

## Encryption boundaries

`security/key_envelope.rs` implements a versioned Argon2id-derived password wrapper
for a 32-byte data key; `security/profile_encryption.rs` implements authenticated
profile encryption bound to owner, profile, and crypto version. The original `PVRE`
recovery envelope remains byte-compatible. Registration atomically persists password
and recovery wrappers around the same random DEK. Vault unlock/lock and password
change use the zeroizing session-bound `VaultKeyStore`; session rotation/revocation,
password change, idle/absolute expiry, and process restart clear or invalidate stored
key state. Password changes rewrap the same DEK without touching PVRE or existing
ciphertext. Profile JSON and normalized JPEG photographs are stored only as
authenticated ciphertext in the existing `profiles` table. Profile revisions are
encrypted; update/delete repository operations compare the exact ciphertext,
nonce, and crypto version before writing. No Task 5 migration was required.

The dedicated recovery module (`security/recovery.rs`) uses the existing envelope
primitives, password policy, abuse guard, KDF semaphore and vault gate. The recovery
repository reads one credential snapshot; `repositories/accounts.rs` implements
the shared password-change/reset transaction and `repositories/recovery.rs` performs
the guarded single-row rotation. `repositories/sessions.rs` binds session issuance
to the verified password hash. See [Account recovery](ACCOUNT_RECOVERY.md) for the
transaction order, status fields and one-time delivery boundary. Task 4 adds no schema.
For profile field validation and payload shape, see the
[profile data model](PROFILE_DATA_MODEL.md); the
[profile management guide](PROFILE_MANAGEMENT.md) documents API authorization,
photo processing, concurrency, and privacy behavior. The
[Task 5 implementation report](TASK_05_IMPLEMENTATION_REPORT.md) records verification.
