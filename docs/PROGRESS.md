# Progress

## Task 1 — Architecture, foundation and core implementation

**Status: Implemented for the current repository scope. Release verification is
partial: two dependency advisories remain, and the final Task 4 Clippy rerun was
unavailable. See the Task 4 implementation report for exact results.**

Completed foundations:

- Modular application initialization, application state, validated configuration,
  database connection/migration setup, API error handling, middleware, health
  monitoring, account/session repositories, and service validation.
- Default loopback address and port preserved.
- SQLite foreign keys, WAL, busy timeout, bounded pool, migration compatibility
  checks, and Unix permissions for newly created database paths.
- Structured API errors, body-size limits on JSON extractors, JSON content-type
  checks, origin/fetch-metadata checks, restrictive response headers, and no
  permissive CORS.
- Vanilla JavaScript UI, reusable API client, safe DOM text updates, native
  validation, loading state, responsive styles, and one-time recovery-key display.
- Synthetic-database backend tests and Node API-client tests.
- Required project/security/development/configuration/roadmap documentation.

Task 1's implementation report remains the historical record of its initial
verification. Task 2 added authentication abuse controls and session middleware;
current controls and remaining risks are listed in `SECURITY.md`.

## Task 2 — Authentication, registration and session security

**Status: Implemented; security verification is partial because the current lockfile
still contains two unresolved RustSec advisories.**

- Enforced 15–128 Unicode code points/1,024 UTF-8 bytes for new passwords while
  keeping shorter existing credentials login-compatible.
- Centralized Argon2id v1.3 (19 MiB, two passes, one lane, 32-byte output), random
  salts, bounded legacy PHC verification, success-only rehashing, zeroization where
  practical, and a two-worker semaphore around blocking KDFs.
- Added equal-cost dummy verification for unknown/malformed credentials, generic
  login failures, process-local login/registration throttles, and atomic login
  session rotation.
- Added authenticated `/api/me` middleware, owner-authorization middleware,
  ambiguous-cookie rejection, CSRF protection, sliding idle and absolute session
  expiry, per-session and all-session revocation, and frontend recovery-key/password
  clearing safeguards.
- Added synthetic API/password/session tests and an isolated headless-Chrome UI
  smoke test. No migration or cryptographic format changed.
- Narrowly removed the unused `tower-cookies` dependency and updated patched
  transitive crate versions. `cargo audit` still reports `libsqlite3-sys` and a
  dormant optional `rsa` dependency; the SQLx upgrade needed to clear these was not
  made without authorization for that broader compatibility change.

## Task 3 — Encryption and account key management

**Status: Implemented for Task 3.1; release verification is partial because the
full-lockfile audit still reports two RustSec advisories.**

- Added migration `0003_password_key_envelopes.sql` with one-to-one account ownership,
  foreign-key cascade, envelope/KDF metadata, timestamps, and exact PVPK v1 format
  constraints. It was applied only to newly created synthetic databases; no backfill
  or historical migration edit occurred.
- Registration transactionally creates the account/password verifier and both PVPK
  and existing PVRE wrappers around one random DEK. The recovery key is returned once
  through the protected frontend acknowledgement flow; neither wrapped record stores
  a plaintext DEK/KEK.
- Added version-1 authenticated profile encryption primitives with owner/profile
  binding, a 1 MiB plaintext cap, and zeroizing decrypted output.
- Added a bounded, session-digest-keyed, zeroizing in-memory DEK store with idle and
  absolute limits. Authenticated vault status/unlock/lock APIs populate and clear it;
  session revocation, password changes, expiry, idle timeout, and process restart
  invalidate the corresponding state.
- Added atomic password change that verifies the current credential, unwraps and
  rewraps the existing DEK under fresh password KDF salts, updates the login verifier,
  and revokes all sessions. PVRE envelopes and existing ciphertext are preserved.
- Legacy accounts without a PVPK row remain recovery-only and receive
  `migration_required`; no DEK is generated and no PVRE envelope is changed.
- Added a locked/unlocked vanilla-JS interface, incorrect-password feedback, explicit
  lock, password change, session-expiry handling, client idle lock, and recovery-key
  safeguards. No browser storage is used for credentials or keys.
- Rechecked and closed the applicable session gaps without a schema change: signed
  CSRF tokens, logout-all, sliding idle expiry plus absolute expiry, and fresh test
  coverage. API `no-store` behavior was already present and remains.
- The real-backend isolated Chrome test exercises recovery acknowledgment, locked and
  unlocked states, incorrect unlock, explicit lock, password change, previous-session
  revocation, new-password login/unlock, and logout against a temporary database.
- At the end of Task 3, no Task 4 recovery workflow or profile CRUD was implemented.
  Existing legacy records were not backfilled or overwritten.

## Task 4 — Account recovery and recovery-key management

**Status: Implemented. Release verification is partial and blocked by two
dependency advisories; the final Clippy rerun was unavailable.**
Recovery reset requires the saved key, preserves the original DEK and all profile
ciphertext, creates PVPK for legacy accounts, and revokes sessions and cached keys.
Rotation verifies the current password and replaces only PVRE. Both routes use
bounded work and conditional writes; neither exposes stored key material. The UI
supports forgot-password, one-time rotation delivery, and acknowledgment.

The real-backend Chrome suite exercises isolated recovery, prior-session
revocation, rejection of old credentials, rotation and legacy migration. See the
[Task 4 implementation report](TASK_04_IMPLEMENTATION_REPORT.md) for exact checks,
audit exposure and release status.

## Task 5 — Encrypted personal profile management

**Status: Implemented. Release verification remains partial: `cargo audit` reports
two dependency advisories, and the Clippy component is unavailable for the final
verification run.**

- Reused the existing profile table and crypto v1; no migration or envelope-format
  change was needed.
- Added owner-scoped create/list/read/update/delete/photo APIs. Every operation
  revalidates the authenticated session and requires that same session's vault to
  be unlocked; mutations retain signed CSRF and same-origin enforcement.
- Stored the complete profile, including normalized photographs, as authenticated
  ChaCha20-Poly1305 ciphertext bound to owner ID, profile ID, and crypto version.
  Clear database columns retain only record/account identifiers, version, nonce,
  and timestamps.
- Added bounded field validation and JPEG/PNG/WebP validation/re-encoding with
  metadata stripping, dimension/pixel/decoder-allocation limits, a 96 KiB
  normalized-photo cap, and bounded concurrent image work.
- Added encrypted revisions and transactional compare-and-swap for stale update
  and delete protection. Profile state, form contents, and photo previews clear
  on vault lock or session loss.
- Added synthetic API/photo/security tests, frontend API and mocked Chrome
  coverage, and isolated real-backend Chrome coverage for CRUD, encryption at
  rest, browser-refresh and backend-restart persistence, a second synthetic
  account's isolation, lock/logout cleanup, password/recovery compatibility, and
  deletion. Existing protected data was not inspected or modified.
- Task 5 did not add sharing, advanced search/organization, import/export,
  encrypted backup, or deployment behavior; Task 6's scope is recorded below.

See the [Task 5 implementation report](TASK_05_IMPLEMENTATION_REPORT.md) for exact
checks, limitations, and dependency advisories.

## Task 6 — Dashboard, private search and encrypted profile organization

**Status: Implemented with bounded, owner-scoped encrypted-payload processing.
Production verification remains partial due to the same two dependency advisories
and unavailable Clippy component.**

- Added a dashboard API and responsive UI for profile/favorite/photo counts,
  category/tag organization, and recent profiles. Favorite changes use encrypted
  document revisions and ciphertext compare-and-swap.
- Added CSRF-protected POST search over the existing encrypted payload. Sensitive
  terms are not query parameters, logged, or persisted as indexes. Query and
  filter controls/results clear on lock, logout, or session loss.
- Added case-insensitive text matching and category, favorite, AND-tag,
  occupation, organization, city, photo, and inclusive date filters; global
  sorting is applied in the browser after the scan completes. Grid/list display
  mode is a non-persistent in-memory preference.
- Search decrypts no more than 50 records per request, accepts HMAC cursors bound
  to owner/session/criteria, uses a two-job process semaphore, and caps traversal
  at 10,000 profiles/64 MiB of aggregate plaintext. The UI explicitly labels
  incomplete results and offers continuation. Dashboard aggregation is
  all-or-error within the same profile/byte cap. Continued scans are not database
  snapshots; concurrent changes can affect observed results.
- No migration, persistent plaintext index, deterministic encryption, import,
  export, backup, sharing, or Task 7–10 behavior was added.
- Synthetic Rust/API, Node API-client, mocked Chrome, isolated real-backend
  Chrome, responsive viewport, and 100/500/1,000-profile performance checks are
  recorded in `TASK_06_IMPLEMENTATION_REPORT.md`.

## Task 7 — Consent-aware read-only profile sharing

**Status: implemented in source, not deployed or release-ready.** Task 7 adds
recipient-bound encrypted snapshots and account-to-account invitations without
changing owner-only CRUD or interpreting legacy `profile_shares` rows.

- Added additive migrations `0004_profile_sharing.sql` and
  `0005_share_disclosure_mask.sql`; synthetic migration tests verify legacy
  rows are preserved. No configured or live database was opened or migrated.
- Added registration and lazy existing-account recipient-key initialization.
  Recipient private keys are wrapped under the account DEK; each share has an
  independent random snapshot key wrapped with RFC 9180 HPKE.
- Added server-projected disclosure preview, invitation/acceptance/decline,
  owner revocation, recipient removal, expiry, explicit refresh, and
  recipient-only snapshot reads. Refresh reuses the persisted field mask and
  requires an expected revision.
- Added separate owner/recipient collections and browser cleanup for share
  content and metadata on lock/logout.
- `cargo test --all-targets`: 138 passed, 0 failed, 1 ignored. Node API tests:
  11 passed. Mocked and isolated real-backend Chrome checks passed, including
  sharing preview, acceptance/read, revocation, and cleanup.
- Release checks remain blocked: `cargo audit` reports two full-lockfile
  advisories (`RUSTSEC-2026-0459` and `RUSTSEC-2023-0071`), and the Clippy
  component is unavailable. See the [Task 7 report](TASK_07_IMPLEMENTATION_REPORT.md)
  for exact details.

## Later tasks

## Task 8 — Encrypted backups, import and export

**Status: implemented in source; not deployed.** Portable profile files and
administrative SQLite disaster-recovery artifacts use separate formats and
workflows. No migrations or Task 8 dependencies were added.

- Added versioned `.pvbackup` containers using Argon2id v1.3 (64 MiB, three
  passes), ChaCha20-Poly1305, fresh per-file salt/nonce, and authenticated header
  fields. Strict limits cover profile count, JSON/file size, photographs, KDF
  concurrency, and import/duplicate-scan work.
- Added authenticated owner-scoped export with fresh account-password
  verification; preview and non-destructive import validate the full payload,
  create new destination IDs/revisions, encrypt under the destination DEK, and
  transactionally insert all prepared rows. Import can add all profiles or skip
  exact matches. Received shares and sharing metadata are excluded.
- Added unlocked-vault UI to download, inspect, and import `.pvbackup` files.
  Backup credentials and previews clear when the vault locks; no browser storage
  is used.
- Replaced the previous plaintext administrative backup utility with an explicit
  offline `backup create`/`backup restore` CLI. It uses a read-only SQLite
  `VACUUM INTO` snapshot, integrity/foreign-key checks, a distinct encrypted
  `PVDBACK1` artifact, a 256 MiB source+WAL cap, private passphrase files, and
  restore-to-new-path/no-overwrite behavior. It is not an HTTP API.
- Added synthetic API, crypto, admin-recovery, frontend API, and browser tests.
  The full verification outcomes and benchmark measurements are recorded in
  [`TASK_08_IMPLEMENTATION_REPORT.md`](TASK_08_IMPLEMENTATION_REPORT.md).

## Later tasks

Tasks 9–10 remain separate work.
