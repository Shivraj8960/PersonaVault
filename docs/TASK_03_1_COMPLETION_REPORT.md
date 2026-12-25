# Task 3.1 Completion Report

## Outcome

Task 3.1 implementation is complete for additive password-key persistence, vault
lock/unlock, password change, and frontend integration. Release verification is
**PARTIAL PASS**: tests, checks, Clippy, and both isolated Chrome workflows passed;
`cargo audit` still reports two unresolved advisories. No Task 4 work was started.

## Implemented

- Added `server/migrations/0003_password_key_envelopes.sql`. The new account-owned
  row stores only an 82-byte PVPK v1 envelope and fixed crypto/KDF metadata. SQL
  constraints enforce its format; the account ID is unique and cascades on account
  deletion. Historical migrations are unchanged and there is no backfill.
- Registration now inserts the account, password verifier, password envelope, and
  unchanged PVRE recovery envelope in one transaction. PVPK and PVRE wrap the same
  independently generated random DEK. Only the one-time recovery key is returned.
- Added authenticated vault status/unlock/lock and password-change routes. Password
  KDF work is bounded, wrong-password errors are generic, and neither DEKs nor KEKs
  are returned or logged.
- Added a zeroizing, process-local, session-digest-bound DEK store with capacity,
  idle, and absolute-lifetime limits. Lock/revocation lifecycle fencing prevents
  stale unlock work from restoring key state. Process restart leaves vaults locked.
- Password changes verify the current credential, rewrap the same DEK with fresh
  password-envelope randomness, and conditionally update the verifier/envelope and
  revoke sessions transactionally. PVRE and existing ciphertext are unchanged.
- Legacy accounts without PVPK remain recovery-only and report `migration_required`;
  no DEK is generated and no recovery envelope is rewritten.
- Added accessible locked/unlocked/migration-required UI, explicit lock, password
  change, session-expiry behavior, client idle lock, and recovery-key safeguards.
- Added synthetic migration/API/key-lifecycle tests and both mocked and real-backend
  Chrome coverage. Added authentication, cryptography, key-management, threat-model,
  security, architecture, progress, and completion documentation.

## Verification

All test data used synthetic accounts, passwords, and keys. Backend integration
created and used only a newly created temporary SQLite database and isolated browser
profile. No configured service, live database, backup, real account, or protected
record was accessed or modified.

| Check | Result |
| --- | --- |
| `cargo fmt --all -- --check` | Passed |
| `cargo check --all-targets` | Passed after restart. Rust emitted warnings about interrupted incremental-cache artifacts, ignored them, and completed successfully. |
| `cargo test --all-targets` | **80 passed, 0 failed, 1 ignored** (81 tests). |
| Final focused Rust tests | **3 passed** after restart/final envelope and session-lifetime edits: session idle/absolute expiry, legacy recovery-only status/no replacement, and PVRE v1 round trip. |
| Node syntax checks | Passed for frontend modules and both browser harnesses. |
| `node --test frontend/tests/*.test.cjs` | **6 passed, 0 failed**. |
| `node frontend/tests/browser-smoke.mjs` | Passed: recovery acknowledgment, vault states, client idle lock, and legacy migration messaging. |
| `node frontend/tests/backend-browser-integration.mjs` | Passed: temporary SQLite, one-time recovery key, lock/unlock, wrong password, password change, second-session revocation, reauthentication, and logout. |
| `cargo clippy --all-targets -- -D warnings` | Passed using the hash-verified Rust 1.99 Clippy package extracted under `/tmp/opencode`; no system package/toolchain was installed or replaced. |
| `git diff --check` | Passed. |
| `cargo audit` | **Failed: two unresolved RustSec advisories**, detailed below. |

## Audit findings and release status

- `RUSTSEC-2026-0459`, `libsqlite3-sys 0.30.1`, affects the active SQLite runtime
  dependency through SQLx 0.8.6. The advisory reports a patched version at
  `libsqlite3-sys >=0.39.0`.
- `RUSTSEC-2023-0071`, `rsa 0.9.10`, is present in the full lockfile through SQLx's
  optional MySQL dependency graph (correcting the earlier PostgreSQL attribution);
  it is not in the selected SQLite runtime dependency tree. The advisory reports
  a patched version at `rsa >=0.10.0`.
- No advisory was suppressed and no broad SQLx compatibility upgrade was attempted.
  Both findings keep dependency-security/release verification partial.

## Scope boundary

This does not claim zero-knowledge storage or end-to-end encryption: the server
verifies passwords and unwraps DEKs. Profile CRUD, encrypted profile persistence,
full recovery, and recovery migration for legacy accounts remain unimplemented.
These are later roadmap work; this report stops before Task 4.
