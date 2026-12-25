# Task 8 implementation report

## Outcome

Task 8 is implemented in source. Portable profile backups and administrative
database disaster recovery are separate encrypted workflows. No HTTP admin
backup/restore API, migration, or Task 8 dependency was added.

### Portable profile files

- Added authenticated `/api/backups/export`, `/api/backups/inspect`, and
  `/api/backups/import` endpoints. Export requires a fresh account-password
  check, an unlocked authenticated session, CSRF protection, and owner-scoped
  profile selection.
- Added version-1 `.pvbackup` containers: `PVBACKUP` magic, a fixed 50-byte
  authenticated header, fresh 16-byte salt and 12-byte nonce, Argon2id v1.3
  (64 MiB, three passes, one lane), and ChaCha20-Poly1305.
- Enforced an 8 MiB plaintext / 8 MiB+66-byte encrypted-file bound, 1,000
  profiles, profile validation, normalized JPEG/photo limits, strict
  schema/length/version checks, one backup KDF and operation slot, and separate
  process-local export/import throttles.
- Import validates the complete file before writes. It creates fresh destination
  profile IDs and revisions, encrypts each profile under the destination DEK, and
  inserts the batch atomically. It only adds records; exact duplicates can be
  skipped, and no profile is updated or deleted.
- Added the unlocked-vault UI for export, inspect/preview, duplicate handling, and
  import. It clears credential fields and preview state when the vault locks.
  Received shares and all sharing metadata are excluded from portable files.

### Administrative database recovery

- Replaced the plaintext default-path backup program with explicit
  `backup create` and `backup restore` commands. Every operation requires caller
  supplied paths and a private passphrase file; there is no default database
  path.
- Admin files use separate `PVDBACK1` magic and schema, the same independently
  salted Argon2id/ChaCha20-Poly1305 container primitives, and a 256 MiB
  source-plus-WAL limit.
- Create opens SQLite read-only, uses `VACUUM INTO` for a consistent snapshot,
  and verifies integrity and foreign keys. Restore authenticates into a private
  temporary workspace, verifies the restored SQLite file, and publishes only to
  a new path without clobbering. The tool does not change the configured DB path,
  start/stop a service, or run migrations.

Implementation and operator guidance: [Backup and recovery](BACKUP_RECOVERY.md).

## Verification

| Check | Result |
| --- | --- |
| `cargo fmt --all -- --check` | Passed |
| `cargo check --all-targets` | Passed |
| `cargo test --all-targets` | **150 passed, 0 failed, 2 ignored** |
| `node --test frontend/tests/*.test.cjs` | **12 passed, 0 failed** |
| `node frontend/tests/browser-smoke.mjs` | Passed, including export validation/download, preview/import, safe text rendering, and lock cleanup |
| `node frontend/tests/backend-browser-integration.mjs` | Passed against an isolated synthetic SQLite database and browser profile |
| `git diff --check` | Passed |

The two ignored Rust tests are intentionally manual timing benchmarks, not
unexecuted correctness regressions:

- `security::password::tests::benchmark_current_argon2id_parameters` hashes five
  synthetic passwords to report Argon2id timing.
- `security::admin_database_backup::tests::synthetic_database_backup_restore_benchmark`
  measures encrypted backup/restore using a temporary synthetic SQLite database.

They are excluded from the default test run to avoid treating host-dependent
timings as pass/fail criteria. Their explicit commands are in
[`DEVELOPMENT.md`](DEVELOPMENT.md).

The Rust tests include container tampering/truncation/version/size rejection,
wrong passphrases, owner isolation, re-encryption, photograph handling, duplicate
skipping, request limits, atomic rollback after a late insert failure, admin
no-clobber restore, and committed SQLite WAL snapshot coverage.

### Synthetic performance benchmark

Command:

```sh
cd server
cargo test --lib \
  security::admin_database_backup::tests::synthetic_database_backup_restore_benchmark \
  -- --ignored --nocapture
```

One local run with 2,048 synthetic SQLite rows reported:

- Source database: **9,445,376 bytes**
- Encrypted artifact: **9,445,442 bytes** (66-byte container overhead)
- Encrypted create: **3.682 s**
- Authenticated restore: **3.697 s**

These figures are a single-run smoke benchmark, not a throughput guarantee.

## Remaining verification blockers

- `cargo audit` remains nonzero for `RUSTSEC-2026-0459`
  (`libsqlite3-sys 0.30.1`) and `RUSTSEC-2023-0071` (`rsa 0.9.10`). No broad
  dependency upgrade or advisory suppression was made.
- `cargo clippy --all-targets -- -D warnings` could not run because this
  environment reports `no such command: clippy`. No system toolchain was changed.

## Scope and data handling

All new tests and the benchmark use temporary synthetic accounts, profiles, and
SQLite databases. The configured database, existing backup directories, protected
files, and live services were not opened or changed. Migrations `0001`–`0005`
were preserved. No configured/live service was restarted or deployed; isolated
test servers were started and stopped by the tests. No branch was changed, and
no changes were staged or committed. Pre-existing worktree changes were preserved.
