# Development

## Local setup

Install a current Rust toolchain and Node.js for frontend checks. From the repository
root:

```sh
cd server
cargo run
```

The server binds to `127.0.0.1:8001` by default and uses `storage/persona.db`.
Environment variables override defaults; see [Configuration](CONFIGURATION.md).
The app does not implicitly read `.env` files.

## Verification

Backend commands run from `server/`:

```sh
cargo fmt --all
cargo fmt --all -- --check
cargo check --all-targets --locked
cargo test --all-targets --locked
cargo clippy --all-targets -- -D warnings
cargo audit
cargo build --release --locked
```

Frontend and diff checks run from the repository root:

```sh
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
node frontend/tests/private-search-benchmark.mjs
```

When validating a copied or relocated checkout, use a fresh Cargo target
directory, for example
`CARGO_TARGET_DIR=/tmp/opencode/personavault-task9-target`. Rust build artifacts
can embed the original `CARGO_MANIFEST_DIR` for migration and frontend paths;
reusing artifacts from a different staging path can cause false static-file
failures. Set the same variable when running the real-backend browser test so
its spawned `cargo run` uses the fresh build:

```sh
CARGO_TARGET_DIR=/tmp/opencode/personavault-task9-target cargo check --all-targets
CARGO_TARGET_DIR=/tmp/opencode/personavault-task9-target cargo test --all-targets
CARGO_TARGET_DIR=/tmp/opencode/personavault-task9-target node frontend/tests/backend-browser-integration.mjs
```

The default Rust test run reports two ignored tests. Both are intentional,
manual timing benchmarks using synthetic inputs; neither is a skipped correctness
regression:

- `security::password::tests::benchmark_current_argon2id_parameters` reports the
  median of five synthetic Argon2id hashes.
- `security::admin_database_backup::tests::synthetic_database_backup_restore_benchmark`
  measures encrypted backup/restore with a temporary synthetic SQLite database.

Run either benchmark explicitly when timing data is needed:

```sh
cd server
cargo test --lib security::password::tests::benchmark_current_argon2id_parameters -- --ignored --nocapture
cargo test --lib security::admin_database_backup::tests::synthetic_database_backup_restore_benchmark -- --ignored --nocapture
```

Task 8 backup verification uses temporary synthetic databases and files. The
standalone admin utility must always receive explicit `--source`, `--output`, and
`--passphrase-file` arguments; its CLI has no configured database default. The
optional backup benchmark is also documented in
[Backup and recovery](BACKUP_RECOVERY.md).

```sh
cd server
cargo test --lib security::admin_database_backup::tests::synthetic_database_backup_restore_benchmark -- --ignored --nocapture
```

From the repository root, finish with:

```sh
git diff --check
```

Foundation database tests create uniquely named synthetic database files beneath
the operating system temporary directory and remove them after each test. They do
not use `storage/persona.db`, `backups/`, or files in the repository's protected
data directories.

For a reproducible release candidate, use the checked-in `server/Cargo.lock` and
build the binary with `cargo build --release --locked` from `server/`. The runtime
currently serves `frontend/` using a path derived from compile-time
`CARGO_MANIFEST_DIR`; the binary is not fully relocatable. Build from the intended
installation tree and retain its `frontend/` directory at that same tree-relative
location. See [Production deployment](PRODUCTION_DEPLOYMENT.md) for a staged
layout, systemd/reverse-proxy examples, rollback, and the release checklist.
Release builds and deployment artifacts should be produced only after
`cargo audit` and `cargo clippy --all-targets -- -D warnings` pass. The current
checkout passes both checks following the Task 10.1 remediation; see the Task 10
report for results. A production rollout still requires the documented staging
and operational checks.

The browser smoke test runs the installed headless Chrome with a unique temporary
profile and an isolated local HTTP server whose account/vault/profile/sharing/
backup endpoints return synthetic fixtures. It covers profile CRUD, sharing,
portable-backup export validation, preview/import and lock cleanup, private-search
continuation, recovery-form safeguards, and reset throttling. It does not start the
Rust server or access a configured database. Set `CHROME_BIN` if Chrome is
installed elsewhere.

The backend browser integration starts the Rust server with a unique temporary
SQLite database and a headless Chrome profile. It exercises real CSRF rejection,
registration and one-time recovery-key display, locked/unlocked vault states,
incorrect unlock, profile/photo creation and update through the served UI, refresh
persistence, and a separately registered synthetic account's inability to list or
read the owner's profile. It also tests sharing preview, invitation creation,
recipient acceptance and snapshot read, owner revocation and subsequent read
denial. It tests explicit vault lock and profile-DOM
clearing, profile persistence across password change and recovery reset, deletion,
revocation of a second session, new-password login/unlock, logout and explicit
profile-DOM cleanup. The harness recovers an account in a separate Chrome context
while earlier sessions exist, rotates the key, checks rejection of its predecessor,
and verifies empty Web Storage, IndexedDB and Cache Storage. Using Node's
`node:sqlite`, the harness models a legacy account by removing **only the PVPK
fixture row** in the database it just created. It then completes legacy recovery
through the UI. It removes only the temporary database directory and browser
profile. It does not use the configured database or open/restart an existing
service.

The Rust API regressions in `server/src/app/tests/recovery.rs` check the original
DEK and already-stored synthetic ciphertext, deliberately fail temporary SQLite
writes to test rollback, and exercise competing writes prepared from the same
credential snapshot. `cargo test --all-targets` includes these with all prior tests.
Profile regressions additionally cover encrypted-at-rest markers, owner isolation,
locked and expired sessions, CSRF, pagination, validation, photo normalization and
metadata removal, tampering, compare-and-swap races, and rollback of failed writes.

Task 6 regressions cover owner/session-bound authenticated search cursors,
Unicode text matching, combined filters, scan continuation, encrypted-at-rest
markers, dashboard counts, and favorite compare-and-swap. Mocked and real-backend
Chrome checks exercise POST-only query transport, incomplete-scan continuation,
search cleanup on lock, dashboard rendering, and a 390-pixel mobile viewport.
The standalone benchmark uses a fresh synthetic database and measures three
search/dashboard trials each at 100, 500, and 1,000 profiles; it never points at
the configured database.

## Code organization

- `app.rs`: route composition and HTTP security middleware
- `config.rs`: validated environment configuration
- `db.rs`: SQLite setup, migrations, and filesystem permissions
- `error.rs`: typed JSON errors and JSON request extraction
- `health.rs`: health endpoint
- `repositories/`: parameterized SQL access
- `services/`: request/business validation
- `security/`: credential hashing, abuse controls, authentication/session and
  authorization middleware, encryption
- `state.rs`: shared application dependencies
- `frontend/`: static accessible UI and same-origin API client

Avoid adding frameworks or dependencies without a clear need. Keep historical SQL
migrations immutable once applied; use new forward migrations only when an
authorized schema change is required.

## Data handling

Never use the default database for tests or fixtures. Do not inspect or copy private
database records, backups, environment secrets, session cookies, or recovery keys.
Use synthetic identifiers and passwords only. Logs and assertion output must not
contain secret material.
