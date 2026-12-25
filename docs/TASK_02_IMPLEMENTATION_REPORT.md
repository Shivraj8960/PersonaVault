# Task 2 Implementation Report

## Outcome

Task 2 authentication, registration, and session controls are implemented and
covered by synthetic-database tests. The implementation does **not** change a
migration, account schema, recovery-envelope format, or password-hash format.
Verification is **PARTIAL PASS**: Clippy and isolated browser testing pass, while
`cargo audit` reports two remaining advisories. A broader SQLx compatibility
upgrade was not attempted without explicit authorization.

## Authentication and registration

- Usernames retain the existing documented normalization rule: trim surrounding
  whitespace, ASCII-lowercase, then allow only 3–32 ASCII letters, digits,
  underscores, and hyphens. The database uniqueness constraint remains authoritative.
- New password-only registrations require 15–128 Unicode code points and at most
  1,024 UTF-8 bytes. Login accepts 1–1,024 bytes so existing short-password
  accounts remain usable. No composition rules or truncation are applied.
- Account and recovery-envelope inserts remain in one SQLite transaction. Duplicate
  normalized names return a safe conflict response; database internals are not
  exposed. The generated recovery key is only returned in a successful registration
  response, is not persisted/logged, and the UI requires explicit acknowledgment
  before leaving its one-time display.
- Password input is moved into zeroizing buffers as soon as it reaches the
  authentication handlers. The standalone hash utility now calls the same hashing
  implementation rather than maintaining a second implementation.

## Password hashing and login

- Hashes use Argon2id v1.3 with **19,456 KiB memory, time cost 2, parallelism 1,
  32-byte output, and a cryptographically random 16-byte salt**. Argon2's zeroize
  feature is enabled.
- PHC verification accepts Argon2id v16/v19 hashes within a 64 MiB, four-pass,
  four-lane, 16–64-byte-output ceiling. Malformed, unsupported, or excessive hashes
  fail safely. Existing current-format Argon2id hashes remain compatible.
- Successful authentication rehashes weaker accepted hashes and conditionally
  updates the account row, avoiding overwriting a concurrent credential change.
- Unknown users and malformed stored hashes perform dummy current-cost Argon2id
  work; unsuccessful legacy low-cost verifications receive additional dummy work.
  Public login failures use the same status and JSON body.
- Registration and login KDF jobs use `spawn_blocking`, protected by a two-job
  semaphore. Saturation fails promptly rather than queuing unbounded expensive work.
- An ignored synthetic timing test measured five current-profile hashes. The
  optimized release-test median was **14 ms**; the unoptimized test-profile median
  was **795 ms** on this host. Device, CPU load, and build-profile differences make
  these measurements environment-specific.

## Abuse prevention and session lifecycle

- Per-process fixed-window controls allow 30 login attempts per peer IP/minute and
  10 per normalized username/minute (successful authentication clears the username
  bucket); registration allows five per peer IP/hour. Bucket storage is capped at
  20,000 entries. `Retry-After` is returned for limits.
- The address is taken from Axum's TCP `ConnectInfo`; forwarded headers are not
  trusted. Limits are process-local and reset on restart.
- Sessions retain the existing 256-bit random token and SHA-256 digest-at-rest
  format. Cookies remain HttpOnly, SameSite=Strict, path `/`, host-only, and Secure
  when configured. Production still requires `PERSONAVAULT_COOKIE_SECURE=true`.
- Successful login issues a fresh token and atomically revokes the presented
  session, if any. Logout revokes the presented token and clears its cookie.
  Expired sessions are rejected and cleaned during issuance. Duplicate session
  cookie names are rejected.
- `/api/me` now passes through authentication middleware that validates the cookie
  and inserts a typed account principal. An owner-authorization middleware is
  available for future routes and requires a server-sourced resource-owner context.

## Frontend and tests

- Registration UI reflects the 15–128 code-point/1,024-byte policy; login remains
  compatible with longer existing credentials.
- Login password fields are cleared after attempts. Recovery keys remain visible
  until acknowledgment, navigation triggers a warning while pending, and the key
  is cleared from the page afterward. A successful registration response with a
  missing/malformed key produces an explicit warning, keeps the recovery panel
  open, blocks account-view switching, and warns before navigation. No browser
  storage is used for credentials.
- Backend integration tests use unique temporary synthetic SQLite databases and
  synthetic credentials only. They cover registration normalization/uniqueness,
  one-time recovery-key delivery, account/envelope and session-rotation rollback,
  generic failures, malformed hashes, throttling, legacy rehash, concurrent logins,
  cookie rotation, expiry, and logout.
- The headless-Chrome smoke test serves static assets and mocked synthetic auth
  endpoints from an isolated local server and uses a unique temporary browser
  profile. It does not start the Rust service or touch a configured database.

## Dependency advisory results

`cargo audit` is installed user-locally at version 0.23.0 and successfully scans
the advisory database. Narrow fixes removed the unused `tower-cookies` dependency
and updated patched lockfile versions of `serde_json`, `rustls-webpki`, `url`,
`webpki-roots`, `serde`, `serde_core`, `serde_derive`, and `pin-project-lite`.
No broad dependency upgrade was performed.

The latest scan still reports:

| Advisory | Locked crate | Assessment |
| --- | --- | --- |
| `RUSTSEC-2026-0459` | `libsqlite3-sys 0.30.1` | **Enabled runtime dependency** through SQLx SQLite. The advisory's patched version is `>=0.39.0`; moving there requires a SQLx compatibility/version change and was not done without authorization. |
| `RUSTSEC-2023-0071` | `rsa 0.9.10` | Present in the lockfile through SQLx's optional MySQL dependency graph; `cargo tree --target all -i rsa` reported no active graph path for this SQLite-only build. Task 4 verified the attribution against `Cargo.lock`; `cargo audit` scans the full lockfile and still reports it. |

The audit command exits non-zero with **2 vulnerabilities found**. This is not
reported as a clean advisory scan and must be resolved/reassessed before production
use. No `cargo audit --ignore` suppression was used.

## Tooling and exact verification

- Rust compiler/Cargo: **1.99.1**, distro-built; `rustup` is absent.
- Clippy was obtained from the configured signed Parrot repository as
  `rust-clippy 1.99.1+dfsg1-1~bpo13+1`, unpacked under `/tmp/opencode`, and run
  without installing a system package or replacing the toolchain.
- `cargo-audit 0.23.0` was built into `/home/shiva/.local/bin`. Its first advisory
  database update needed command-scoped Git author/committer overrides due an
  invalid environment Git identity; no global Git configuration was changed.
- Browser: Google Chrome **159.0.8154.58**, headless; Node.js **24.22.2**.

Commands run after implementation:

```text
cd server
cargo fmt --all
cargo fmt --all -- --check
cargo check --all-targets
cargo test --all-targets
PATH=/tmp/opencode/personavault-tools/clippy-root/usr/bin:$PATH cargo clippy --all-targets -- -D warnings
GIT_AUTHOR_NAME=PERSONA-Audit GIT_COMMITTER_NAME=PERSONA-Audit GIT_AUTHOR_EMAIL=security-audit@localhost GIT_COMMITTER_EMAIL=security-audit@localhost PATH=/home/shiva/.local/bin:$PATH cargo audit
cargo test --lib security::password::tests::benchmark_current_argon2id_parameters -- --ignored --nocapture
cargo test --release --lib security::password::tests::benchmark_current_argon2id_parameters -- --ignored --nocapture

cd repository-root
node --check frontend/config.js
node --check frontend/api.js
node --check frontend/app.js
node --check frontend/tests/browser-smoke.mjs
node --test frontend/tests/*.test.cjs
node frontend/tests/browser-smoke.mjs
git diff --check
```

The Task 1 pre-change baseline was independently reconfirmed: **37 Rust tests
passed, 0 failed**. Final Task 2 verification after the targeted lockfile updates:

- `cargo fmt --all -- --check`: **PASS**.
- `cargo check --all-targets`: **PASS**.
- `cargo test --all-targets`: **51 passed, 0 failed, 1 ignored**. All three binary
  harnesses contained zero tests.
- `cargo clippy --all-targets -- -D warnings`: **PASS**, no warnings.
- Frontend syntax checks: **PASS** for all three application JS files and the
  browser smoke-test module.
- Node API-client tests: **4 passed, 0 failed, 0 skipped**.
- Headless Chrome smoke test: **PASS** for registration, recovery-key safeguards,
  login, and logout.
- `git diff --check`: **PASS**.
- `cargo audit`: advisory database loaded and scan completed, but **FAIL** with two
  outstanding advisories as listed above. It is not counted as a clean scan.

These results apply to the current worktree; rerun them if further changes are made.

## Scope limits and protected data

- No migration, schema, password-hash format, or recovery-envelope format changed.
- No live database, backup, `.env`, credential, profile, or recovery-key content was
  inspected or modified. No real account was created and no service was restarted
  for verification.
- Remaining controls include distributed/shared rate limiting, a synchronizer CSRF
  token, TLS termination/deployment hardening, full recovery, password-wrapped data
  keys, profile APIs, and encrypted backups. These remain separate roadmap work.
- Task 3–10 are not declared complete.
