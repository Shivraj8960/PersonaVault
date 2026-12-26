# Task 9 implementation report

## Outcome

**PARTIAL PASS.** The security review and synthetic regression checks completed
for the current source scope. No confirmed runtime application defect was found.
A deterministic generated-input test was added for malformed image data; it
checks that normalization does not panic and that successful output remains
within the normalized byte and dimension caps.

Release verification remains blocked by two RustSec findings and unavailable
Clippy. SQLx and the lockfile were intentionally left unchanged, and no
migrations were changed or added.

## Review and changes

Reviewed:

- Authentication, sessions, vault-key lifecycle, recovery and owner
  authorization.
- CSRF, Origin/Host and fetch-metadata policy, request/body/content-type limits,
  and API response headers/caching.
- Owner-scoped profile and sharing routes, encrypted snapshot validation, photo
  decoding/normalization limits, and portable/admin backup handling.
- SQL parameterization, error responses, and logs for passwords, tokens,
  recovery keys, request bodies, and profile values.
- SQLx/RustSec reachability and the minimum upstream-supported dependency
  remediation.

The added test
`security::profile_photo::tests::deterministic_malformed_image_inputs_never_panic_or_exceed_output_bounds`
uses 256 deterministic synthetic byte inputs with JPEG, PNG, and WebP-like
signatures. No user image or file was read.

No production-code, cryptographic-format, or migration change was made. The
root-route test failure seen when reusing the old `server/target` was traced to
stale compiled artifacts embedding
`/tmp/opencode/personavault-staged-check-6jraysfr/server` as
`CARGO_MANIFEST_DIR`; that staging directory no longer existed. With a fresh
target directory, the root-route test and full Rust suite passed. This was a
build-artifact issue, not an application defect.

## Dependency findings and proposal

`cargo audit` reports:

- `RUSTSEC-2026-0459` / CVE-2026-119375 (medium, 6.8): active
  `libsqlite3-sys 0.30.1` through SQLx 0.8.6 / `sqlx-sqlite 0.8.6`. The SQLite
  crate requires `^0.30.1`, which excludes the
  patched `>=0.39.0` range. The advisory describes a local crafted-database and
  mismatched-WAL condition; it is not a direct remote HTTP exploit.
- `RUSTSEC-2023-0071` / CVE-2023-49092 (medium, 5.9): `rsa 0.9.10` in SQLx's
  optional MySQL lockfile graph. It is not in the selected default SQLite graph,
  but the full-lockfile audit
  still reports it. `cargo tree --locked -i rsa@0.9.10` found no default-graph
  path; enabling `sqlx/mysql` showed the optional path.

Task 9 proposed (but did not apply) moving SQLx to **0.9.1**, selecting
`runtime-tokio`, `tls-rustls-ring`, `sqlite-bundled`,
`sqlite-unlock-notify`, `macros`, and `migrate`, and update the lockfile to
`libsqlite3-sys 0.39.0`. SQLx 0.9.1 permits
`libsqlite3-sys >=0.30.1, <0.41.0`. Task 10.1 later applied this upgrade after
explicit authorization. The isolated lock update removed `rsa 0.9.10` from
the SQLite-only dependency graph; optional `mysql-rsa` compatibility is
discussed in the Task 10 report.

Compatibility is not assumed: SQLx 0.9 is a breaking 0.x release, removes the
old `runtime-tokio-rustls` feature, changes query-string safety requirements,
and has significant `Migrate` trait changes. The later isolated Task 10 trial
also found generated SQL in `server/src/repositories/shares.rs`; those strings
are assembled from internal SQL fragments and static query text, while
user-provided values remain bind parameters. The synthetic trigger in
`server/src/app/tests/backups.rs` also requires a wrapper or a static rewrite.
For its owned `String`, the working wrapper is
`sqlx::AssertSqlSafe(trigger)` (or `sqlx::AssertSqlSafe(trigger.as_str())`);
`sqlx::AssertSqlSafe(&trigger)` is not supported.

The SQLx 0.9.1 migration and regression results, exact lockfile behavior, and
corrected wrapper guidance are recorded in `TASK_10_IMPLEMENTATION_REPORT.md`.
The existing `sqlx::migrate!().run(&pool)` call compiled and synthetic
migrations passed in the isolated trial and after the authorized main-project
upgrade. SQLx 0.9.1
requires Rust 1.94; the current Rust 1.99.1 meets that MSRV, though older
downstream toolchains may not. The applied manifest entry is recorded in
`SECURITY.md`.

No advisory was suppressed, no incompatible dependency change was made in
Task 9, and migrations `0001`–`0005` remain untouched.

## Verification

| Check | Result |
| --- | --- |
| `cargo fmt --all -- --check` | **PASS** |
| `CARGO_TARGET_DIR=/tmp/opencode/personavault-task9-target cargo check --all-targets` | **PASS** |
| `CARGO_TARGET_DIR=/tmp/opencode/personavault-task9-target cargo test --all-targets` | **PASS** — 151 passed, 0 failed, 2 intentional timing benchmarks ignored |
| `CARGO_TARGET_DIR=/tmp/opencode/personavault-task9-target cargo test --lib app::tests::static_frontend_is_served_from_the_application_router -- --exact` | **PASS** — 1 passed, 0 failed |
| Deterministic malformed-image regression | **PASS** — 1 passed |
| Node syntax checks for six frontend files and four test scripts | **PASS** |
| `node --test frontend/tests/*.test.cjs` | **PASS** — 12 passed, 0 failed |
| `node frontend/tests/browser-smoke.mjs` | **PASS** — mocked Chrome flows |
| `CARGO_TARGET_DIR=/tmp/opencode/personavault-task9-target node frontend/tests/backend-browser-integration.mjs` | **PASS** — isolated real backend and synthetic SQLite database |
| `node frontend/tests/private-search-benchmark.mjs` | **PASS** — 3 synthetic trials each at 100, 500, and 1,000 profiles |
| `cargo audit` | **FAIL** — 2 advisories listed above |
| `cargo clippy --all-targets -- -D warnings` | **UNAVAILABLE** — Cargo reports `no such command: clippy`; no toolchain or system package was installed |
| `git diff --check` | **PASS** |

The ignored Rust tests are the documented synthetic Argon2id and administrative
backup timing benchmarks; neither is a skipped correctness regression.

## Data handling and task boundary

Rust/API, browser, and benchmark tests used synthetic accounts and temporary
databases/files. The real-backend browser test used an isolated temporary
database and browser profile. No configured database, backup, credential,
profile, photograph, recovery key, or existing service was accessed or
restarted. No files were staged or committed, and no deployment or Task 10 work
was started.
