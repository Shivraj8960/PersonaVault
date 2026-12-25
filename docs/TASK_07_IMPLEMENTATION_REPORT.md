# Task 7 Implementation Report

## Status

**Implemented in source; not deployed or release-ready.** The sharing schema,
crypto, routes, UI, and tests are present. Both migrations were exercised only
against fresh synthetic databases. No configured or live database, service,
account, or protected data was accessed or modified.

Release verification remains blocked by two full-lockfile RustSec findings.
`cargo clippy` is unavailable in the installed toolchain. No advisory was
suppressed and no broad dependency upgrade was made.

Design and operating details:

- [Profile sharing](PROFILE_SHARING.md)
- [Sharing cryptography](SHARING_CRYPTOGRAPHY.md)
- [Access permissions](ACCESS_PERMISSIONS.md)

## Implementation

- Added `0004_profile_sharing.sql` with account-owned recipient public keys and
  DEK-wrapped private-key envelopes, read-only share grants, lifecycle
  constraints, owner/profile binding, and scoped indexes.
- Added the authorized `0005_share_disclosure_mask.sql`. The owner-approved
  field selection is stored so refresh cannot widen disclosure. Migration tests
  verify legacy `profile_shares` rows remain unchanged and new tables are empty.
- Left legacy sharing rows and semantics untouched. The new routes do not read
  or convert them.
- New registrations receive an X25519 recipient keypair. Existing accounts
  lazily initialize one after successful vault unlock; concurrent initializers
  converge on the persisted winner. The private key is wrapped by the existing
  account DEK and remains compatible with password changes and recovery.
- Implemented RFC 9180 Base-mode HPKE using X25519/HKDF-SHA256,
  HKDF-SHA256, and ChaCha20-Poly1305. Each share uses a separate random
  snapshot key, recipient-bound HPKE envelope, context-bound AEAD ciphertext,
  and revision. The server projects only owner-selected fields from its
  authenticated source profile; it does not accept client-supplied profile
  values.
- Implemented authenticated preview, invitation creation, separate incoming
  and outgoing lists, accept, decline, revoke, recipient removal, explicit
  refresh, expiry handling, and accepted-snapshot read routes. Snapshot
  processing requires the acting session's unlocked vault; metadata and
  invitation-state operations require authentication and CSRF.
- Added separate owner and recipient UI collections, preview confirmation,
  read-only snapshot display, lifecycle actions, and cleanup on lock/logout.

The legacy `profile_shares` schema is insufficient for this lifecycle because
it lacks invitation states, owner binding, snapshot revisions, expiration, and
revocation, and permits an `edit` permission. The new tables therefore remain
additive and separate.

## Verification

| Check | Result |
| --- | --- |
| `cargo fmt --all -- --check` | **Passed.** |
| `cargo check --all-targets` | **Passed.** |
| `cargo test --all-targets` | **Passed:** 138 passed, 0 failed, 1 ignored (manual timing benchmark). Includes synthetic API/lifecycle/security coverage and an RFC 9180 Appendix A.2.1 receiver vector. |
| Frontend `node --check` commands | **Passed** for the app, sharing module, and browser/API test scripts. |
| `node --test frontend/tests/*.test.cjs` | **Passed:** 11 passed, 0 failed. |
| `node frontend/tests/browser-smoke.mjs` | **Passed:** mocked Chrome sharing preview/invitation/revocation and sensitive-state cleanup, plus existing frontend flows. |
| `node frontend/tests/backend-browser-integration.mjs` | **Passed:** isolated Rust server, synthetic SQLite database and Chrome; sharing preview, invitation, recipient acceptance/read, revocation, plus existing integration coverage. |
| `cargo audit` | **Failed with 2 advisories:** `libsqlite3-sys 0.30.1` (`RUSTSEC-2026-0459`, CVE-2026-119375; fix `>=0.39.0`) and `rsa 0.9.10` (`RUSTSEC-2023-0071`, Marvin timing side-channel; fix `>=0.10.0`). The audit scans the full lockfile. |
| `cargo clippy --all-targets -- -D warnings` | **Unavailable:** Cargo reports `no such command: clippy`. |
| `git diff --check` | **Passed** for tracked changes; changed new docs were also checked for trailing blank lines. |

The `hpke` dependency is pinned to `0.15.3` with default features disabled and
only `alloc`, `getrandom`, `x25519`, and `chacha` enabled. A prior isolated
dependency-graph audit had no advisories; that does not change the current
full-project audit result above.

## Preservation and scope

Tests use synthetic data and fresh temporary databases. The real-backend browser
test starts and stops only its own temporary server and database. No Task 8–10
work, public links/directory, onward sharing, edit permission, deployment,
configured/live database migration, branch change, staging, or commit was
performed.
