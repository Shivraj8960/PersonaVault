# Authentication and vault access

## Identity sessions

Registration accepts a canonical username and a password of 15–128 Unicode code
points (maximum 1,024 UTF-8 bytes). Login retains the broader 1–1,024-byte limit
for compatibility with accounts created by earlier releases. Passwords are not
normalized or truncated.

`security/password.rs` uses Argon2id v1.3 at 19,456 KiB, two passes, one lane, and a
32-byte output for password-verifier hashes. PHC input is validated against fixed
resource bounds before verification. Successful logins may upgrade an older accepted
PHC hash with a compare-and-update. Unknown accounts and malformed hashes receive
bounded dummy work. Registration, login, vault unlock, and password change run
blocking KDF work on Tokio's blocking pool behind a two-job semaphore.

Sessions use a random 256-bit bearer token. The HttpOnly, SameSite=Strict, host-only
cookie contains the token; SQLite stores only its SHA-256 digest. Sessions have a
configurable absolute lifetime and sliding idle deadline. Login rotates a presented
session; logout revokes one session; logout-all, password change and recovery
reset revoke all sessions for the account. Session issuance checks the verified
hash inside the same transaction as rotation and any opportunistic rehash.

## CSRF and request policy

All mutations require a signed double-submit CSRF token in both an HttpOnly cookie
and `X-CSRF-Token`. Login, registration and recovery reset use an anonymous binding; other mutations
are bound to the session-token digest. Tokens expire after one hour, and the
process-local HMAC signing key changes on application restart. Mutating requests
also enforce same-origin/Fetch Metadata checks. API responses, including errors,
receive `Cache-Control: no-store`.

## Account key and vault routes

Authentication establishes identity only; it does not unlock the vault.

| Route | Behavior |
| --- | --- |
| `GET /api/vault/status` | Reports `locked`, `unlocked`, `migration_required`, or `unavailable`. |
| `POST /api/vault/unlock` | Re-verifies the current password, unwraps the PVPK envelope, and stores the DEK in memory for this session. |
| `POST /api/vault/lock` | Removes the current session's in-memory DEK. |
| `POST /api/password/change` | Verifies the current password, rewraps the existing DEK, updates the verifier atomically, revokes all sessions, and clears the current cookie. |
| `POST /api/recovery/reset-password` | Authenticates the original DEK via PVRE, adds/replaces PVPK and revokes all account sessions. Returns no session. |
| `POST /api/recovery/rotate-key` | Requires a valid session and fresh password/PVPK proof; returns only the newly issued recovery key. |
| `GET /api/recovery/status` | Returns structural availability/version, legacy migration requirement, and rotation availability for the session's account. |

Vault unlock/password-change attempts are rate-limited to 10 per account and 30 per
peer IP per minute. These and login/registration limits are process-local; forwarded
proxy headers are not trusted. Multi-instance deployments need an independently
reviewed shared rate limiter and session/CSRF key strategy.

Unlock errors do not disclose whether a password envelope is corrupted. A wrong
password is rejected; a missing PVPK with a valid recovery envelope returns the
explicit `migration_required` state. Invalid or inconsistent PVPK/PVRE records fail
closed. No route returns a DEK or KEK.

## Frontend behavior

The vanilla-JavaScript UI displays a locked screen after login or reload, asks for the
password only when the user unlocks, and offers lock and password-change actions.
The client clears password fields after requests and never stores passwords,
recovery keys, or encryption keys in localStorage/sessionStorage. A browser-side idle
timer asks the server to lock after 14 minutes; the server independently locks keys
after 15 minutes of key inactivity, capped by the remaining session lifetime.
Authenticated status failures surface session expiry and return the user to sign-in.

Registration and rotation display the issued key once and require acknowledgment.
Recovery uses a separate form and returns to sign-in. See [Account recovery](ACCOUNT_RECOVERY.md)
for retry semantics, anonymous failures, and recovery-specific limits.

## Limitations

Password authentication and vault unlock are server-side. This is not zero-knowledge
authentication or end-to-end encryption. Losing both credentials can permanently
prevent decryption. Profile CRUD is implemented only for the authenticated owner
with that session's vault unlocked; see
[Profile management](PROFILE_MANAGEMENT.md) and the
[profile data model](PROFILE_DATA_MODEL.md). Sharing preview, creation,
refresh, and snapshot reads also require the acting session's unlocked vault;
invitation metadata and state transitions require authentication and CSRF but
not vault unlock. See [Profile sharing](PROFILE_SHARING.md).
Dashboard and private-search behavior is documented in
[Dashboard](DASHBOARD.md) and [Private search](PRIVATE_SEARCH.md).
