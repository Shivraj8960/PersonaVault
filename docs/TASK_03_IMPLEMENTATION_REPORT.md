# Task 3 Implementation Report

## Status

**Task 3 implementation is complete within its scope.** Task 3.1 added the authorized
additive migration, transactional registration/key persistence, authenticated vault
APIs, session-bound zeroizing key lifecycle, password change/rewrapping, frontend
screens, and real-backend browser coverage. Full legacy recovery and profile CRUD
remain explicitly out of scope. The separate completion report records exact
verification and release blockers.

## Threat model and boundaries

- The intended at-rest protection is against an attacker who obtains the SQLite
  database but not the user's password or recovery key. Password-derived wrapping
  slows offline guessing but cannot make weak passwords safe.
- The server performs password verification and key unwrap server-side. A compromised server process,
  same-user host compromise, memory dump, malicious browser extension, or XSS can
  access plaintext during an unlocked operation. This is not end-to-end encryption.
- A database-only attacker can read account metadata, password verifier hashes,
  encrypted recovery envelopes, password envelopes, and future
  profile ciphertext. The existing recovery key and password must remain separate
  secrets.
- Session tokens are bearer credentials. HttpOnly/SameSite cookies, CSRF validation,
  absolute/idle expiry, and server-side revocation reduce exposure but do not protect
  an already-compromised browser or server.
- Key material is zeroized where practical. Rust, the operating system, crypto
  backends, and browser memory do not provide a guarantee that every copy is erased.

## Cryptographic formats

### Existing recovery envelope — preserved

The existing `PVRE` v1 format is unchanged:

```text
4 bytes "PVRE" | 1 byte version=1 | 12-byte nonce | 48-byte ciphertext+tag
```

It wraps a random 32-byte DEK under a separate random 32-byte recovery key using
ChaCha20-Poly1305. AAD is the existing
`PERSONA-Vault:recovery-envelope:v1:<account-id>` domain. The recovery key remains
delivered once at registration; it is not stored or logged. Unwrapped DEKs now use a
zeroizing return buffer.

### Password envelope — PVPK v1, persisted for new accounts

The `PVPK` v1 primitive in `security/key_envelope.rs` uses this fixed-size format:

```text
4 bytes "PVPK" | 1 byte envelope version=1 | 1 byte KDF profile=1
| 16-byte random salt | 12-byte nonce | 48-byte ChaCha20-Poly1305 ciphertext+tag
```

The KDF profile ID 1 means Argon2id v1.3, 19,456 KiB memory, two passes, one lane,
and 32-byte output. The derived wrapping key is domain-separated from the login PHC
hash and is held in a zeroizing buffer. AAD uses the
`PERSONA-Vault:password-data-key-envelope` domain and authenticates the envelope
version, KDF profile, and length-prefixed account ID. Passwords are bounded to
1–1,024 UTF-8 bytes before KDF work. The envelope parser rejects unknown versions,
unknown KDF profiles, wrong lengths, wrong passwords, wrong account IDs, and
tampering.

The fixed KDF profile is parsed before use and cannot be changed by stored input.
Any future parameter change needs a new profile ID and bounded compatibility review.
Password changes rewrap the same DEK under the new password; this is distinct from
DEK rotation.

### Profile encryption primitive

`security/profile_encryption.rs` stores a `crypto_version` integer, 12-byte nonce,
and ciphertext-plus-tag. Version 1 uses ChaCha20-Poly1305 and AAD consisting of a
domain/version plus length-prefixed owner and profile identifiers. The maximum
plaintext is 1 MiB. Decrypted output is zeroizing. The primitive is not yet connected
to profile CRUD, and the application must not store profile plaintext.

## Key lifecycle design

1. New registration generates one random 32-byte DEK and one independent
   random 32-byte recovery key, creates both PVRE and PVPK wrappers, and inserts the
   account and both wrappers in one transaction. The DEK, recovery key, and password
   buffers use zeroizing buffers; only the recovery key is returned once.
2. Authentication establishes an identity session only. Vault unlock separately
   verifies the current password, performs bounded Argon2 work, unwraps PVPK, and
   stores the DEK only in the session-digest-bound in-memory `VaultKeyStore`. No
   plaintext key is returned or persisted.
3. A missing PVPK row with a valid PVRE envelope is an explicit recovery-only
   `migration_required` state. Login and unlock never generate a replacement DEK or
   rewrite PVRE. The recovery flow remains for Task 4.
4. Password change transactionally verifies the current password, unwraps and
   rewraps the same DEK, replaces the password verifier, and revokes all sessions.
   A true DEK rotation would require re-encrypting dependent data and is not part of
   this task.

The password-change route clears this and every other session and invalidates all
corresponding process-local keys. The browser requires fresh sign-in after success.

## Additive migration — authorized and synthetically verified

The approved migration is `server/migrations/0003_password_key_envelopes.sql`. It
does not modify historical migrations or the `accounts`, `recovery_envelopes`, or
`profiles` tables. It defines:

```sql
account_id TEXT PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE
wrapped_key BLOB with exact PVPK v1 magic/version/profile/length checks
crypto_version INTEGER CHECK (crypto_version = 1)
kdf_profile INTEGER CHECK (kdf_profile = 1)
created_at TEXT and updated_at TEXT
```

The table primary key guarantees at most one wrapped DEK per account. No backfill is
performed. Migration testing used a fresh synthetic database and a synthetic
pre-0003 schema/account; the test confirmed a legacy PVRE envelope is byte-identical
after applying 0003 and that no password envelope is added to the old account.
Malformed envelopes, duplicate ownership, and missing-account references are rejected.

## Session-security recheck

- Added signed, session-bound double-submit CSRF protection for every mutating API
  request. Login and registration use a separate anonymous scope to resist login
  CSRF. The response token is held in JavaScript memory; its cookie is HttpOnly,
  SameSite=Strict, host-only, and Secure when configured. HMAC key material is
  process-local and changes on restart.
- Added authenticated `POST /api/logout-all`; it revokes all account sessions and
  clears the current cookie.
- Added a configurable sliding idle deadline (default 30 minutes) and retained the
  configured absolute bound (default 24 hours). `sessions.created_at` supplies the
  absolute bound; `sessions.expires_at` is the sliding idle deadline. No schema
  change was needed. Existing sessions created before this behavior do not contain
  last-activity history; require reauthentication at rollout for strict idle policy.
- Per-session revocation and expiry checks remain in place. API responses already
  received `Cache-Control: no-store`; that behavior is retained.
- Password change conditionally updates the verifier and PVPK envelope and revokes
  every account session in one transaction. The lifecycle gate invalidates in-memory
  DEKs after commit; the browser must authenticate again.

## Verification

Current changes were checked with synthetic SQLite databases and synthetic
passwords/keys. Verification results:

- Rust tests, Node tests, formatting/check, Clippy, and both browser suites were
  verified. After the last small session-expiry/PVRE-structure edits, the affected
  Rust regressions were rerun; exact totals and results are recorded in
  `TASK_03_1_COMPLETION_REPORT.md`.
- `cargo audit` reports two unresolved advisories: active
  `RUSTSEC-2026-0459` for `libsqlite3-sys 0.30.1` on the SQLite runtime graph, and
  `RUSTSEC-2023-0071` for `rsa 0.9.10` in SQLx's optional MySQL lockfile graph.
  No broad SQLx upgrade or advisory suppression was performed.
- `git diff --check` is included in final verification.
- No live database, backup, `.env`, credential, profile, or configured service was
  opened or modified. Browser and backend tests use only synthetic accounts and
  synthetic recovery keys.
