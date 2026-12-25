# Account key management

## New account creation

Authorized migration `0003_password_key_envelopes.sql` adds one password-envelope
row per account. The account ID is a primary key and cascading foreign key; the row
contains the self-versioned PVPK blob, explicit crypto/KDF profile metadata, and
creation/update timestamps. SQL constraints require the supported 82-byte PVPK v1
header and metadata. No historical migration was edited and there is no backfill.

Registration creates an account ID, independent random 32-byte DEK, and independent
random 32-byte recovery key. It derives the authentication verifier and PVPK wrapper
with separate random salts, wraps the same DEK with PVPK and existing PVRE, then
inserts the account, verifier, and both envelopes in one transaction. Failure rolls
back all database records. The recovery key is returned once in the existing
protected acknowledgement flow; no DEK or KEK is stored in SQLite or returned over
the API.

## Locked and unlocked state

Authentication alone leaves the vault locked. `/api/vault/status` checks session
validity, in-memory state, and envelope consistency. A valid password envelope and
recovery envelope report `locked` until explicitly unlocked. Unlock rate-limits and
acquires a bounded KDF permit, verifies the current login password, unwraps PVPK
using account-bound AAD, revalidates the current session and envelope, then retains
the DEK in a process-local `VaultKeyStore` keyed by the session-token digest.

The store:

- Uses zeroizing DEK buffers, validates account/session bindings, and caps its entry
  count.
- Applies a 15-minute idle timeout and a maximum absolute lifetime equal to the
  session's remaining absolute lifetime.
- Is pruned during authenticated requests and by a 30-second process-local reaper.
- Is never persisted. Application restart starts with every vault locked.
- Is cleared on explicit lock, logout, logout-all, login session rotation, password
  change, recovery reset, session expiration, and idle/absolute key expiry.

Unlock work captures a lifecycle generation before expensive KDF work and checks it
again under a read gate before inserting the key. Lock and session-revocation
operations take the exclusive gate and advance the generation, so an unlock already
underway cannot restore a key after those operations complete. Profile requests hold
the lifecycle read gate across session revalidation, key use, and the complete
key-dependent operation. Lock and revocation wait for any such operation already in
progress; once the exclusive operation completes, new profile work cannot use the
old key. The scoped key copy is zeroizing and drops with its request. The server
cannot recall plaintext already returned to the authorized browser.

## Password changes

`POST /api/password/change` requires an authenticated session and CSRF token. The
handler verifies the supplied current password, unwraps the existing PVPK DEK,
validates the new password, creates a new Argon2id PHC verifier and PVPK envelope
with fresh independent salts, and does not generate a new DEK. A transaction
conditionally updates both records against the previously observed hash and
envelope and deletes every account session. Conditional writes prevent concurrent
changes from overwriting a newer credential. Any database failure rolls back the
credential changes and session deletion. On success, all in-memory account keys are
invalidated and the client cookie is cleared; fresh authentication is required.

The recovery envelope and existing profile ciphertext are untouched. This is a
password rewrap, not a DEK rotation.

## Recovery-only legacy accounts

Existing accounts with a structurally valid PVRE but no PVPK row remain
recovery-only. They report `migration_required`; unlock and password change fail
closed. No new DEK is generated, no password envelope is fabricated, and PVRE is not
overwritten by login or ordinary unlock. An explicit recovery reset authenticates
the existing PVRE and inserts the missing PVPK around that exact DEK. The same
transaction replaces the verifier and revokes all sessions; the owner signs in
again. If PVRE is missing, unsupported or fails authentication, no migration occurs.
Inconsistent/malformed PVPK or PVRE records report an unavailable state and do not
populate the in-memory key store.

## Recovery-key lifetime

Reset leaves PVRE byte-identical. Rotation changes PVRE only, using a fresh random
recovery key after password/PVPK proof. It does not change the DEK, PVPK or profile
ciphertext. Rotation cannot revoke old copies of the recovery envelope. The server
cannot look up an issued plaintext key; repeat authorization and issue a different
one if delivery fails. See [Account recovery](ACCOUNT_RECOVERY.md) for the read,
conditional commit, key eviction and recovery/rotation race behavior.

## Migration scope and test boundary

Migration creation was explicitly authorized for this task. It was applied only by
tests to new temporary synthetic databases, including a fresh schema and a synthetic
pre-0003 schema with a recovery-only account. The test confirms the preexisting
synthetic PVRE bytes remain identical and no legacy account is backfilled. No
configured/live database, real account, existing backup, or protected profile was
opened or modified.
