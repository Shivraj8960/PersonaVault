# Account recovery

**Forgotten password:** choose **Forgot password?**, enter the username and the
recovery key saved for that account, then enter and confirm a new password. A
successful reset keeps the original vault data key (DEK) and signs out every
session for that account. Sign in with the new password, then unlock the vault.
The recovery key remains valid. If someone may have copied it, rotate it after
sign-in.

**Lost recovery key, password still known:** sign in and use **Account security →
Rotate recovery key**. Enter the current password and confirm replacement. Save
the new key separately from the password, then acknowledge its one-time display.
The old key stops working against the current database. Rotation does not change
the password, sign the user out, or rotate the DEK.

**Legacy account:** a `migration_required` dashboard offers **Recover this
account**. This signs out the current session and opens the recovery form. The
same reset is available without signing in. The saved recovery key is required:
an old login password alone cannot unlock a DEK that was never password-wrapped.
There is no automatic backfill. Losing the only usable credential for the DEK
means losing access to the encrypted data.

## API contract

All routes are same-origin, return `Cache-Control: no-store`, and reject query
parameters. Send credentials only in the JSON body. Neither success nor failure
returns a DEK, KEK, verifier, or stored envelope.

| Route | Authorization and input | Success |
| --- | --- | --- |
| `POST /api/recovery/reset-password` | Anonymous signed CSRF; `username`, `recovery_key`, `new_password` | `200` JSON with `message` only. No session issued or vault unlocked. |
| `POST /api/recovery/rotate-key` | Live session, session-bound CSRF; `current_password` | `200` JSON with the newly issued `recovery_key`, once, after commit. |
| `GET /api/recovery/status` | Authenticated session | `envelope_available`, `crypto_version` (1 or null), `migration_required`, `rotation_available`. Structural metadata only. |

Both mutations require one matching `Origin` and `Host`. The external scheme is
HTTPS with secure cookies and HTTP otherwise. Cross-site Fetch Metadata, unknown
JSON fields, and unsupported body types are rejected. Recovery bodies are capped
at the smaller of 8 KiB and the configured request limit. Use `/api/csrf?scope=anonymous`
for reset (even with a session cookie present) and `/api/csrf` for rotation; supply
the signed token in `X-CSRF-Token` with its matching HttpOnly cookie.

Usernames follow login normalization. Recovery keys must be **exactly 64 ASCII
hex digits** encoding 32 bytes: upper/lower case accepted; no trimming, separators,
prefix, padding, or alternative encodings. `hex::decode_to_slice` writes directly
to a zeroizing fixed-size buffer. New passwords follow the registration policy.

Wrong keys, missing usernames, missing/unsupported envelopes, failed tag checks,
and stale recovery proofs have the same unauthorized response. Missing records
use a dummy fixed-size AEAD input; no dummy result can authorize a write. A
malformed request or invalid new password is rejected independently of whether an
account exists. This is not a guarantee of identical wall-clock timing.

## What changes in storage

1. A single indexed lookup observes the verifier, PVRE and optional PVPK for the
   canonical username. The server checks envelope type, size, metadata, and headers.
2. Reset authenticates the PVRE ciphertext with the submitted key and existing
   account-ID AAD. Only successful decryption yielding the original 32-byte DEK
   permits the expensive work. A blocking worker hashes the new password and
   wraps that DEK as PVPK v1 using independent random salts and a fresh nonce.
3. In one SQLite transaction, the account update must match the observed verifier
   **and** the exact observed PVRE/version. PVPK replacement must match the old
   bytes/version/profile, or insertion must find the row still absent for a legacy
   account. Deleting every session for that account is part of the same commit.
   A mismatch or write failure rolls back. Reset never writes PVRE or profiles.
4. The process holds the exclusive vault lifecycle gate across commit, epoch
   advance, and account key eviction. The commit/eviction task finishes even if
   the HTTP request is cancelled. Existing unlocks check the epoch and session;
   logins can issue a session only while their verified password hash is current.

Two resets prepared from the same records cannot both commit. A *later* authorized
reset can succeed: recovery keys are reusable until rotated. Password changes
compare the same verifier and PVPK. Rotation verifies the current password and
authenticates PVPK, then wraps its DEK under a new random 32-byte recovery key.
One conditional SQLite statement replaces PVRE only if the verifier, PVPK,
old PVRE and unexpired session still match. An unlocked session alone is
insufficient. No previous plaintext key is stored or retrievable. No schema,
envelope format or historical migration change is required.

## Attempt limits and deployment

Fixed 60-second windows admit **6 attempts per canonical username per operation**,
**20 per TCP peer** and **80 process-wide** across reset and rotation. Unknown
usernames use the same rules as known ones. Denials do not extend the window or
consume the remaining global budget. The shared limiter caps storage at 20,000
buckets and prunes expired entries. It ignores forwarding headers and resets on
process restart. A rate denial returns `429`, `Retry-After: 60`; a full shared
two-job KDF semaphore returns `429`, `Retry-After: 1`, without queuing a job.
There is no durable account lockout. Sustained traffic can still delay service.

Use reviewed HTTPS termination with secure cookies and a preserved public Host.
Keep credentials and bodies out of proxy, tracing, crash-reporting and analytics
logs. Multi-process deployment needs a separate review of shared limiting, CSRF,
session revocation and process-local key invalidation.

## Delivery, copies, and loss

HTTP delivery and acknowledgment cannot be atomic with the database commit. A lost
rotation response may mean the old key is already invalid. Keep the password; sign
in if needed, re-enter it, and explicitly rotate again. This creates a different
key; the service cannot resend the undelivered one. If a reset response is lost,
try signing in with the proposed new password; the recovery key was not changed.
The page warns on leaving during delivery, requires acknowledgment, supports
user-initiated copy, and clears its display. Clipboard contents, password managers,
screenshots and browser/OS memory are outside the app's erasure guarantees.

Anyone holding the current recovery key and username can reset the password.
There is no email, administrator or session-only override. Rotation cannot revoke
an envelope copied into a historical backup or recall an already disclosed DEK.
If both unlocking credentials are lost, the server cannot regenerate the original
key. The trusted server processes passwords, recovery keys and DEKs in memory:
this is neither end-to-end encryption nor zero-knowledge storage.
