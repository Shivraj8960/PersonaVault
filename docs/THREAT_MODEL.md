# Threat model

## Protected assets

- Account password verifier and session-token digests.
- Password-wrapped and recovery-wrapped copies of the account DEK.
- Profile ciphertext, revision metadata, and photographs protected by the DEK.
- Live password, recovery key, DEK, and plaintext while an operation uses them.
- Session validity, CSRF state, and per-session vault lock state.

## Intended protection

The PVPK/PVRE envelopes are intended to protect a DEK at rest if an attacker obtains
the SQLite database but not the user's password or recovery key. Argon2id raises the
cost of offline password guessing but does not make weak passwords safe. The recovery
key is a separate random secret. SQLite file permissions and parameterized queries
reduce local exposure and injection risk but do not replace encryption.

## Trust assumptions and out-of-scope attackers

The service host, Rust process, operating system, TLS termination, and browser
origin are trusted. The current application submits passwords and recovery keys to
the server. Therefore, compromise of the server process/host, a memory dump, root
access, malicious same-origin JavaScript, XSS, a hostile browser extension, or a
compromised TLS endpoint can expose passwords, an unlocked DEK, and plaintext during
operations. The design is **not end-to-end encrypted**, **not zero-knowledge**, and
does not protect against an actively malicious server.

Offline guessing of a weak password, denial of service, traffic analysis, physical
memory attacks, swap/crash-dump leakage, and compromise of user-held recovery-key
storage are not eliminated. `Zeroizing` is best effort and cannot guarantee erasure
of compiler/runtime/backend copies.

## Controls

- Password verification and PVPK derivation use bounded Argon2id profiles, blocking
  workers, a two-job KDF semaphore, and process-local rate limits.
- ChaCha20-Poly1305 envelopes authenticate format version and account identity;
  profile crypto also authenticates length-prefixed owner/profile IDs and crypto
  version.
- Registration, password change and recovery reset are transactional. Recovery and
  rotation bind the write to the exact credential and envelope state used for authorization.
- Session tokens are random bearer credentials stored as digests; cookies are
  HttpOnly/SameSite, mutations require signed CSRF and same-origin checks, and
  sessions have idle and absolute expiration.
- Vault keys are session-bound, zeroizing, process-local, idle/absolute-limited, and
  cleared on lock/revocation/restart. Lifecycle fencing prevents an unlock already
  in progress from repopulating a key after a completed lock or revocation.
- API responses are no-store, errors are generic, and logs do not include passwords,
  tokens, recovery keys, DEKs, KEKs, request bodies, or profile contents.
- Profile routes require both the server-sourced owner identity and a live,
  owner/session-bound unlocked DEK. SQL reads and compare-and-swap writes include
  the owner ID; encrypted profile revisions and ciphertext/nonce/version matching
  reject stale writes.
- Profile values and normalized photographs are encrypted before persistence.
  Photo decoding is bounded and metadata is discarded by JPEG re-encoding; the
  normalized image is stored in the encrypted document rather than a public path.
- Private search sends sensitive terms in a no-store authenticated POST body,
  not a URL or application log. The server scans bounded owner-scoped batches
  using the session's unlocked DEK, with HMAC-bound continuation, aggregate
  scan/byte caps, and bounded concurrency. No plaintext index is persisted.
- Lock/revocation takes the exclusive vault lifecycle gate and waits for active
  profile operations holding the read gate. It cannot revoke plaintext already
  returned to the authorized browser. Exact field and API limits are in the
  [profile data model](PROFILE_DATA_MODEL.md) and
  [profile management guide](PROFILE_MANAGEMENT.md).

## Account recovery threats

| Situation | Protection and residual risk |
| --- | --- |
| Forgotten password, including a legacy account | A valid current recovery key authenticates PVRE and restores password unlock for the original DEK. Losing both credentials (or the sole legacy key) cannot be remedied by generating another DEK. |
| Stolen recovery key | The key is a bearer recovery credential. A holder who knows the username can reset, sign in, and take over. Reset with a new password alone does not invalidate the stolen key; authorized rotation invalidates it for the current envelope. |
| Incorrect key, modified envelope or cross-account substitution | AEAD authentication with the stored account ID and strict version/length checks precede all credential changes. No profile or PVRE is overwritten on reset. |
| Guessing, enumeration, workload exhaustion | Canonical-name, TCP-peer and process-wide fixed windows, an 8 KiB maximum body and bounded KDF slots limit work. Bad keys, absent accounts and unusable envelopes have generic failures. A dummy authentication attempt reduces obvious differences; timing uniformity and availability during sustained denial of service are not guaranteed. |
| Concurrent reset, password change, login or rotation | Conditional SQLite writes reject stale credentials/envelopes. Session issuance rechecks the verified hash. A reset does not consume its recovery key: a later, independently authorized reset is possible. |
| Stolen session or in-flight unlock | Session theft alone does not authorize rotation. Reset revokes all account sessions, changes the vault epoch and evicts process-local keys under the exclusive gate. It cannot recall plaintext already read. |
| Interrupted writes or rotation delivery | SQLite rolls back failed writes. The old key remains valid if rotation rolls back; on committed rotation with a lost response, fresh session/password authorization can issue a different key. HTTP acknowledgment is not part of the commit. |
| Database or backup theft | Account metadata and password verifiers remain visible. Wrappers require a usable password or independent high-entropy recovery key. A copied old envelope plus its old key still yields the same DEK, even after rotation. |
| Portable profile file theft | A `.pvbackup` copy exposes no profile fields without its passphrase. Argon2id and AEAD authentication protect the bounded file, but a weak passphrase can be guessed offline; storing the file and passphrase together defeats protection. |
| Malicious or malformed portable file | Fixed format/KDF identifiers, exact ciphertext lengths, authenticated headers, bounded JSON/profile/photo sizes, profile validation, one KDF slot, and one operation slot reject malformed input. Import prepares new destination-encrypted rows and commits the entire batch atomically; it never overwrites destination profiles. |
| Backup export authorization abuse | Export requires an authenticated session, an unlocked vault, CSRF protection, fresh account-password verification, owner-scoped row selection, process-local rate limits, and bounded KDF/operation slots. The server still handles profile plaintext in memory during export/import. |
| Administrative snapshot theft or unsafe restore | `.pvdbbackup` has a distinct magic and explicit offline CLI path. The CLI uses a private passphrase file, read-only SQLite snapshot, integrity/foreign-key checks, bounded file size, and no-clobber publication to a new restore path. It cannot switch the active database. |

## Residual risk and release limitations

- The server handles passwords, recovery keys, and unlocked DEKs in memory; no
  zero-knowledge or client-side cryptographic claim is made.
- Profile fields remain plaintext in server/browser memory while an authorized
  operation or unlocked UI uses them, including a private search query and
  matching summaries. Lock/sign-out clears the profile/search UI state, but
  cannot recall copies already read by a compromised browser or process.
- A multi-request continuation is not a transactionally frozen database
  snapshot. Concurrent profile changes can cause records to be observed at
  different times; users should restart scans after changes.
- Delete removes the active record only; WAL history, snapshots, and backups may
  retain older encrypted bytes. Existing rows were not inspected or transformed
  during Task 5, so no claim is made about unexamined historical row contents.
- Portable backup passphrases and unlocked profile fields exist in application
  memory while the operation runs. The admin CLI creates temporary plaintext
  snapshots in a mode-restricted directory; file deletion is not assured erasure.
  Portable backups omit sharing state. Administrative backups are whole-database
  artifacts and are not interchangeable with portable profile files.
- A legacy account without a usable PVRE and corresponding recovery key cannot
  migrate. There is no administrator override or email-based reset.
- The built-in HTTP server is not TLS. Production requires reviewed HTTPS termination
  and `PERSONAVAULT_COOKIE_SECURE=true`.
- Rate limits and vault-key state are process-local. Multi-worker operation needs
  shared/affinity behavior and a separately reviewed threat model.
- `RUSTSEC-2026-0459` affects the active SQLite dependency; `RUSTSEC-2023-0071`
  remains in the full optional dependency graph. Both leave `cargo audit` nonzero
  and are release blockers pending narrow remediation/reassessment.
