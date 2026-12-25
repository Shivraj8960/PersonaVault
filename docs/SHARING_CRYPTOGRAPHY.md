# Profile-sharing cryptography

> **Status: implemented in source; not deployed.** The pinned HPKE dependency,
> envelope formats, and recipient-key lifecycle are present with additive
> migrations `0004` and `0005`. The migrations have only been exercised against
> fresh synthetic databases; no configured or live database was opened or
> migrated.

## Implemented construction

Use RFC 9180 HPKE Base mode with:

- KEM: DHKEM(X25519, HKDF-SHA256)
- KDF: HKDF-SHA256
- AEAD: ChaCha20-Poly1305

The Rust implementation is the `hpke` crate, pinned to version `0.15.3`.
Registry metadata reports MIT OR
Apache-2.0, minimum Rust 1.87, pure-Rust RFC 9180 support, and X25519/ChaCha
features. Its default features also enable ML-KEM and additional algorithms;
the intended dependency disables defaults and enables only
`alloc`, `getrandom`, `x25519`, and `chacha`. It requires newer compatible
transitive versions of `chacha20poly1305`, `rand_core`, HKDF/SHA-2, and
X25519/Curve25519 crates. Registry metadata is not a substitute for source
review or a full-project audit. The implementation includes an RFC 9180
Appendix A.2.1 Base-mode receiver test vector and project-specific binding,
tampering, and wrong-recipient tests.

HPKE is needed because the recipient must be able to receive a share while
offline or vault-locked, and the owner DEK must never be shared. Encrypting a
sharing key under the recipient's account DEK would require that DEK to be
available to the owner or would make invitations depend on recipient online
state. Hand-rolled X25519/HKDF/AEAD composition is not acceptable.

## Key lifecycle

- At registration, generate a fresh HPKE X25519 keypair. Store the public key
  in an account-owned `account_sharing_keys` row. Wrap the 32-byte private key
  with the account's existing random DEK using the existing
  ChaCha20-Poly1305 implementation, a fresh 96-bit nonce, and account/version
  AAD. The private-key plaintext is a zeroizing buffer.
- Existing accounts have no sharing-key row. After successful vault unlock,
  generate and conditionally insert a keypair/envelope under that account's
  same DEK. A concurrent initializer loses the insert race, drops/zeroizes its
  private key, and reloads the persisted winner.
- The private key is unwrapped only for an authenticated recipient session
  whose vault is unlocked. It is never returned to the browser or persisted in
  plaintext. Server-side processing remains trusted and can see it in memory.
- Password changes and account recovery preserve the same account DEK; the
  private-key envelope therefore remains decryptable after a fresh unlock.
  Recovery-key rotation also preserves the DEK. Session revocation/lock removes
  in-memory DEKs and blocks new reads.
- A database-only attacker sees public keys and wrapped private keys but not
  the account DEK, plaintext private keys, sharing keys, or snapshot plaintext.
  This is at-rest protection, not protection from a compromised server.

## Envelope formats

All integers are unsigned big-endian unless stated. All identifiers are
canonical lowercase UUID strings in AAD. Parsers enforce exact lengths,
versions, maximum ciphertext size, and UUID validity before cryptographic work.

### Recipient private-key envelope `PVAK v1`

```text
4 bytes  ASCII "PVAK"
1 byte   version = 1
12 bytes fresh ChaCha20-Poly1305 nonce
48 bytes ciphertext + tag for the 32-byte X25519 private key
```

Total length is 65 bytes. AAD is the domain
`PERSONA-Vault:account-sharing-private-key\0`, one-byte version, a four-byte
big-endian account-ID byte length, and the account-ID UTF-8 bytes. The envelope
is stored only in the account-owned `account_sharing_keys` table.

### HPKE-wrapped sharing-key envelope `PVHW v1`

```text
4 bytes  ASCII "PVHW"
1 byte   version = 1; selects the fixed RFC 9180 suite above
32 bytes HPKE encapsulated key (enc)
48 bytes HPKE ciphertext + tag for the random 32-byte sharing key
```

Total length is 85 bytes for the fixed X25519/ChaCha suite. HPKE `info` and
operation AAD both bind the domain, envelope version, share ID, source owner
ID, intended recipient ID, source profile ID, and snapshot revision using
length-prefixed UUID bytes. The recipient keypair is account-bound by its
`account_sharing_keys.account_id` row; recipient mismatch fails HPKE opening.

### Encrypted snapshot

For every initial share or explicit refresh, generate a new independent random
32-byte sharing key. Encrypt the server-generated projected snapshot with
ChaCha20-Poly1305 and a fresh random 12-byte nonce. Persist only
`crypto_version`, `nonce`, and `ciphertext + tag`. AAD uses the same
length-prefixed binding tuple as the HPKE envelope. The snapshot plaintext cap
is 1 MiB. Decrypted snapshots and sharing keys use zeroizing buffers where
practical.

This binding rejects payload or wrapped-key substitution across owners,
recipients, source profiles, share IDs, and snapshot revisions. Authentication
failure, malformed lengths, unknown versions, invalid UUIDs, wrong recipient
keys, and tampering fail closed. Changing the associated row fields does not
make an envelope valid for the changed context.

## Disclosure and snapshot lifecycle

The source profile is decrypted server-side using the owner's session-bound
DEK. A strict field-selection projection is built from those authenticated
source values; client-provided profile data is never trusted. Only selected
sections are serialized into the shared snapshot, where unselected sections
are absent. The selection is also persisted as the bounded `selected_fields`
mask so refresh can reuse the owner's original choices without trusting the
request.

An owner edit does not update a share. Refresh requires a new owner-authorized
source read, field projection, sharing key, nonce, HPKE encapsulation, and
snapshot revision. A compare-and-swap against the previously stored snapshot
revision prevents stale overwrite.

The selected-field mask is stored in `profile_share_grants.selected_fields`
because the owner-only selection cannot be recovered from the recipient
envelope. Refresh always reuses that stored mask; the request cannot widen
disclosure.

## Verification

`server/src/security/profile_sharing.rs` tests envelope parsing, account-bound
private-key wrapping, the RFC 9180 vector, field projection and omission,
recipient/context binding, independent random sharing keys, tampering, and
payload-size/version checks. The Task 7 report records the latest full test and
dependency-audit results. These checks do not certify production readiness.

## Residual limitations

The server sees source plaintext while creating a share and recipient plaintext
while authorized reads run. A compromised server or browser can disclose it.
Revocation prevents future authorized reads but cannot erase plaintext,
screenshots, copies, or information previously observed by a recipient. A
database backup made before revocation can retain encrypted envelopes and
ciphertext; a recipient who previously obtained plaintext retains it.
