# Cryptographic formats

## Primitive and implementation boundaries

The current code uses ChaCha20-Poly1305 with a 256-bit key, a 96-bit random nonce,
and a 128-bit authentication tag. Nonces are generated independently for each
encryption. Key derivation uses Argon2id v1.3 as described below. Key buffers and
decrypted plaintext use `Zeroizing` where practical; this does not guarantee erasure
from registers, compiler temporaries, allocator copies, swap, crash dumps, or crypto
backend memory.

## PVRE recovery envelope (existing format, preserved)

```text
4 bytes "PVRE"
1 byte  version = 1
12 bytes random nonce
48 bytes ChaCha20-Poly1305 ciphertext and tag
```

The plaintext is the random 32-byte DEK. The independent random 32-byte recovery key
is the AEAD key. AAD is the existing byte string
`PERSONA-Vault:recovery-envelope:v1:<account-id>`. The format, AAD, and unwrap
semantics are unchanged. Migration 0003 does not read or rewrite recovery envelopes.

Reset requires a 65-byte PVRE v1 record with version-1 row metadata, then
authenticates its ciphertext under the submitted 32-byte key and original account
AAD. A key accepted for another account cannot authorize substitution. Rotation
instead authenticates PVPK using the freshly verified password and wraps that same
DEK in PVRE with an independently generated recovery key and nonce. A structural
status check cannot authenticate PVRE without the recovery key.

## PVPK password-wrapped DEK (version 1)

```text
4 bytes "PVPK"
1 byte  envelope version = 1
1 byte  KDF profile = 1
16 bytes fresh random Argon2 salt
12 bytes random AEAD nonce
48 bytes ChaCha20-Poly1305 ciphertext and tag
```

The total envelope is 82 bytes. Profile 1 fixes Argon2id v1.3 to 19,456 KiB,
two passes, one lane, and a 32-byte output. The wrapping key is derived from the
password and envelope salt and held in a zeroizing buffer. The AAD domain is
`PERSONA-Vault:password-data-key-envelope\0`, followed by the one-byte envelope
version, one-byte KDF profile, a four-byte big-endian account-ID byte length, and the
UTF-8 account ID. The account ID and profile identifiers are bounded before use.
Passwords are bounded to 1–1,024 UTF-8 bytes for wrapping/unwrapping.

The parser rejects unsupported headers, wrong lengths, wrong account IDs, wrong
passwords, and authentication failures. The database also checks the PVPK magic,
version, profile, length, and row metadata. Future KDF parameter changes require a
new profile identifier and bounded compatibility review.

Registration uses independent randomness for the DEK, recovery key, PVPK salt,
PVPK nonce, recovery nonce, and password-verifier salt. PVPK and PVRE protect the
same DEK; neither envelope stores the key in plaintext.

## Profile encryption v1

The profile record stores an integer crypto version, 12-byte nonce, and
ciphertext-plus-tag. AAD is:

```text
"PERSONA-Vault:profile-encryption\0"
8-byte big-endian signed crypto version
4-byte big-endian owner-ID byte length | owner-ID UTF-8 bytes
4-byte big-endian profile-ID byte length | profile-ID UTF-8 bytes
```

Plaintext is limited to 1 MiB. Decrypted buffers are zeroizing. The version-1
primitive is used by profile CRUD: the complete versioned profile document,
including normalized JPEG photographs and the revision UUID, is serialized and
encrypted before insert/update. Revisions are not stored in cleartext. The
existing profile table retains only profile/owner identifiers, ciphertext,
nonce, crypto version, and timestamps. SQL operations are owner-scoped and
updates/deletes compare the exact ciphertext, nonce, and crypto version that was
read before replacing or removing a row. Existing rows were not inspected or
transformed by this work; this format description makes no claim about
unexamined historical row contents.

The plaintext field shape and version-1 validation limits are documented in the
[profile data model](PROFILE_DATA_MODEL.md). Route authorization, lifecycle
fencing, and browser handling are described in
[profile management](PROFILE_MANAGEMENT.md).

Photographs are accepted as JPEG, PNG, or WebP, decoded within dimension/pixel
and allocation limits, resized, stripped of source metadata, and re-encoded as
JPEG with a 96 KiB normalized-size cap before being included in the encrypted
document. The photo route decrypts the profile in memory and returns the JPEG
with `Cache-Control: no-store`.

## Password verifier

The account login verifier is an Argon2id PHC string using v1.3, 19,456 KiB, two
passes, one lane, 32-byte output, and a fresh random salt. This is separate from the
PVPK wrapping derivation: every registration/password change gets a verifier salt and
a distinct PVPK salt. Recovery reset uses the same independent derivations; it
does not use the recovery key as the password or KDF salt. PHC hashes from older supported Argon2id profiles are bounded
and may be upgraded after successful login.

## Security boundary: server-side encryption at rest

Profile and photograph payloads are encrypted at rest in SQLite with a DEK, and
the DEK is wrapped by the account password and recovery key. This is
**server-side encryption at rest**, not client-side or end-to-end encryption.
The browser sends passwords and recovery keys to the server. On vault unlock or
recovery, the Rust process unwraps the DEK and can read/decrypt profile data
during authorized operations; plaintext and keys exist in server memory while
in use. The server also handles plaintext during profile search and backup
export/import. A database-only attacker without credentials faces offline
guessing resistance, not an unbreakable barrier. A compromised server process,
host, TLS terminator, or same-origin browser code can observe credentials,
unlocked keys, or plaintext. This design is not zero-knowledge and does not
protect against an actively malicious server.
