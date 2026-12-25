# Secure profile sharing

> **Task 7 status: implemented in source; not deployed.** The legacy
> `profile_shares` table remains untouched. Additive migrations `0004` and
> `0005`, the account recipient-key lifecycle, authenticated routes, and UI are
> present. Migration and lifecycle tests use fresh synthetic databases only;
> no configured or live database was opened or migrated.

## Architecture

Sharing is private, account-to-account, read-only, and snapshot based. It uses
the server's existing authenticated session and vault lifecycle; it does not
add public links, account search, collaborative editing, or onward sharing.

1. Each new account receives an X25519 HPKE recipient keypair. The public key
   may be used while its account is offline or its vault is locked. The private
   key is AEAD-wrapped with that account's existing DEK and is never stored in
   plaintext.
2. An existing account without a recipient keypair generates one after its
   first successful vault unlock following rollout. The private key envelope is
   wrapped under the already-unlocked DEK. This is an idempotent conditional
   insert; concurrent initializers load the single persisted winner.
3. The owner chooses a registered account identifier and disclosure fields.
   The server loads and decrypts only the source profile owned by that owner,
   creates a new projected snapshot, and rejects empty or invalid selections.
   Client-supplied profile values are never used as source data.
4. For each share, the server generates a fresh random 32-byte sharing key and
   encrypts the projected snapshot with ChaCha20-Poly1305. RFC 9180 HPKE wraps
   that sharing key to the intended recipient's public key. The owner's DEK is
   only used to read the original profile; it is not shared or reused as the
   sharing key.
5. Pending invitations return metadata only. The encrypted snapshot is returned
   only after the authenticated recipient accepts and makes an authorized,
   vault-unlocked read. On that read the server unwraps the recipient private
   key using the recipient's session-bound DEK, opens the HPKE envelope, and
   decrypts the snapshot. The decrypted result is `no-store` and held only for
   the request and browser session.
6. The source profile is not changed when shared. Later edits do not change the
   shared snapshot. An owner must explicitly preview and publish a replacement;
   replacement requires the expected snapshot revision and creates fresh
   sharing material and encryption.

The server is trusted with plaintext during source-profile projection and
recipient reads. This design is **not zero-knowledge or end-to-end encryption**.
It avoids giving the recipient the owner's account DEK and prevents a
database-only reader from directly decrypting profile or snapshot content.

## Recipient selection and disclosure

There is no public account directory or autocomplete. The owner enters an exact
registered username into an authenticated POST body. A rate-limited resolution
operation returns no account metadata. Missing accounts, self-sharing, accounts
without an initialized recipient key, and other ineligible cases receive the
same generic failure. Successful invitation delivery necessarily confirms that
the exact identifier identified an eligible account.

All disclosure flags default to false. The owner must choose at least one
section and inspect a server-generated preview before confirming. Contact
information, photographs, and personal notes are never preselected. The server
constructs the snapshot from the decrypted source profile and omits excluded
sections; it does not accept arbitrary client-provided snapshot content.

## Invitation lifecycle

| Current state | Operation | Next state | Authorized actor |
| --- | --- | --- | --- |
| Pending | Accept | Accepted | Intended recipient |
| Pending | Decline | Declined | Intended recipient |
| Pending or accepted | Revoke | Revoked | Source owner |
| Pending or accepted | Expiration is reached | Expired | Enforced on every read/mutation |
| Accepted | Remove from recipient collection | Accepted with `recipient_removed_at` and encrypted key/payload cleared | Intended recipient |
| Declined, revoked, or expired | Any accept/decline/read/refresh | No transition; reject access | None |

Accept, decline, revoke, recipient removal, and refresh are conditional
transactions. Concurrent transitions are linearized by the SQLite write and
compare-and-swap predicates: a revoke that commits first makes later acceptance
fail; an acceptance that commits first can be revoked immediately afterward.
No anonymous bearer invitation token is used. UUIDs are identifiers, never
authorization credentials.

Only one pending or accepted, non-removed grant may exist for a given
profile/recipient pair. A duplicate invitation is rejected; after decline,
revocation, expiration, or recipient removal, the owner can create a new grant
with a new share ID and fresh encryption.

Expiration is optional; when set it is a future UTC instant no more than 365
days away. Every content read checks it server-side. Expired rows are marked
expired lazily by an authorized request and their wrapped key and ciphertext
are cleared. No background cleanup is proposed.

Manual revocation makes new content requests fail immediately after the
revocation transaction commits. Requests already authorized and in flight may
finish before the revocation's ordering point; no operation can erase plaintext
already returned to a browser. Revocation cannot recall screenshots, copies,
exports, or facts already observed by a recipient.

## Profile deletion

The implemented share table references its source profile with `ON DELETE CASCADE`.
Deleting a profile therefore removes its associated invitation records and
encrypted snapshots atomically with the source row. This makes all outstanding
share IDs fail their next authorization check and avoids orphaned grants.
Concurrent accept/read and delete are ordered by the SQLite transaction and
source-row existence check. A request already authorized before deletion can
finish; deletion cannot recall data already returned.

## Implemented limits and privacy

Enforced limits: 20 active shares per source profile, 50 pending outgoing
invitations per owner, and 50 pending incoming invitations per recipient.
Share creation is limited to 20 requests per account and 30 per peer IP per
hour. Recipient resolution is limited to 30 requests per account and 60 per
peer IP per hour. These are process-local, retryable throttles, not permanent
account locks. Share payloads are capped at 1 MiB plaintext; list endpoints
return at most 50 rows per page (default 20), and cryptographic operations are
limited to two concurrent workers.

Shared snapshots are not included in owned profile lists or Task 6 private
search. Owner and recipient collections are separate. Decrypted snapshots,
recipient values, disclosure previews, invitation details, and photos must not
be persisted in Web Storage, IndexedDB, URLs, or service-worker caches.
`no-store` responses and cleanup on lock, logout, session loss, password
change, recovery, and detected revocation are required.

See [sharing cryptography](SHARING_CRYPTOGRAPHY.md) and
[access permissions](ACCESS_PERMISSIONS.md) for envelope and authorization
details.

## Additive schema

The schema is implemented in `server/migrations/0004_profile_sharing.sql` and
`server/migrations/0005_share_disclosure_mask.sql`. The first migration adds
`account_sharing_keys`, `profile_share_grants`, and their indexes, plus the
composite profile-owner index. The second adds the persisted disclosure mask.
Neither migration alters or backfills existing account/profile data. The old
`profile_shares` table is left untouched and is not read by sharing routes.
Tests apply both migrations only to fresh synthetic databases; they also
confirm pre-existing synthetic legacy share rows are preserved.

### Persisted disclosure selection

Snapshot refresh must preserve the owner's original field choices rather than
silently widening disclosure. Migration `0005_share_disclosure_mask.sql`
persists that selection as `selected_fields`; refresh uses the stored mask and
does not accept a replacement mask from the request.

```sql
ALTER TABLE profile_share_grants
    ADD COLUMN selected_fields INTEGER NOT NULL DEFAULT 1
        CHECK (selected_fields BETWEEN 1 AND 511);
```

The bit mask is metadata, not profile content: bits 0–8 correspond in order to
basic, photograph, contact, professional, social links, interests, relationship
information, tags, and personal notes. `DEFAULT 1` is the minimum valid
basic-only value for any row present during migration.

### Why the current schema is insufficient

`profile_shares` has only `(profile_id, recipient_id)` as its primary key, a
`wrapped_key`, and a permission that permits both `read` and `edit`. It has no
owner binding, unique share ID, encrypted snapshot, recipient key version,
invitation state, expiry, revocation timestamps, or snapshot revision. It
cannot safely distinguish a pending invitation from accepted access, support
replay-safe transitions, or hold an immutable selected-field snapshot. Reusing
it would preserve an unsafe `edit` value and would not support multiple
invitation attempts after decline/expiry/revocation.

The implemented tables make recipient key envelopes account-owned and enforce
profile/owner matching by a composite foreign key. The snapshot row stores no
plaintext profile fields. The disclosure mask in `0005` preserves the original
owner-approved selection across explicit refreshes without persisting values.
The SQL limits envelope lengths and status
combinations; application code must additionally parse UUIDs, validate UTC
timestamps, enforce field selection and expiration limits, and make all
authorization decisions.

### Compatibility, rollback, and data preservation

- New registrations persist recipient public/private keys in the same
  transaction as the account and existing key envelopes.
- Existing accounts are not backfilled or re-encrypted. They generate the
  recipient keypair only after their first successful post-rollout vault
  unlock. Before that, they are not eligible recipients; generic invitation
  errors avoid exposing that state to other accounts.
- Existing `profile_shares` rows, if any, are not read, converted, or deleted.
  Their legacy semantics are unknown and no recipient is granted access from
  them.
- The migrations are additive and have been tested only on fresh temporary
  synthetic databases. Application startup must never be pointed at a
  configured/live database during these tests.
- A code rollback can leave the two additive tables in place without changing
  existing profile/account data. Dropping them would destroy recipient key
  envelopes and sharing grants; such a destructive down-migration is not
  proposed and would require a separately authorized backup/retention decision.

## Implemented API routes

All routes require an authenticated session. Mutations require the existing
same-origin and CSRF protections. Preview, create, refresh, and snapshot reads
also require that session's vault to be unlocked because they process profile
content or the recipient private key. Metadata lists and invitation-state
transitions do not require an unlocked vault.

| Route | Purpose |
| --- | --- |
| `POST /api/profiles/{profile_id}/shares/preview` | Resolve an exact username and return a server-projected preview |
| `POST /api/profiles/{profile_id}/shares` | Create an encrypted pending invitation |
| `GET /api/shares/outgoing` / `GET /api/shares/incoming` | Separately paginated owner/recipient metadata |
| `POST /api/shares/{share_id}/accept` / `decline` | Recipient invitation decision |
| `POST /api/shares/{share_id}/revoke` | Owner revocation |
| `POST /api/shares/{share_id}/remove` | Recipient removal and payload clearing |
| `POST /api/shares/{share_id}/refresh` | Explicit owner refresh with expected snapshot revision |
| `GET /api/shares/{share_id}/snapshot` | Read an accepted, unexpired snapshot as its recipient |
