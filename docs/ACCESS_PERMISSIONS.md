# Sharing access permissions

> **Status: implemented in source; not deployed.** Sharing routes use the
> additive `0004`/`0005` schema and recipient-key lifecycle described in
> [Profile sharing](PROFILE_SHARING.md). No configured or live database was
> opened or migrated.

## Principals and authorization

- **Owner:** the server-authenticated source-profile owner, derived from the
  session principal. Request-supplied owner IDs are never trusted.
- **Recipient:** the registered account identified at invitation creation and
  bound into the HPKE context. The invitation can be accepted, declined, read,
  or removed only by a session authenticated as that exact recipient.
- **Other account:** receives the same not-found/forbidden result for guessed
  share and profile identifiers. UUIDs do not grant authorization.
- **Anonymous caller:** has no access. No bearer links or public directory exist.

Every route requires a valid authenticated session, and all mutations require
the existing signed CSRF token and same-origin policy. Operations that process
profile contents or a recipient private key (preview, create, refresh, and
snapshot read) additionally require the acting account's vault unlocked in
that same session. Invitation metadata lists and accept/decline/revoke/remove
transitions do not require an unlocked vault. API responses use `no-store`.
Owner profile reads and writes remain unchanged and owner-scoped.

## Permission matrix

| Action | Owner | Intended recipient | Other account |
| --- | --- | --- | --- |
| Create or preview a share | Yes, for own profile only | No | No |
| Choose/review disclosed fields | Yes | No | No |
| Read pending invitation metadata | Outgoing list | Incoming list | No |
| Accept or decline | No | Pending invitation only | No |
| Read accepted snapshot | Owner's original profile remains separately available | Accepted, unexpired share only | No |
| Edit/delete source profile | Yes, by existing owner-only APIs | No | No |
| Refresh/publish snapshot | Yes, with current snapshot revision | No | No |
| Revoke | Yes, own share, pending or accepted | No | No |
| Remove received share | No | Yes, own accepted share | No |
| Forward or grant onward access | No | No | No |

The `permission` stored in each grant is constrained to `read`; the server
rejects recipient PUT/PATCH/DELETE against the source profile, share mutation
routes other than recipient accept/decline/remove, and every onward-share
attempt.

## Transition enforcement

State-changing SQL is conditional on share ID, authenticated actor, current
state, and unexpired timestamp. Refresh additionally checks the expected
snapshot revision. The application never accepts owner or recipient account
IDs as authorization evidence.

| Transition | Required predicates |
| --- | --- |
| Pending → accepted | `recipient_id = authenticated account`, state pending, not expired |
| Pending → declined | Same recipient/state/expiry predicates |
| Pending/accepted → revoked | `owner_id = authenticated account`, state active |
| Active → expired | Server UTC time at or past `expires_at`; atomically clear key and ciphertext |
| Accepted → recipient removed | `recipient_id = authenticated account`, state accepted; atomically clear key and ciphertext |
| Active → refreshed | `owner_id = authenticated account`, state pending or accepted, expected snapshot revision matches and share is unexpired |

An affected-row count of zero is a stale/unauthorized transition and does not
reveal whether another account's share exists. Concurrent accept/revoke/delete
operations are resolved by SQLite write serialization and these conditional
updates. Content authorization is rechecked on every request, not inferred from
an earlier invitation response or frontend state.

## Expiration and revocation

Optional expiration is a normalized UTC instant between now and 365 days in the
future. The server enforces it on every content read and mutation; browser
timers are cosmetic only. Expired records are lazily marked expired by a
request and their wrapped key/payload are cleared. No periodic destructive
cleanup is planned.

After a revoke commits, new content requests fail. An operation authorized
before that commit may finish, and no revocation can retract bytes already
returned to the browser. Previously copied information, screenshots, exports,
and recipient memory remain outside the server's control.

Recipient removal clears that recipient's stored wrapped key and ciphertext
and hides the entry from their collection; it does not change the owner's
original profile. The owner may create a new invitation with a fresh share ID
and fresh encryption if appropriate.

Only one active grant is permitted for a profile/recipient pair. A second
pending or accepted invitation to the same recipient is rejected. Declined,
revoked, expired, and recipient-removed grants do not block a later new
invitation.

## Privacy and abuse controls

Recipient identifier input is an exact registered username in a POST body.
There is no autocomplete, public account directory, or account metadata
response. Missing, self, or uninitialized recipient keys yield a generic
failure. A successful invitation necessarily tells the owner that the exact
identifier was eligible.

Implemented limits are documented in [Profile sharing](PROFILE_SHARING.md):
20 active recipients per profile, 50 pending invitations in either account
direction, and account/IP throttles for resolution and invitation creation.
Lists are separately owner/recipient scoped and paginated with a maximum of 50
rows per page.
