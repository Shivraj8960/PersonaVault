# Encrypted profile management

PERSONA Vault profiles are private records in an account's encrypted collection.
The feature is intended for information a user chooses to keep about people they
know; it does not search for, collect, or verify information about people. Store
only information that is appropriate and necessary for the user's purpose.
Government identifiers, financial credentials, passwords, medical records, and
biometric identification are not profile fields.

## Authorization and lifecycle

Every profile route requires a valid, unexpired authenticated session and the
vault unlocked in that same session. The authenticated account ID comes from
server-validated session state, never from a request field. Each query is
parameterized and scoped by both owner ID and profile ID. A foreign or missing
profile has the same not-found result.

The dashboard and private-search endpoints follow the same authorization and
vault lifecycle rules. Search is a CSRF-protected POST because query terms may
contain sensitive information; it is not accepted in a URL.

The shared lifecycle read gate is held while an operation checks the session,
obtains the session-bound data key, and completes its key-dependent work. Lock,
logout/revocation, password change, and recovery take the exclusive gate. They
wait for already-running profile work to finish; after the exclusive operation
completes, new work cannot use the revoked or locked key. A key copy held by an
operation is zeroizing and drops with that operation. The server cannot recall
plaintext that an operation already returned to an authorized browser.

All profile responses, including photos, are `Cache-Control: no-store`. Mutating
requests use the existing signed, session-bound CSRF token and same-origin
checks. The API does not expose a DEK.

## API

All routes are under `/api`:

| Method and path | Request / result |
| --- | --- |
| `POST /profiles` | JSON `{ "profile": <profile fields> }`; creates a server-ID and revision, encrypts, then returns `{ "profile": <versioned document> }` with `201`. |
| `GET /profiles?page=1&page_size=20` | Returns `{ "items": [...], "page": 1, "page_size": 20, "has_more": false }`. |
| `GET /profiles/dashboard` | Returns owner-scoped aggregate counts and up to five recently created/updated summaries. All-or-error, with a 10,000-profile/64 MiB limit. |
| `POST /profiles/search` | JSON query/filter/sort criteria and optional opaque cursor; returns at most 50 matching summaries plus `complete`, `scanned_count`, and `next_cursor`. |
| `GET /profiles/{profile_id}` | Returns `{ "profile": <versioned document> }`. |
| `PUT /profiles/{profile_id}` | JSON `{ "expected_revision": "<UUID>", "profile": <complete replacement fields> }`; returns the updated document. |
| `DELETE /profiles/{profile_id}` | JSON `{ "expected_revision": "<UUID>" }`; conditionally removes the current row. |
| `PATCH /profiles/{profile_id}/favorite` | JSON `{ "expected_revision": "<UUID>", "favorite": true }`; re-encrypts the modified profile using compare-and-swap. |
| `GET /profiles/{profile_id}/photo` | Returns the owner's normalized JPEG only after profile decryption and authorization. |

Create, update, and delete require CSRF. Pagination defaults to 20 rows and is
bounded to 50 rows per page and page 10,000. Ordering is deterministic by
database modification time descending and profile ID ascending. The list
decrypts only that bounded page to create summaries. There is no plaintext
search index. Private search decrypts bounded batches from the existing encrypted
payload; details and limits are specified in [Private search](PRIVATE_SEARCH.md).
The dashboard's summary statistics and encrypted organization fields are
described in [Dashboard](DASHBOARD.md).

Search accepts a maximum 128-character query, filters for category, favorite,
tags, occupation, organization, city, photo presence, and inclusive creation or
modification date ranges. Search values are sent only in the POST body. Each
response scans at most 50 profiles. An HMAC cursor is bound to the account,
session, and normalized criteria. The UI labels intermediate batches as
incomplete and offers explicit continuation; the global limit is 10,000 profiles
or 64 MiB of aggregate plaintext. A request timeout or limit does not silently
claim a complete result set. At the profile cap, the last bounded batch may
return `complete: false` with no cursor, which the UI presents as an incomplete
safe-limit stop. A continuation is not a database snapshot: profile changes
during a multi-request scan can affect observed results.

Updates are complete replacements. The client supplies the encrypted document's
current revision UUID. The server verifies it and then performs a transactional
compare-and-swap against the exact ciphertext, nonce, and crypto version it
read. A concurrent change returns `409 stale_profile`; it is not overwritten.
Deletion uses the same revision and stored-row compare-and-swap. Missing and
foreign IDs do not disclose record existence.

## Validation and photographs

All strings are trimmed where appropriate, Unicode is retained, control
characters are rejected except permitted multiline notes, and unknown JSON
fields are rejected. Optional information can be omitted. URLs must be
credential-free absolute HTTP(S) URLs; schemes such as `javascript:` are
rejected. Dates must be real ISO `YYYY-MM-DD` dates from 1800 through 2100;
birth dates cannot be in the future.

The versioned fields and exact limits are specified in
[Profile data model](PROFILE_DATA_MODEL.md). The serialized plaintext document
is limited to 1 MiB. The application-wide request-body limit is configurable;
its default is 256 KiB. Photo input is limited to 128 KiB after base64 decoding.
Only JPEG, PNG, and WebP content is accepted, irrespective of the submitted
filename. Decoding checks dimensions (maximum 4096 per side), total pixels
(maximum 8 million), and decoder allocation (64 MiB). Two image-normalization
jobs can run at once per server process; when both slots are occupied, another
photo request is rejected with a bounded retry response.

Accepted images are resized to at most 1024 pixels per side, metadata-stripped
by JPEG re-encoding, and limited to 96 KiB normalized bytes. The JPEG and all
other profile fields are stored together in the encrypted document; there is no
public upload directory or external image host.

## Browser privacy and limitations

The frontend uses safe DOM text APIs, does not put profile data in Web Storage,
URLs, or service-worker caches, and requests `no-store` responses. It clears
profile state, search terms, filters, rendered details, forms, and photo previews
when the vault locks or a session ends. Search does not survive refresh; grid/list
choice is an in-memory display setting. Temporary object URLs are revoked.
These measures do not
protect against a compromised browser, malicious extension, screenshots,
operating-system swap, or plaintext already observed by the server while an
authorized operation runs.

Deleting a row removes it from the active SQLite table; it does not promise
immediate forensic erasure from SQLite pages, WAL files, filesystem snapshots,
or historical backups. Backup retention and encrypted backup workflows are
described in [Backup and recovery](BACKUP_RECOVERY.md). Portable profile files
contain only owned profiles and are not database snapshots; administrative
database snapshots are a separate offline operator workflow.
