# Profile data model

Profile payload schema version 1 is a JSON document encrypted as a whole. The
database does not contain plaintext profile names, contacts, notes, tags, social
identities, or photographs.

## Encrypted document

The version-1 plaintext shape is:

```json
{
  "profile_id": "server-generated UUID",
  "owner_account_id": "server-derived account UUID",
  "schema_version": 1,
  "crypto_version": 1,
  "created_at": "UTC timestamp",
  "modified_at": "UTC timestamp",
  "revision": "random UUID",
  "basic": {},
  "contact": {},
  "professional": {},
  "social": {},
  "personal": {}
}
```

`profile_id`, `owner_account_id`, timestamps, and initial revision are assigned
by the server. Updates preserve profile ID, owner, and creation time, update the
modification time, and generate a new random revision. The revision is inside
the authenticated ciphertext and is used with a database compare-and-swap; it
is not stored as a plaintext column.

## Payload sections

All values in the following tables are optional unless marked **required**.
Lists default to empty; optional strings default to `null` in the encrypted
document.

### `basic`

| Field | Type | Limit / rule |
| --- | --- | --- |
| `full_name` | string | **Required**, 160 Unicode characters. |
| `preferred_name` | string or null | 100 characters. |
| `photo` | object or null | Normalized JPEG object `{ "mime_type": "image/jpeg", "data_base64": "..." }`; at most 96 KiB decoded. |
| `date_of_birth` | ISO date or null | Real `YYYY-MM-DD`, years 1800–2100, not in the future. |
| `birthplace` | string or null | 128 characters. |
| `pronouns` | string or null | 64 characters. |
| `nationality` | string or null | 80 characters. |

### `contact`

| Field | Type | Limit / rule |
| --- | --- | --- |
| `phone_numbers` | string list | At most 10; each at most 40 characters and 3–24 digits, with optional leading `+` and common visual separators. |
| `email_addresses` | string list | At most 10; each at most 254 characters and must have a basic local/domain shape. No external verification is performed. |
| `current_city` | string or null | 128 characters. |
| `address` | string or null | 512 characters. |
| `country` | string or null | 80 characters. |
| `personal_website` | URL or null | At most 2048 characters; absolute HTTP(S), no embedded credentials. |

### `professional`

| Field | Type | Limit / rule |
| --- | --- | --- |
| `occupation` | string or null | 160 characters. |
| `organization` | string or null | 160 characters. |
| `job_title` | string or null | 160 characters. |
| `educational_institution` | string or null | 200 characters. |
| `education` | string or null | 1000 characters. |
| `skills` | string list | At most 30; each at most 80 characters. |
| `professional_interests` | string list | At most 30; each at most 120 characters. |

### `social`

`linkedin`, `github`, `instagram`, and `facebook` are optional URLs. Each must
be an absolute credential-free HTTP(S) URL no longer than 2048 characters.
`other` is a list of `{ "label": string, "url": string }` entries; labels are
required and at most 80 characters. The combined number of named and `other`
social links is at most 10. Links are not fetched or externally verified.

### `personal`

| Field | Type | Limit / rule |
| --- | --- | --- |
| `relationship_category` | string or null | 64 characters. |
| `interests` | string list | At most 30; each at most 120 characters. |
| `hobbies` | string list | At most 30; each at most 120 characters. |
| `important_dates` | object list | At most 30 entries `{ "label": string, "date": "YYYY-MM-DD" }`; label at most 120 characters, real date in years 1800–2100. |
| `tags` | string list | At most 30; each at most 48 characters. |
| `favorite` | boolean | Defaults to `false`. |
| `notes` | string or null | At most 16 KiB UTF-8; multiline text is allowed. |

Task 6 dashboard counts and search filters reuse `relationship_category`,
`tags`, `favorite`, `professional.occupation`, `professional.organization`,
`contact.current_city`, `basic.photo`, and the encrypted timestamps above.
These fields remain inside the version-1 encrypted document; no plaintext
organization columns or search index were added. See
[private search](PRIVATE_SEARCH.md) for exact matching and scan semantics.

## Storage and cryptographic metadata

The existing `profiles` table is reused: `id`, `owner_id`, `ciphertext`,
`nonce`, `crypto_version`, `created_at`, and `updated_at`. The row-level
timestamps mirror the authenticated document values. Only owner/profile
identifiers, ciphertext, nonce, crypto version, and timestamps are visible
outside the encrypted payload.

Profile crypto version 1 uses the existing 256-bit account DEK and
ChaCha20-Poly1305 with a fresh 96-bit nonce for every write. Associated data
binds the crypto version, owner ID, and profile ID. The supported plaintext
document limit is 1 MiB. Authentication failure, malformed JSON, unsupported
versions, or a mismatch between row metadata and encrypted document metadata
fails closed.

The optional photograph is normalized and embedded in the same payload. Source
EXIF/location metadata is not carried forward. See
[Profile management](PROFILE_MANAGEMENT.md) for API behavior, authorization,
concurrency, and deletion limitations.
