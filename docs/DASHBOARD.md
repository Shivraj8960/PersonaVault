# Private profile dashboard

The dashboard is available only to an authenticated owner whose vault is
unlocked in the same session. Its data comes from the existing encrypted profile
payloads; Task 6 adds no schema, plaintext summary table, or persistent index.

## Collection overview

`GET /api/profiles/dashboard` decrypts owner-scoped profiles in batches and
returns total profiles, favorites, distinct relationship categories, distinct
tags, profiles with photographs, category/tag counts, and the five most recently
created and updated summaries. Responses are `no-store`. It does not reveal a
count or summary to a locked or foreign session.

The overview is all-or-error: it refuses collections over 10,000 profiles or
64 MiB of aggregate profile plaintext, and the request has a 30-second wall
limit. It does not return an apparently complete statistic from a partial scan.
Two search/dashboard decryption jobs can run concurrently per server process.
Each worker batch contains at most 50 profiles. If a safe limit is reached, the
overview displays an unavailable status; it does not persist partial aggregates.

## Encrypted organization

Organization reuses version-1 profile fields:

- `personal.relationship_category`
- `personal.tags`
- `personal.favorite`
- `professional.occupation` and `professional.organization`
- `contact.current_city`
- encrypted creation/modification timestamps and the encrypted photograph

Dashboard category and tag chips apply private search filters. A favorite can be
changed from a card or detail view with `PATCH
/api/profiles/{profile_id}/favorite`. The request includes the current encrypted
revision; the server decrypts, changes only the favorite flag, generates a new
revision, re-encrypts, and compare-and-swaps the stored ciphertext. A stale
revision returns `409 stale_profile`. The operation is owner-scoped, requires
the same session's unlocked vault, uses CSRF protection, and is `no-store`.

Grid/list display controls are in-memory presentation settings. Search terms,
filters, and decrypted summaries are not written to browser storage, URLs,
service-worker caches, or browser history by the application. Lock, logout,
session loss, or vault restart clears search controls and results from the UI.

## Responsive behavior

The dashboard uses responsive summary cards, organization chips, recent-profile
lists, and grid/list results. On narrow viewports, metrics and filters collapse
to single-column or two-column layouts without horizontal overflow. Controls use
native form elements and accessible labels; text values are rendered as text,
not HTML.

See [private search](PRIVATE_SEARCH.md) for search semantics, filtering,
continuation, and limits. See [profile management](PROFILE_MANAGEMENT.md) for
profile storage and lifecycle details.
