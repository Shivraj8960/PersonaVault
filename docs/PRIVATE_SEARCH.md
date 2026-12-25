# Private profile search

Private search runs over authenticated, owner-scoped, decrypted profile payloads
in memory. It creates no persistent plaintext index and adds no deterministic
encryption or database columns.

## Protected request

Search uses `POST /api/profiles/search`, not a URL query string. The route
requires an authenticated session, that same session's unlocked vault, signed
CSRF validation, and same-origin checks. Request and response caching are
disabled (`no-store`). Queries and filters are not written to application logs,
browser history, Web Storage, IndexedDB, or service-worker caches. The browser
clears the query, filter values, and results on vault lock, logout, or session
loss.

Request shape:

```json
{
  "query": "optional text",
  "filters": {
    "relationship_category": "optional substring",
    "favorite": null,
    "tags": ["tag-one", "tag-two"],
    "occupation": "optional substring",
    "organization": "optional substring",
    "city": "optional substring",
    "has_photo": null,
    "created_after": null,
    "created_before": null,
    "modified_after": null,
    "modified_before": null
  },
  "sort": "updated_newest",
  "cursor": null
}
```

`query` is trimmed and case-insensitive Unicode lowercase substring matching
across profile text fields, including names, contact information, professional
and social fields, relationship data, tags, important dates, and private notes.
It does not search server-generated owner/profile IDs or cryptographic metadata.
Case is ignored, but diacritics are not removed or folded.

Category, occupation, organization, and city filters are case-insensitive
substrings. `favorite` and `has_photo` are exact booleans. Every selected tag
must be present (AND semantics); tag equality is case-insensitive. Date bounds
use real `YYYY-MM-DD` dates in the supported 1800–2100 range and are inclusive.
Unknown request fields and malformed ranges are rejected. Sort choices are
`name_asc`, `name_desc`, `created_newest`, `created_oldest`, `updated_newest`,
`updated_oldest`, and `favorites_first`.

The query is limited to 128 Unicode characters. Category, occupation,
organization, and city filters are limited to 64, 160, 160, and 128 characters
respectively. A request can include at most 30 tags, each at most 48 characters;
cursor tokens are limited to 512 characters. The application JSON body limit
also applies.

The server returns each batch in its bounded database scan order. The UI sorts
matching summaries locally. Global ordering is meaningful only after a complete
scan; partial results are visibly labeled and are sorted only within the
profiles scanned so far.

## Bounded continuation

Each POST scans and decrypts at most 50 owner-scoped records. Responses have the
shape:

```json
{
  "items": [],
  "complete": false,
  "scanned_count": 50,
  "scan_limit": 10000,
  "next_cursor": "opaque-authenticated-token"
}
```

The cursor is HMAC-authenticated and bound to the owner, current session,
normalized query, filters, and sort. It contains no query/filter plaintext and
cannot be reused in a different account/session or with changed criteria. The
UI offers an explicit **Continue secure scan** action and does not label an
intermediate batch complete. When the profile cap is reached while records
remain, the last bounded batch is returned with `complete: false` and
`next_cursor: null`; the UI marks those results as capped and does not offer
another continuation.

The scan is limited to 10,000 profiles and 64 MiB of aggregate profile
plaintext; a single profile remains subject to the existing 1 MiB payload cap.
Each search request has a 10-second wall limit, and at most two search/decryption
jobs run concurrently per server process. A client cancellation prevents later
batches and discards the response, but already-started server work may finish
its current bounded batch. Oversized, timed-out, or saturated work fails with a
structured error. If the global limit is hit, the UI retains available batches
as incomplete, stops continuation, and asks the user to narrow and restart the
search.

Continuation scans do not hold a database snapshot across HTTP requests.
Changes made during a multi-request scan can affect which records are observed;
`complete: true` means the owner-scoped traversal reached its end within the
limits, not that the results represent a transactionally frozen instant. Restart
the search after concurrent profile changes.

## Dashboard

`GET /api/profiles/dashboard` computes aggregate organization counts and recent
summaries from decrypted profiles. It is all-or-error, limited to 10,000
profiles/64 MiB, and has a 30-second wall limit. See [dashboard behavior](DASHBOARD.md).

## Security boundary

Private search is not end-to-end encryption. The server handles decrypted
profiles and the query during an authorized request; the unlocked browser holds
returned summaries in memory. A compromised server, browser, origin, extension,
or operating system can expose them. Search is for information already saved by
the account owner, not for collecting or verifying information about other
people.
