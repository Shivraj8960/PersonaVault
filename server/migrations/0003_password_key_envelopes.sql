CREATE TABLE password_key_envelopes (
    account_id TEXT PRIMARY KEY NOT NULL
        REFERENCES accounts(id) ON DELETE CASCADE,
    wrapped_key BLOB NOT NULL,
    crypto_version INTEGER NOT NULL DEFAULT 1
        CHECK (crypto_version = 1),
    kdf_profile INTEGER NOT NULL DEFAULT 1
        CHECK (kdf_profile = 1),
    created_at TEXT NOT NULL DEFAULT
        (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    updated_at TEXT NOT NULL DEFAULT
        (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    CHECK (typeof(wrapped_key) = 'blob'),
    CHECK (length(wrapped_key) = 82),
    CHECK (substr(wrapped_key, 1, 4) = X'5056504B'),
    CHECK (substr(wrapped_key, 5, 1) = X'01'),
    CHECK (substr(wrapped_key, 6, 1) = X'01')
);
