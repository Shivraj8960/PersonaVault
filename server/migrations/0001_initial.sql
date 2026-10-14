CREATE TABLE IF NOT EXISTS accounts (
    id TEXT PRIMARY KEY NOT NULL,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    encryption_public_key BLOB,
    created_at TEXT NOT NULL DEFAULT
        (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE TABLE IF NOT EXISTS profiles (
    id TEXT PRIMARY KEY NOT NULL,
    owner_id TEXT NOT NULL,
    ciphertext BLOB NOT NULL,
    nonce BLOB NOT NULL,
    crypto_version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL DEFAULT
        (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    updated_at TEXT NOT NULL DEFAULT
        (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    FOREIGN KEY (owner_id) REFERENCES accounts(id)
        ON DELETE CASCADE,
    CHECK (length(nonce) = 12),
    CHECK (length(ciphertext) >= 16)
);

CREATE TABLE IF NOT EXISTS profile_shares (
    profile_id TEXT NOT NULL,
    recipient_id TEXT NOT NULL,
    wrapped_key BLOB NOT NULL,
    permission TEXT NOT NULL DEFAULT 'read'
        CHECK (permission IN ('read', 'edit')),
    created_at TEXT NOT NULL DEFAULT
        (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    PRIMARY KEY (profile_id, recipient_id),
    FOREIGN KEY (profile_id) REFERENCES profiles(id)
        ON DELETE CASCADE,
    FOREIGN KEY (recipient_id) REFERENCES accounts(id)
        ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS recovery_envelopes (
    account_id TEXT PRIMARY KEY NOT NULL,
    wrapped_key BLOB NOT NULL,
    crypto_version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL DEFAULT
        (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    FOREIGN KEY (account_id) REFERENCES accounts(id)
        ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_profiles_owner
    ON profiles(owner_id);

CREATE INDEX IF NOT EXISTS idx_shares_recipient
    ON profile_shares(recipient_id);
