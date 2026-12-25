CREATE UNIQUE INDEX idx_profiles_id_owner
    ON profiles(id, owner_id);

CREATE TABLE account_sharing_keys (
    account_id TEXT PRIMARY KEY NOT NULL
        REFERENCES accounts(id) ON DELETE CASCADE,
    crypto_version INTEGER NOT NULL CHECK (crypto_version = 1),
    public_key BLOB NOT NULL
        CHECK (typeof(public_key) = 'blob' AND length(public_key) = 32),
    private_key_envelope BLOB NOT NULL
        CHECK (
            typeof(private_key_envelope) = 'blob'
            AND length(private_key_envelope) = 65
            AND substr(private_key_envelope, 1, 4) = X'5056414B'
            AND substr(private_key_envelope, 5, 1) = X'01'
        ),
    created_at TEXT NOT NULL DEFAULT
        (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    updated_at TEXT NOT NULL DEFAULT
        (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE TABLE profile_share_grants (
    share_id TEXT PRIMARY KEY NOT NULL CHECK (length(share_id) = 36),
    profile_id TEXT NOT NULL CHECK (length(profile_id) = 36),
    owner_id TEXT NOT NULL CHECK (length(owner_id) = 36),
    recipient_id TEXT NOT NULL CHECK (length(recipient_id) = 36),
    state TEXT NOT NULL
        CHECK (state IN ('pending', 'accepted', 'declined', 'revoked', 'expired')),
    permission TEXT NOT NULL DEFAULT 'read'
        CHECK (permission = 'read'),
    crypto_version INTEGER NOT NULL CHECK (crypto_version = 1),
    wrapped_share_key BLOB,
    payload_nonce BLOB,
    payload_ciphertext BLOB,
    snapshot_revision TEXT NOT NULL CHECK (length(snapshot_revision) = 36),
    snapshot_published_at TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT
        (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    expires_at TEXT,
    accepted_at TEXT,
    declined_at TEXT,
    revoked_at TEXT,
    recipient_removed_at TEXT,
    FOREIGN KEY (profile_id, owner_id)
        REFERENCES profiles(id, owner_id) ON DELETE CASCADE,
    FOREIGN KEY (recipient_id)
        REFERENCES accounts(id) ON DELETE CASCADE,
    CHECK (owner_id <> recipient_id),
    CHECK (
        (wrapped_share_key IS NULL AND payload_nonce IS NULL
            AND payload_ciphertext IS NULL)
        OR
        (typeof(wrapped_share_key) = 'blob'
            AND length(wrapped_share_key) = 85
            AND substr(wrapped_share_key, 1, 4) = X'50564857'
            AND substr(wrapped_share_key, 5, 1) = X'01'
            AND typeof(payload_nonce) = 'blob' AND length(payload_nonce) = 12
            AND typeof(payload_ciphertext) = 'blob'
            AND length(payload_ciphertext) BETWEEN 16 AND 1048592)
    ),
    CHECK (
        (state IN ('pending', 'accepted') AND recipient_removed_at IS NULL
            AND wrapped_share_key IS NOT NULL
            AND payload_nonce IS NOT NULL AND payload_ciphertext IS NOT NULL)
        OR
        (state IN ('declined', 'revoked', 'expired')
            AND wrapped_share_key IS NULL
            AND payload_nonce IS NULL AND payload_ciphertext IS NULL)
        OR
        (state = 'accepted' AND recipient_removed_at IS NOT NULL
            AND wrapped_share_key IS NULL
            AND payload_nonce IS NULL AND payload_ciphertext IS NULL)
    )
);

CREATE UNIQUE INDEX idx_profile_share_active_pair
    ON profile_share_grants(profile_id, recipient_id)
    WHERE state = 'pending'
       OR (state = 'accepted' AND recipient_removed_at IS NULL);

CREATE INDEX idx_profile_share_owner_created
    ON profile_share_grants(owner_id, created_at DESC, share_id);

CREATE INDEX idx_profile_share_recipient_created
    ON profile_share_grants(recipient_id, created_at DESC, share_id);
