use sqlx::SqlitePool;

/// One statement observes all credential records at the same SQLite snapshot.
/// An absent PVPK is distinct from a present, unsupported row.
#[derive(sqlx::FromRow)]
pub(crate) struct Snapshot {
    pub id: String,
    pub password_hash: String,
    pub recovery_envelope: Vec<u8>,
    pub password_envelope: Option<Vec<u8>>,
}

pub(crate) async fn find(
    pool: &SqlitePool,
    username: &str,
) -> Result<Option<Snapshot>, sqlx::Error> {
    let record: Option<Snapshot> = sqlx::query_as(
        "SELECT a.id, a.password_hash, r.wrapped_key AS recovery_envelope,
                p.wrapped_key AS password_envelope
         FROM accounts a
         JOIN recovery_envelopes r ON r.account_id = a.id
         LEFT JOIN password_key_envelopes p ON p.account_id = a.id
         WHERE a.username = ? AND r.crypto_version = 1
           AND typeof(r.wrapped_key) = 'blob' AND length(r.wrapped_key) = 65
           AND (p.account_id IS NULL OR (p.crypto_version = 1 AND p.kdf_profile = 1
                AND typeof(p.wrapped_key) = 'blob' AND length(p.wrapped_key) = 82))",
    )
    .bind(username)
    .fetch_optional(pool)
    .await?;
    Ok(record.filter(|record| {
        crate::security::encryption::has_supported_recovery_envelope_header(
            &record.recovery_envelope,
        ) && record
            .password_envelope
            .as_deref()
            .is_none_or(crate::security::key_envelope::has_supported_envelope_header)
    }))
}

/// One conditional write: the same credential pair, PVRE and live session
/// must still authorize this operation when SQLite acquires the writer lock.
pub(crate) async fn rotate(
    pool: &SqlitePool,
    snapshot: &Snapshot,
    new_envelope: &[u8],
    token_digest: &str,
    ttl_seconds: u64,
) -> Result<bool, sqlx::Error> {
    let updated = sqlx::query(
        "UPDATE recovery_envelopes AS r SET wrapped_key = ?
         WHERE r.account_id = ? AND r.crypto_version = 1 AND r.wrapped_key = ?
           AND EXISTS (SELECT 1 FROM accounts a JOIN password_key_envelopes p ON a.id = p.account_id
              WHERE a.id = r.account_id AND a.password_hash = ? AND p.wrapped_key = ?
              AND p.crypto_version = 1 AND p.kdf_profile = 1)
           AND EXISTS (SELECT 1 FROM sessions s WHERE s.account_id = r.account_id AND s.token_hash = ?
              AND s.expires_at > strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
              AND s.created_at > strftime('%Y-%m-%dT%H:%M:%fZ', 'now', ?))",
    )
    .bind(new_envelope)
    .bind(&snapshot.id)
    .bind(&snapshot.recovery_envelope)
    .bind(&snapshot.password_hash)
    .bind(snapshot.password_envelope.as_deref())
    .bind(token_digest)
    .bind(format!("-{ttl_seconds} seconds"))
    .execute(pool)
    .await?;
    Ok(updated.rows_affected() == 1)
}
