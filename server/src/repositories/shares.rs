use super::profiles::StoredProfile;
use sqlx::{AssertSqlSafe, FromRow, SqlitePool};

#[derive(Debug, FromRow, Clone)]
pub struct ShareRecord {
    pub share_id: String,
    pub profile_id: String,
    pub owner_id: String,
    pub recipient_id: String,
    pub state: String,
    pub permission: String,
    pub crypto_version: i64,
    pub wrapped_share_key: Option<Vec<u8>>,
    pub payload_nonce: Option<Vec<u8>>,
    pub payload_ciphertext: Option<Vec<u8>>,
    pub snapshot_revision: String,
    pub selected_fields: i64,
    pub snapshot_published_at: String,
    pub created_at: String,
    pub expires_at: Option<String>,
    pub accepted_at: Option<String>,
    pub declined_at: Option<String>,
    pub revoked_at: Option<String>,
    pub recipient_removed_at: Option<String>,
    pub owner_username: String,
    pub recipient_username: String,
}

#[derive(Debug, FromRow, Clone)]
pub struct ShareSummary {
    pub share_id: String,
    pub profile_id: String,
    pub state: String,
    pub permission: String,
    pub snapshot_revision: String,
    pub selected_fields: i64,
    pub snapshot_published_at: String,
    pub created_at: String,
    pub expires_at: Option<String>,
    pub recipient_removed_at: Option<String>,
    pub owner_username: String,
    pub recipient_username: String,
}

#[derive(Debug, FromRow, Clone)]
pub struct AcceptedSharePayload {
    pub share_id: String,
    pub profile_id: String,
    pub owner_id: String,
    pub recipient_id: String,
    pub permission: String,
    pub crypto_version: i64,
    pub wrapped_share_key: Vec<u8>,
    pub payload_nonce: Vec<u8>,
    pub payload_ciphertext: Vec<u8>,
    pub snapshot_revision: String,
    pub selected_fields: i64,
    pub snapshot_published_at: String,
    pub expires_at: Option<String>,
    pub owner_username: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CreateShareResult {
    Created,
    SourceChanged,
    AlreadyActive,
    LimitReached,
}

pub struct NewShareRecord<'a> {
    pub share_id: &'a str,
    pub recipient_id: &'a str,
    pub wrapped_share_key: &'a [u8],
    pub payload_nonce: &'a [u8],
    pub payload_ciphertext: &'a [u8],
    pub snapshot_revision: &'a str,
    pub selected_fields: i64,
    pub snapshot_published_at: &'a str,
    pub expires_at: Option<&'a str>,
    pub now: &'a str,
}

pub struct ShareRefresh<'a> {
    pub owner_id: &'a str,
    pub share_id: &'a str,
    pub expected_snapshot_revision: &'a str,
    pub new_snapshot_revision: &'a str,
    pub wrapped_share_key: &'a [u8],
    pub payload_nonce: &'a [u8],
    pub payload_ciphertext: &'a [u8],
    pub published_at: &'a str,
    pub now: &'a str,
}

const SHARE_COLUMNS: &str = "share_id, profile_id, owner_id, recipient_id, state, permission,
    crypto_version, wrapped_share_key, payload_nonce, payload_ciphertext, snapshot_revision,
    selected_fields, snapshot_published_at, created_at, expires_at, accepted_at, declined_at,
    revoked_at, recipient_removed_at,
    (SELECT username FROM accounts a WHERE a.id = profile_share_grants.owner_id) AS owner_username,
    (SELECT username FROM accounts a WHERE a.id = profile_share_grants.recipient_id) AS recipient_username";
const SHARE_SUMMARY_COLUMNS: &str = "share_id, profile_id, state, permission, snapshot_revision,
    selected_fields, snapshot_published_at, created_at, expires_at, recipient_removed_at,
    (SELECT username FROM accounts a WHERE a.id = profile_share_grants.owner_id) AS owner_username,
    (SELECT username FROM accounts a WHERE a.id = profile_share_grants.recipient_id) AS recipient_username";

pub async fn create_if_current(
    pool: &SqlitePool,
    source: &StoredProfile,
    new_share: NewShareRecord<'_>,
) -> Result<CreateShareResult, sqlx::Error> {
    let NewShareRecord {
        share_id,
        recipient_id,
        wrapped_share_key,
        payload_nonce,
        payload_ciphertext,
        snapshot_revision,
        selected_fields,
        snapshot_published_at,
        expires_at,
        now,
    } = new_share;
    let mut transaction = pool.begin().await?;
    // Release an expired unique owner/profile/recipient slot atomically with
    // the replacement invitation. The predicate is restricted to this exact
    // pair so a create request cannot alter unrelated grants.
    sqlx::query(
        "UPDATE profile_share_grants
         SET state = 'expired', wrapped_share_key = NULL, payload_nonce = NULL,
             payload_ciphertext = NULL
         WHERE profile_id = ? AND recipient_id = ?
           AND state IN ('pending', 'accepted')
           AND expires_at IS NOT NULL AND expires_at <= ?",
    )
    .bind(&source.id)
    .bind(recipient_id)
    .bind(now)
    .execute(&mut *transaction)
    .await?;

    let same_pair_active: bool = sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1 FROM profile_share_grants
             WHERE profile_id = ? AND recipient_id = ?
               AND (state = 'pending'
                    OR (state = 'accepted' AND recipient_removed_at IS NULL))
               AND (expires_at IS NULL OR expires_at > ?)
         )",
    )
    .bind(&source.id)
    .bind(recipient_id)
    .bind(now)
    .fetch_one(&mut *transaction)
    .await?;
    if same_pair_active {
        transaction.rollback().await?;
        return Ok(CreateShareResult::AlreadyActive);
    }

    let active_for_profile: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM profile_share_grants
         WHERE profile_id = ? AND state IN ('pending', 'accepted')
           AND recipient_removed_at IS NULL
           AND (expires_at IS NULL OR expires_at > ?)",
    )
    .bind(&source.id)
    .bind(now)
    .fetch_one(&mut *transaction)
    .await?;
    let pending_for_owner: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM profile_share_grants
         WHERE owner_id = ? AND state = 'pending'
           AND (expires_at IS NULL OR expires_at > ?)",
    )
    .bind(&source.owner_id)
    .bind(now)
    .fetch_one(&mut *transaction)
    .await?;
    let pending_for_recipient: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM profile_share_grants
         WHERE recipient_id = ? AND state = 'pending'
           AND (expires_at IS NULL OR expires_at > ?)",
    )
    .bind(recipient_id)
    .bind(now)
    .fetch_one(&mut *transaction)
    .await?;
    if active_for_profile >= 20 || pending_for_owner >= 50 || pending_for_recipient >= 50 {
        transaction.rollback().await?;
        return Ok(CreateShareResult::LimitReached);
    }

    let inserted = sqlx::query(
        "INSERT INTO profile_share_grants (
             share_id, profile_id, owner_id, recipient_id, state, permission, crypto_version,
             wrapped_share_key, payload_nonce, payload_ciphertext, snapshot_revision,
             snapshot_published_at, expires_at, selected_fields
         )
         SELECT ?, p.id, p.owner_id, ?, 'pending', 'read', 1, ?, ?, ?, ?, ?, ?, ?
         FROM profiles p
         WHERE p.id = ? AND p.owner_id = ?
           AND p.ciphertext = ? AND p.nonce = ? AND p.crypto_version = ?",
    )
    .bind(share_id)
    .bind(recipient_id)
    .bind(wrapped_share_key)
    .bind(payload_nonce)
    .bind(payload_ciphertext)
    .bind(snapshot_revision)
    .bind(snapshot_published_at)
    .bind(expires_at)
    .bind(selected_fields)
    .bind(&source.id)
    .bind(&source.owner_id)
    .bind(&source.ciphertext)
    .bind(&source.nonce)
    .bind(source.crypto_version)
    .execute(&mut *transaction)
    .await?
    .rows_affected()
        == 1;
    if !inserted {
        transaction.rollback().await?;
        return Ok(CreateShareResult::SourceChanged);
    }
    transaction.commit().await?;
    Ok(CreateShareResult::Created)
}

pub async fn list_for_profile(
    pool: &SqlitePool,
    owner_id: &str,
    profile_id: &str,
    limit: u32,
    offset: u64,
) -> Result<(Vec<ShareSummary>, bool), sqlx::Error> {
    fetch_page(
        pool,
        &format!(
            "SELECT {SHARE_SUMMARY_COLUMNS} FROM profile_share_grants
             WHERE owner_id = ? AND profile_id = ?
             ORDER BY created_at DESC, share_id ASC LIMIT ? OFFSET ?"
        ),
        owner_id,
        Some(profile_id),
        limit,
        offset,
    )
    .await
}

pub async fn list_outgoing(
    pool: &SqlitePool,
    owner_id: &str,
    limit: u32,
    offset: u64,
) -> Result<(Vec<ShareSummary>, bool), sqlx::Error> {
    fetch_page(
        pool,
        &format!(
            "SELECT {SHARE_SUMMARY_COLUMNS} FROM profile_share_grants
             WHERE owner_id = ? ORDER BY created_at DESC, share_id ASC LIMIT ? OFFSET ?"
        ),
        owner_id,
        None,
        limit,
        offset,
    )
    .await
}

pub async fn list_incoming(
    pool: &SqlitePool,
    recipient_id: &str,
    limit: u32,
    offset: u64,
) -> Result<(Vec<ShareSummary>, bool), sqlx::Error> {
    let mut rows = sqlx::query_as::<_, ShareSummary>(AssertSqlSafe(format!(
        "SELECT {SHARE_SUMMARY_COLUMNS} FROM profile_share_grants
         WHERE recipient_id = ? AND recipient_removed_at IS NULL
         ORDER BY created_at DESC, share_id ASC LIMIT ? OFFSET ?"
    )))
    .bind(recipient_id)
    .bind(i64::from(limit) + 1)
    .bind(offset as i64)
    .fetch_all(pool)
    .await?;
    let has_more = rows.len() > limit as usize;
    if has_more {
        rows.truncate(limit as usize);
    }
    Ok((rows, has_more))
}

async fn fetch_page(
    pool: &SqlitePool,
    query: &str,
    account_id: &str,
    optional_profile_id: Option<&str>,
    limit: u32,
    offset: u64,
) -> Result<(Vec<ShareSummary>, bool), sqlx::Error> {
    let mut query = sqlx::query_as::<_, ShareSummary>(AssertSqlSafe(query)).bind(account_id);
    if let Some(profile_id) = optional_profile_id {
        query = query.bind(profile_id);
    }
    let mut rows = query
        .bind(i64::from(limit) + 1)
        .bind(offset as i64)
        .fetch_all(pool)
        .await?;
    let has_more = rows.len() > limit as usize;
    if has_more {
        rows.truncate(limit as usize);
    }
    Ok((rows, has_more))
}

pub async fn find_for_owner(
    pool: &SqlitePool,
    owner_id: &str,
    share_id: &str,
) -> Result<Option<ShareRecord>, sqlx::Error> {
    sqlx::query_as::<_, ShareRecord>(AssertSqlSafe(format!(
        "SELECT {SHARE_COLUMNS} FROM profile_share_grants
         WHERE owner_id = ? AND share_id = ?"
    )))
    .bind(owner_id)
    .bind(share_id)
    .fetch_optional(pool)
    .await
}

pub async fn find_for_recipient(
    pool: &SqlitePool,
    recipient_id: &str,
    share_id: &str,
) -> Result<Option<ShareRecord>, sqlx::Error> {
    sqlx::query_as::<_, ShareRecord>(AssertSqlSafe(format!(
        "SELECT {SHARE_COLUMNS} FROM profile_share_grants
         WHERE recipient_id = ? AND share_id = ?"
    )))
    .bind(recipient_id)
    .bind(share_id)
    .fetch_optional(pool)
    .await
}

pub async fn expire_for_owner(
    pool: &SqlitePool,
    owner_id: &str,
    share_id: &str,
    now: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE profile_share_grants
         SET state = 'expired', wrapped_share_key = NULL, payload_nonce = NULL,
             payload_ciphertext = NULL
         WHERE share_id = ? AND owner_id = ? AND state IN ('pending', 'accepted')
           AND expires_at IS NOT NULL AND expires_at <= ?",
    )
    .bind(share_id)
    .bind(owner_id)
    .bind(now)
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn expire_for_recipient(
    pool: &SqlitePool,
    recipient_id: &str,
    share_id: &str,
    now: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE profile_share_grants
         SET state = 'expired', wrapped_share_key = NULL, payload_nonce = NULL,
             payload_ciphertext = NULL
         WHERE share_id = ? AND recipient_id = ? AND state IN ('pending', 'accepted')
           AND expires_at IS NOT NULL AND expires_at <= ?",
    )
    .bind(share_id)
    .bind(recipient_id)
    .bind(now)
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn accept(
    pool: &SqlitePool,
    recipient_id: &str,
    share_id: &str,
    now: &str,
) -> Result<bool, sqlx::Error> {
    expire_for_recipient(pool, recipient_id, share_id, now).await?;
    let affected = sqlx::query(
        "UPDATE profile_share_grants
         SET state = 'accepted', accepted_at = ?
         WHERE share_id = ? AND recipient_id = ? AND state = 'pending'
           AND (expires_at IS NULL OR expires_at > ?)",
    )
    .bind(now)
    .bind(share_id)
    .bind(recipient_id)
    .bind(now)
    .execute(pool)
    .await?
    .rows_affected();
    Ok(affected == 1)
}

pub async fn decline(
    pool: &SqlitePool,
    recipient_id: &str,
    share_id: &str,
    now: &str,
) -> Result<bool, sqlx::Error> {
    expire_for_recipient(pool, recipient_id, share_id, now).await?;
    let affected = sqlx::query(
        "UPDATE profile_share_grants
         SET state = 'declined', declined_at = ?, wrapped_share_key = NULL,
             payload_nonce = NULL, payload_ciphertext = NULL
         WHERE share_id = ? AND recipient_id = ? AND state = 'pending'
           AND (expires_at IS NULL OR expires_at > ?)",
    )
    .bind(now)
    .bind(share_id)
    .bind(recipient_id)
    .bind(now)
    .execute(pool)
    .await?
    .rows_affected();
    Ok(affected == 1)
}

pub async fn revoke(
    pool: &SqlitePool,
    owner_id: &str,
    share_id: &str,
    now: &str,
) -> Result<bool, sqlx::Error> {
    expire_for_owner(pool, owner_id, share_id, now).await?;
    let affected = sqlx::query(
        "UPDATE profile_share_grants
         SET state = 'revoked', revoked_at = ?, wrapped_share_key = NULL,
             payload_nonce = NULL, payload_ciphertext = NULL
         WHERE share_id = ? AND owner_id = ? AND state IN ('pending', 'accepted')
           AND recipient_removed_at IS NULL
           AND (expires_at IS NULL OR expires_at > ?)",
    )
    .bind(now)
    .bind(share_id)
    .bind(owner_id)
    .bind(now)
    .execute(pool)
    .await?
    .rows_affected();
    Ok(affected == 1)
}

pub async fn remove_received(
    pool: &SqlitePool,
    recipient_id: &str,
    share_id: &str,
    now: &str,
) -> Result<bool, sqlx::Error> {
    expire_for_recipient(pool, recipient_id, share_id, now).await?;
    let affected = sqlx::query(
        "UPDATE profile_share_grants
         SET recipient_removed_at = ?, wrapped_share_key = NULL,
             payload_nonce = NULL, payload_ciphertext = NULL
         WHERE share_id = ? AND recipient_id = ? AND state = 'accepted'
           AND recipient_removed_at IS NULL
           AND (expires_at IS NULL OR expires_at > ?)",
    )
    .bind(now)
    .bind(share_id)
    .bind(recipient_id)
    .bind(now)
    .execute(pool)
    .await?
    .rows_affected();
    Ok(affected == 1)
}

pub async fn refresh_if_current(
    pool: &SqlitePool,
    source: &StoredProfile,
    refresh: ShareRefresh<'_>,
) -> Result<bool, sqlx::Error> {
    let ShareRefresh {
        owner_id,
        share_id,
        expected_snapshot_revision,
        new_snapshot_revision,
        wrapped_share_key,
        payload_nonce,
        payload_ciphertext,
        published_at,
        now,
    } = refresh;
    expire_for_owner(pool, owner_id, share_id, now).await?;
    let mut transaction = pool.begin().await?;
    let affected = sqlx::query(
        "UPDATE profile_share_grants
         SET wrapped_share_key = ?, payload_nonce = ?, payload_ciphertext = ?,
             snapshot_revision = ?, snapshot_published_at = ?
         WHERE share_id = ? AND owner_id = ? AND profile_id = ?
           AND state IN ('pending', 'accepted') AND recipient_removed_at IS NULL
           AND snapshot_revision = ? AND (expires_at IS NULL OR expires_at > ?)
           AND EXISTS (
             SELECT 1 FROM profiles p
             WHERE p.id = ? AND p.owner_id = ?
               AND p.ciphertext = ? AND p.nonce = ? AND p.crypto_version = ?
           )",
    )
    .bind(wrapped_share_key)
    .bind(payload_nonce)
    .bind(payload_ciphertext)
    .bind(new_snapshot_revision)
    .bind(published_at)
    .bind(share_id)
    .bind(owner_id)
    .bind(&source.id)
    .bind(expected_snapshot_revision)
    .bind(now)
    .bind(&source.id)
    .bind(&source.owner_id)
    .bind(&source.ciphertext)
    .bind(&source.nonce)
    .bind(source.crypto_version)
    .execute(&mut *transaction)
    .await?
    .rows_affected();
    if affected == 1 {
        transaction.commit().await?;
        Ok(true)
    } else {
        transaction.rollback().await?;
        Ok(false)
    }
}

pub async fn find_accepted_payload(
    pool: &SqlitePool,
    recipient_id: &str,
    share_id: &str,
    now: &str,
) -> Result<Option<AcceptedSharePayload>, sqlx::Error> {
    expire_for_recipient(pool, recipient_id, share_id, now).await?;
    sqlx::query_as::<_, AcceptedSharePayload>(
        "SELECT s.share_id, s.profile_id, s.owner_id, s.recipient_id, s.permission,
                s.crypto_version, s.wrapped_share_key, s.payload_nonce,
                s.payload_ciphertext, s.snapshot_revision, s.selected_fields,
                s.snapshot_published_at, s.expires_at, a.username AS owner_username
         FROM profile_share_grants s
         JOIN accounts a ON a.id = s.owner_id
         JOIN profiles p ON p.id = s.profile_id AND p.owner_id = s.owner_id
         WHERE s.share_id = ? AND s.recipient_id = ? AND s.state = 'accepted'
           AND s.recipient_removed_at IS NULL
           AND (s.expires_at IS NULL OR s.expires_at > ?)",
    )
    .bind(share_id)
    .bind(recipient_id)
    .bind(now)
    .fetch_optional(pool)
    .await
}

pub async fn sharing_counts(
    pool: &SqlitePool,
    account_id: &str,
    now: &str,
) -> Result<(u32, u32), sqlx::Error> {
    let outgoing: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM profile_share_grants
         WHERE owner_id = ? AND state IN ('pending', 'accepted')
           AND recipient_removed_at IS NULL AND (expires_at IS NULL OR expires_at > ?)",
    )
    .bind(account_id)
    .bind(now)
    .fetch_one(pool)
    .await?;
    let incoming: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM profile_share_grants
         WHERE recipient_id = ? AND state IN ('pending', 'accepted')
           AND recipient_removed_at IS NULL AND (expires_at IS NULL OR expires_at > ?)",
    )
    .bind(account_id)
    .bind(now)
    .fetch_one(pool)
    .await?;
    Ok((outgoing.max(0) as u32, incoming.max(0) as u32))
}
