use sqlx::{FromRow, SqlitePool};

#[derive(Debug, FromRow)]
pub struct StoredProfile {
    pub id: String,
    pub owner_id: String,
    pub ciphertext: Vec<u8>,
    pub nonce: Vec<u8>,
    pub crypto_version: i64,
    pub created_at: String,
    pub updated_at: String,
}

pub struct ProfileReplacement<'a> {
    pub owner_id: &'a str,
    pub profile_id: &'a str,
    pub expected_ciphertext: &'a [u8],
    pub expected_nonce: &'a [u8],
    pub expected_crypto_version: i64,
    pub ciphertext: &'a [u8],
    pub nonce: &'a [u8],
    pub crypto_version: i64,
    pub updated_at: &'a str,
}

pub async fn database_now(pool: &SqlitePool) -> Result<String, sqlx::Error> {
    sqlx::query_scalar("SELECT strftime('%Y-%m-%dT%H:%M:%fZ', 'now')")
        .fetch_one(pool)
        .await
}

pub async fn insert(
    pool: &SqlitePool,
    id: &str,
    owner_id: &str,
    ciphertext: &[u8],
    nonce: &[u8],
    crypto_version: i64,
    timestamp: &str,
) -> Result<(), sqlx::Error> {
    let mut transaction = pool.begin().await?;
    sqlx::query(
        "INSERT INTO profiles
         (id, owner_id, ciphertext, nonce, crypto_version, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(id)
    .bind(owner_id)
    .bind(ciphertext)
    .bind(nonce)
    .bind(crypto_version)
    .bind(timestamp)
    .bind(timestamp)
    .execute(&mut *transaction)
    .await?;
    transaction.commit().await
}

pub async fn find(
    pool: &SqlitePool,
    owner_id: &str,
    profile_id: &str,
) -> Result<Option<StoredProfile>, sqlx::Error> {
    sqlx::query_as::<_, StoredProfile>(
        "SELECT id, owner_id, ciphertext, nonce, crypto_version, created_at, updated_at
         FROM profiles
         WHERE owner_id = ? AND id = ?",
    )
    .bind(owner_id)
    .bind(profile_id)
    .fetch_optional(pool)
    .await
}

pub async fn list(
    pool: &SqlitePool,
    owner_id: &str,
    limit: u32,
    offset: u64,
) -> Result<(Vec<StoredProfile>, bool), sqlx::Error> {
    let mut rows = sqlx::query_as::<_, StoredProfile>(
        "SELECT id, owner_id, ciphertext, nonce, crypto_version, created_at, updated_at
         FROM profiles
         WHERE owner_id = ?
         ORDER BY updated_at DESC, id ASC
         LIMIT ? OFFSET ?",
    )
    .bind(owner_id)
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

pub async fn scan_after_id(
    pool: &SqlitePool,
    owner_id: &str,
    after_id: &str,
    limit: u32,
) -> Result<(Vec<StoredProfile>, bool), sqlx::Error> {
    let mut rows = sqlx::query_as::<_, StoredProfile>(
        "SELECT id, owner_id, ciphertext, nonce, crypto_version, created_at, updated_at
         FROM profiles
         WHERE owner_id = ? AND id > ?
         ORDER BY id ASC
         LIMIT ?",
    )
    .bind(owner_id)
    .bind(after_id)
    .bind(i64::from(limit) + 1)
    .fetch_all(pool)
    .await?;
    let has_more = rows.len() > limit as usize;
    if has_more {
        rows.truncate(limit as usize);
    }
    Ok((rows, has_more))
}

pub async fn count_for_owner(pool: &SqlitePool, owner_id: &str) -> Result<u64, sqlx::Error> {
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM profiles WHERE owner_id = ?")
        .bind(owner_id)
        .fetch_one(pool)
        .await?;
    Ok(count.max(0) as u64)
}

pub async fn replace_if_current(
    pool: &SqlitePool,
    replacement: ProfileReplacement<'_>,
) -> Result<bool, sqlx::Error> {
    let ProfileReplacement {
        owner_id,
        profile_id,
        expected_ciphertext,
        expected_nonce,
        expected_crypto_version,
        ciphertext,
        nonce,
        crypto_version,
        updated_at,
    } = replacement;
    let mut transaction = pool.begin().await?;
    let changed = sqlx::query(
        "UPDATE profiles
         SET ciphertext = ?, nonce = ?, crypto_version = ?, updated_at = ?
         WHERE owner_id = ? AND id = ? AND ciphertext = ? AND nonce = ?
           AND crypto_version = ?",
    )
    .bind(ciphertext)
    .bind(nonce)
    .bind(crypto_version)
    .bind(updated_at)
    .bind(owner_id)
    .bind(profile_id)
    .bind(expected_ciphertext)
    .bind(expected_nonce)
    .bind(expected_crypto_version)
    .execute(&mut *transaction)
    .await?
    .rows_affected()
        == 1;
    if changed {
        transaction.commit().await?;
    } else {
        transaction.rollback().await?;
    }
    Ok(changed)
}

pub async fn delete_if_current(
    pool: &SqlitePool,
    owner_id: &str,
    profile_id: &str,
    expected_ciphertext: &[u8],
    expected_nonce: &[u8],
    expected_crypto_version: i64,
) -> Result<bool, sqlx::Error> {
    let mut transaction = pool.begin().await?;
    let deleted = sqlx::query(
        "DELETE FROM profiles
         WHERE owner_id = ? AND id = ? AND ciphertext = ? AND nonce = ?
           AND crypto_version = ?",
    )
    .bind(owner_id)
    .bind(profile_id)
    .bind(expected_ciphertext)
    .bind(expected_nonce)
    .bind(expected_crypto_version)
    .execute(&mut *transaction)
    .await?
    .rows_affected()
        == 1;
    if deleted {
        transaction.commit().await?;
    } else {
        transaction.rollback().await?;
    }
    Ok(deleted)
}
