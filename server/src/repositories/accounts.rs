use sqlx::{Row, SqlitePool};

pub struct Account {
    pub id: String,
    pub username: String,
    pub password_hash: String,
}

#[derive(Debug, Clone)]
pub struct PasswordKeyEnvelope {
    pub wrapped_key: Vec<u8>,
    pub crypto_version: i64,
    pub kdf_profile: i64,
}

#[derive(Debug, Clone)]
pub struct RecoveryKeyEnvelope {
    pub wrapped_key: Vec<u8>,
    pub crypto_version: i64,
}

#[derive(Debug, Clone)]
pub struct AccountSharingKey {
    pub public_key: Vec<u8>,
    pub private_key_envelope: Vec<u8>,
    pub crypto_version: i64,
}

pub struct NewAccountKeyEnvelopes<'a> {
    pub account_id: &'a str,
    pub username: &'a str,
    pub password_hash: &'a str,
    pub password_wrapped_key: &'a [u8],
    pub recovery_wrapped_key: &'a [u8],
    pub sharing_public_key: &'a [u8],
    pub sharing_private_key_envelope: &'a [u8],
}

pub async fn find_by_username(
    pool: &SqlitePool,
    username: &str,
) -> Result<Option<Account>, sqlx::Error> {
    let row = sqlx::query(
        "SELECT id, username, password_hash
         FROM accounts
         WHERE username = ?",
    )
    .bind(username)
    .fetch_optional(pool)
    .await?;

    row.map(|row| {
        Ok(Account {
            id: row.try_get("id")?,
            username: row.try_get("username")?,
            password_hash: row.try_get("password_hash")?,
        })
    })
    .transpose()
}

pub async fn find_by_id(
    pool: &SqlitePool,
    account_id: &str,
) -> Result<Option<Account>, sqlx::Error> {
    let row = sqlx::query(
        "SELECT id, username, password_hash
         FROM accounts
         WHERE id = ?",
    )
    .bind(account_id)
    .fetch_optional(pool)
    .await?;

    row.map(|row| {
        Ok(Account {
            id: row.try_get("id")?,
            username: row.try_get("username")?,
            password_hash: row.try_get("password_hash")?,
        })
    })
    .transpose()
}

pub async fn find_sharing_key(
    pool: &SqlitePool,
    account_id: &str,
) -> Result<Option<AccountSharingKey>, sqlx::Error> {
    let row = sqlx::query(
        "SELECT public_key, private_key_envelope, crypto_version
         FROM account_sharing_keys WHERE account_id = ?",
    )
    .bind(account_id)
    .fetch_optional(pool)
    .await?;

    row.map(|row| {
        Ok(AccountSharingKey {
            public_key: row.try_get("public_key")?,
            private_key_envelope: row.try_get("private_key_envelope")?,
            crypto_version: row.try_get("crypto_version")?,
        })
    })
    .transpose()
}

/// Insert a generated recipient key only if no concurrent unlock has already
/// initialized this account. Callers must reload and validate the winner.
pub async fn insert_sharing_key_if_absent(
    pool: &SqlitePool,
    account_id: &str,
    public_key: &[u8],
    private_key_envelope: &[u8],
) -> Result<bool, sqlx::Error> {
    let inserted = sqlx::query(
        "INSERT INTO account_sharing_keys
         (account_id, crypto_version, public_key, private_key_envelope)
         VALUES (?, 1, ?, ?)
         ON CONFLICT(account_id) DO NOTHING",
    )
    .bind(account_id)
    .bind(public_key)
    .bind(private_key_envelope)
    .execute(pool)
    .await?
    .rows_affected()
        == 1;
    Ok(inserted)
}

pub async fn find_password_key_envelope(
    pool: &SqlitePool,
    account_id: &str,
) -> Result<Option<PasswordKeyEnvelope>, sqlx::Error> {
    let row = sqlx::query(
        "SELECT wrapped_key, crypto_version, kdf_profile
         FROM password_key_envelopes
         WHERE account_id = ?",
    )
    .bind(account_id)
    .fetch_optional(pool)
    .await?;

    row.map(|row| {
        Ok(PasswordKeyEnvelope {
            wrapped_key: row.try_get("wrapped_key")?,
            crypto_version: row.try_get("crypto_version")?,
            kdf_profile: row.try_get("kdf_profile")?,
        })
    })
    .transpose()
}

pub async fn has_recovery_envelope(
    pool: &SqlitePool,
    account_id: &str,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM recovery_envelopes WHERE account_id = ?)")
        .bind(account_id)
        .fetch_one(pool)
        .await
}

pub async fn find_recovery_envelope(
    pool: &SqlitePool,
    account_id: &str,
) -> Result<Option<RecoveryKeyEnvelope>, sqlx::Error> {
    let row = sqlx::query(
        "SELECT wrapped_key, crypto_version
         FROM recovery_envelopes
         WHERE account_id = ?",
    )
    .bind(account_id)
    .fetch_optional(pool)
    .await?;

    row.map(|row| {
        Ok(RecoveryKeyEnvelope {
            wrapped_key: row.try_get("wrapped_key")?,
            crypto_version: row.try_get("crypto_version")?,
        })
    })
    .transpose()
}

pub async fn create_with_key_envelopes(
    pool: &SqlitePool,
    account: NewAccountKeyEnvelopes<'_>,
) -> Result<(), sqlx::Error> {
    let NewAccountKeyEnvelopes {
        account_id,
        username,
        password_hash,
        password_wrapped_key,
        recovery_wrapped_key,
        sharing_public_key,
        sharing_private_key_envelope,
    } = account;
    let mut transaction = pool.begin().await?;
    let operation = async {
        sqlx::query("INSERT INTO accounts (id, username, password_hash) VALUES (?, ?, ?)")
            .bind(account_id)
            .bind(username)
            .bind(password_hash)
            .execute(&mut *transaction)
            .await?;

        sqlx::query("INSERT INTO recovery_envelopes (account_id, wrapped_key) VALUES (?, ?)")
            .bind(account_id)
            .bind(recovery_wrapped_key)
            .execute(&mut *transaction)
            .await?;

        sqlx::query(
            "INSERT INTO password_key_envelopes
             (account_id, wrapped_key, crypto_version, kdf_profile)
             VALUES (?, ?, ?, ?)",
        )
        .bind(account_id)
        .bind(password_wrapped_key)
        .bind(i64::from(
            crate::security::key_envelope::PASSWORD_ENVELOPE_VERSION,
        ))
        .bind(i64::from(
            crate::security::key_envelope::PASSWORD_KDF_PROFILE,
        ))
        .execute(&mut *transaction)
        .await?;

        sqlx::query(
            "INSERT INTO account_sharing_keys
             (account_id, crypto_version, public_key, private_key_envelope)
             VALUES (?, 1, ?, ?)",
        )
        .bind(account_id)
        .bind(sharing_public_key)
        .bind(sharing_private_key_envelope)
        .execute(&mut *transaction)
        .await?;

        Ok::<(), sqlx::Error>(())
    }
    .await;

    if let Err(error) = operation {
        if transaction.rollback().await.is_err() {
            tracing::error!("Account and key-envelope creation rollback failed");
        }
        return Err(error);
    }

    transaction.commit().await
}

/// Atomically replace both password-based credentials and revoke all sessions.
/// Conditional updates make concurrent changes fail rather than overwrite newer
/// credentials.
pub async fn change_password_and_revoke_sessions(
    pool: &SqlitePool,
    account_id: &str,
    expected_password_hash: &str,
    replacement_password_hash: &str,
    expected_wrapped_key: &[u8],
    replacement_wrapped_key: &[u8],
) -> Result<bool, sqlx::Error> {
    replace_credentials(
        pool,
        account_id,
        expected_password_hash,
        replacement_password_hash,
        Some(expected_wrapped_key),
        replacement_wrapped_key,
        None,
    )
    .await
}

pub(crate) async fn reset_password_and_revoke_sessions(
    pool: &SqlitePool,
    observed: &super::recovery::Snapshot,
    replacement_hash: &str,
    replacement_key: &[u8],
) -> Result<bool, sqlx::Error> {
    replace_credentials(
        pool,
        &observed.id,
        &observed.password_hash,
        replacement_hash,
        observed.password_envelope.as_deref(),
        replacement_key,
        Some(&observed.recovery_envelope),
    )
    .await
}

async fn replace_credentials(
    pool: &SqlitePool,
    account_id: &str,
    expected_password_hash: &str,
    replacement_password_hash: &str,
    expected_wrapped_key: Option<&[u8]>,
    replacement_wrapped_key: &[u8],
    expected_recovery_envelope: Option<&[u8]>,
) -> Result<bool, sqlx::Error> {
    let mut transaction = pool.begin().await?;
    let account_update = sqlx::query(
        "UPDATE accounts
         SET password_hash = ?
         WHERE id = ? AND password_hash = ?
           AND (? IS NULL OR EXISTS (
             SELECT 1 FROM recovery_envelopes r WHERE r.account_id = accounts.id
             AND r.crypto_version = 1 AND r.wrapped_key = ?
           ))",
    )
    .bind(replacement_password_hash)
    .bind(account_id)
    .bind(expected_password_hash)
    .bind(expected_recovery_envelope)
    .bind(expected_recovery_envelope)
    .execute(&mut *transaction)
    .await?;

    if account_update.rows_affected() != 1 {
        transaction.rollback().await?;
        return Ok(false);
    }

    let envelope_update = if let Some(expected_key) = expected_wrapped_key {
        sqlx::query(
            "UPDATE password_key_envelopes
         SET wrapped_key = ?, crypto_version = ?, kdf_profile = ?,
             updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
         WHERE account_id = ? AND wrapped_key = ?
           AND crypto_version = ? AND kdf_profile = ?",
        )
        .bind(replacement_wrapped_key)
        .bind(i64::from(
            crate::security::key_envelope::PASSWORD_ENVELOPE_VERSION,
        ))
        .bind(i64::from(
            crate::security::key_envelope::PASSWORD_KDF_PROFILE,
        ))
        .bind(account_id)
        .bind(expected_key)
        .bind(i64::from(
            crate::security::key_envelope::PASSWORD_ENVELOPE_VERSION,
        ))
        .bind(i64::from(
            crate::security::key_envelope::PASSWORD_KDF_PROFILE,
        ))
        .execute(&mut *transaction)
        .await?
    } else {
        // Only an authenticated PVRE reset may initialize a recovery-only account.
        sqlx::query(
            "INSERT INTO password_key_envelopes (account_id, wrapped_key)
             VALUES (?, ?) ON CONFLICT(account_id) DO NOTHING",
        )
        .bind(account_id)
        .bind(replacement_wrapped_key)
        .execute(&mut *transaction)
        .await?
    };

    if envelope_update.rows_affected() != 1 {
        transaction.rollback().await?;
        return Ok(false);
    }

    sqlx::query("DELETE FROM sessions WHERE account_id = ?")
        .bind(account_id)
        .execute(&mut *transaction)
        .await?;
    transaction.commit().await?;
    Ok(true)
}

pub async fn replace_password_hash_if_current(
    pool: &SqlitePool,
    account_id: &str,
    current_hash: &str,
    replacement_hash: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE accounts
         SET password_hash = ?
         WHERE id = ? AND password_hash = ?",
    )
    .bind(replacement_hash)
    .bind(account_id)
    .bind(current_hash)
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn create_with_recovery_envelope(
    pool: &SqlitePool,
    account_id: &str,
    username: &str,
    password_hash: &str,
    wrapped_key: &[u8],
) -> Result<(), sqlx::Error> {
    let mut transaction = pool.begin().await?;
    let operation = async {
        sqlx::query("INSERT INTO accounts (id, username, password_hash) VALUES (?, ?, ?)")
            .bind(account_id)
            .bind(username)
            .bind(password_hash)
            .execute(&mut *transaction)
            .await?;

        sqlx::query("INSERT INTO recovery_envelopes (account_id, wrapped_key) VALUES (?, ?)")
            .bind(account_id)
            .bind(wrapped_key)
            .execute(&mut *transaction)
            .await?;

        Ok::<(), sqlx::Error>(())
    }
    .await;

    if let Err(error) = operation {
        if transaction.rollback().await.is_err() {
            tracing::error!("Account creation rollback failed");
        }
        return Err(error);
    }

    transaction.commit().await
}
