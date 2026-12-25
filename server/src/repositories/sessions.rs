use sqlx::{Row, SqlitePool};

pub struct SessionAccount {
    pub id: String,
    pub username: String,
}

pub async fn create_rotating(
    pool: &SqlitePool,
    previous_token_hash: Option<&str>,
    token_hash: &str,
    account: &super::accounts::Account,
    replacement_hash: Option<&str>,
    absolute_ttl_seconds: u64,
    idle_ttl_seconds: u64,
) -> Result<bool, sqlx::Error> {
    let mut transaction = pool.begin().await?;
    let operation = async {
        sqlx::query(
            "DELETE FROM sessions
             WHERE expires_at <= strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
                OR created_at <= strftime('%Y-%m-%dT%H:%M:%fZ', 'now', ?)",
        )
        .bind(format!("-{absolute_ttl_seconds} seconds"))
        .execute(&mut *transaction)
        .await?;

        if let Some(previous_token_hash) = previous_token_hash {
            sqlx::query("DELETE FROM sessions WHERE token_hash = ?")
                .bind(previous_token_hash)
                .execute(&mut *transaction)
                .await?;
        }

        let sqlite_modifier = format!("+{idle_ttl_seconds} seconds");
        let inserted = sqlx::query(
            "INSERT INTO sessions (token_hash, account_id, expires_at)
             SELECT ?, id, strftime('%Y-%m-%dT%H:%M:%fZ', 'now', ?)
             FROM accounts WHERE id = ? AND password_hash = ?",
        )
        .bind(token_hash)
        .bind(sqlite_modifier)
        .bind(&account.id)
        .bind(&account.password_hash)
        .execute(&mut *transaction)
        .await?;
        if inserted.rows_affected() == 0 {
            return Ok(false);
        }
        if let Some(hash) = replacement_hash {
            sqlx::query("UPDATE accounts SET password_hash = ? WHERE id = ?")
                .bind(hash)
                .bind(&account.id)
                .execute(&mut *transaction)
                .await?;
        }
        Ok::<bool, sqlx::Error>(true)
    }
    .await;

    match operation {
        Ok(true) => {
            transaction.commit().await?;
            Ok(true)
        }
        other => {
            transaction.rollback().await?;
            other
        }
    }
}

pub async fn find_account_for_token(
    pool: &SqlitePool,
    token_hash: &str,
    absolute_ttl_seconds: u64,
    idle_ttl_seconds: u64,
) -> Result<Option<SessionAccount>, sqlx::Error> {
    let mut transaction = pool.begin().await?;
    let touched = sqlx::query(
        "UPDATE sessions
         SET expires_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now', ?)
         WHERE token_hash = ?
           AND expires_at > strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
           AND created_at > strftime('%Y-%m-%dT%H:%M:%fZ', 'now', ?)",
    )
    .bind(format!("+{idle_ttl_seconds} seconds"))
    .bind(token_hash)
    .bind(format!("-{absolute_ttl_seconds} seconds"))
    .execute(&mut *transaction)
    .await?;

    if touched.rows_affected() == 0 {
        transaction.commit().await?;
        return Ok(None);
    }

    let row = sqlx::query(
        "SELECT a.id, a.username
         FROM sessions AS s
          JOIN accounts AS a ON a.id = s.account_id
         WHERE s.token_hash = ?
           AND s.expires_at > strftime('%Y-%m-%dT%H:%M:%fZ', 'now')",
    )
    .bind(token_hash)
    .fetch_optional(&mut *transaction)
    .await?;

    transaction.commit().await?;
    row.map(|row| {
        Ok(SessionAccount {
            id: row.try_get("id")?,
            username: row.try_get("username")?,
        })
    })
    .transpose()
}

pub async fn remaining_absolute_lifetime(
    pool: &SqlitePool,
    token_hash: &str,
    account_id: &str,
    absolute_ttl_seconds: u64,
) -> Result<Option<u64>, sqlx::Error> {
    let seconds: Option<i64> = sqlx::query_scalar(
        "SELECT CAST(
                    julianday(created_at) * 86400.0 + ?
                    - julianday('now') * 86400.0
                AS INTEGER)
         FROM sessions
         WHERE token_hash = ?
           AND account_id = ?
           AND expires_at > strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
           AND created_at > strftime('%Y-%m-%dT%H:%M:%fZ', 'now', ?)",
    )
    .bind(absolute_ttl_seconds as i64)
    .bind(token_hash)
    .bind(account_id)
    .bind(format!("-{absolute_ttl_seconds} seconds"))
    .fetch_optional(pool)
    .await?;

    Ok(seconds
        .filter(|seconds| *seconds > 0)
        .map(|seconds| seconds as u64))
}

pub async fn delete_by_hash(pool: &SqlitePool, token_hash: &str) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM sessions WHERE token_hash = ?")
        .bind(token_hash)
        .execute(pool)
        .await?;
    Ok(())
}

pub async fn delete_all_for_account(
    pool: &SqlitePool,
    account_id: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM sessions WHERE account_id = ?")
        .bind(account_id)
        .execute(pool)
        .await?;
    Ok(())
}
