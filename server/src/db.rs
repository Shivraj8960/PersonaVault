use crate::config::Config;
use sqlx::{
    SqlitePool,
    sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions},
};
use std::{
    fs, io,
    path::{Path, PathBuf},
    time::Duration,
};

#[derive(Debug)]
pub enum DatabaseError {
    Filesystem,
    Connection,
    Migration,
    Configuration,
}

impl std::fmt::Display for DatabaseError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let message = match self {
            Self::Filesystem => "database filesystem setup failed",
            Self::Connection => "database connection setup failed",
            Self::Migration => "database migration failed",
            Self::Configuration => "database connection settings could not be verified",
        };
        formatter.write_str(message)
    }
}

impl std::error::Error for DatabaseError {}

pub async fn initialize(config: &Config) -> Result<SqlitePool, DatabaseError> {
    prepare_database_path(config.database_path()).map_err(|_| DatabaseError::Filesystem)?;

    let options = SqliteConnectOptions::new()
        .filename(config.database_path())
        .create_if_missing(true)
        .foreign_keys(true)
        .journal_mode(SqliteJournalMode::Wal)
        .busy_timeout(config.busy_timeout());

    let pool = SqlitePoolOptions::new()
        .max_connections(config.max_connections())
        .acquire_timeout(Duration::from_secs(10))
        .connect_with(options)
        .await
        .map_err(|_| DatabaseError::Connection)?;

    sqlx::migrate!("./migrations")
        .run(&pool)
        .await
        .map_err(|_| DatabaseError::Migration)?;

    let foreign_keys: i64 = sqlx::query_scalar("PRAGMA foreign_keys")
        .fetch_one(&pool)
        .await
        .map_err(|_| DatabaseError::Configuration)?;
    let journal_mode: String = sqlx::query_scalar("PRAGMA journal_mode")
        .fetch_one(&pool)
        .await
        .map_err(|_| DatabaseError::Configuration)?;
    if foreign_keys != 1 || !journal_mode.eq_ignore_ascii_case("wal") {
        return Err(DatabaseError::Configuration);
    }

    secure_file(config.database_path()).map_err(|_| DatabaseError::Filesystem)?;
    for suffix in ["-wal", "-shm"] {
        let mut sidecar = config.database_path().as_os_str().to_owned();
        sidecar.push(suffix);
        secure_existing_file(Path::new(&sidecar)).map_err(|_| DatabaseError::Filesystem)?;
    }

    Ok(pool)
}

fn prepare_database_path(path: &Path) -> io::Result<()> {
    let parent = path.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "database path must have a parent directory",
        )
    })?;
    create_private_directories(parent)?;
    ensure_private_directory(parent)?;

    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "database path is not a regular file",
            ));
        }
        Ok(_) => secure_file(path)?,
        Err(error) if error.kind() == io::ErrorKind::NotFound => create_private_file(path)?,
        Err(error) => return Err(error),
    }

    Ok(())
}

fn ensure_private_directory(path: &Path) -> io::Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "database parent is not a real directory",
        ));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "database parent directory is accessible by other users",
            ));
        }
    }
    Ok(())
}

fn create_private_directories(path: &Path) -> io::Result<()> {
    let mut missing = Vec::<PathBuf>::new();
    let mut current = Some(path);

    while let Some(directory) = current {
        match fs::symlink_metadata(directory) {
            Ok(metadata) => {
                if metadata.file_type().is_symlink() || !metadata.is_dir() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "database parent is not a real directory",
                    ));
                }
                break;
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                missing.push(directory.to_path_buf());
                current = directory.parent();
            }
            Err(error) => return Err(error),
        }
    }

    for directory in missing.into_iter().rev() {
        match fs::create_dir(&directory) {
            Ok(()) => set_private_permissions(&directory, 0o700)?,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                let metadata = fs::symlink_metadata(&directory)?;
                if metadata.file_type().is_symlink() || !metadata.is_dir() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "database parent is not a real directory",
                    ));
                }
            }
            Err(error) => return Err(error),
        }
    }

    Ok(())
}

fn create_private_file(path: &Path) -> io::Result<()> {
    use std::fs::OpenOptions;

    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }

    match options.open(path) {
        Ok(file) => {
            drop(file);
            secure_file(path)
        }
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            let metadata = fs::symlink_metadata(path)?;
            if metadata.file_type().is_symlink() || !metadata.is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "database path is not a regular file",
                ));
            }
            secure_file(path)
        }
        Err(error) => Err(error),
    }
}

fn secure_existing_file(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => Err(
            io::Error::new(io::ErrorKind::InvalidInput, "invalid SQLite sidecar file"),
        ),
        Ok(_) => secure_file(path),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

fn secure_file(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

fn set_private_permissions(path: &Path, mode: u32) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    }
    #[cfg(not(unix))]
    {
        let _ = (path, mode);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use std::{collections::HashMap, path::PathBuf};
    use uuid::Uuid;

    fn temporary_database_path() -> PathBuf {
        std::env::temp_dir()
            .join(format!("personavault-db-test-{}", Uuid::new_v4()))
            .join("synthetic.sqlite3")
    }

    fn config(path: &Path) -> Config {
        let mut values = HashMap::new();
        values.insert(
            "PERSONAVAULT_DATABASE_PATH".to_owned(),
            path.to_string_lossy().into_owned(),
        );
        Config::from_values(&values).expect("test database configuration should be valid")
    }

    fn remove_database(path: &Path) {
        for suffix in ["", "-wal", "-shm"] {
            let mut target = path.as_os_str().to_owned();
            target.push(suffix);
            let _ = fs::remove_file(target);
        }
        if let Some(parent) = path.parent() {
            let _ = fs::remove_dir(parent);
        }
    }

    #[tokio::test]
    async fn initializes_migrations_and_enforces_sqlite_pragmas() {
        let path = temporary_database_path();
        let pool = initialize(&config(&path))
            .await
            .expect("synthetic database should initialize");

        let migrations: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM _sqlx_migrations WHERE success = 1")
                .fetch_one(&pool)
                .await
                .expect("migration history should exist");
        let foreign_keys: i64 = sqlx::query_scalar("PRAGMA foreign_keys")
            .fetch_one(&pool)
            .await
            .expect("foreign-key pragma should be queryable");
        let journal_mode: String = sqlx::query_scalar("PRAGMA journal_mode")
            .fetch_one(&pool)
            .await
            .expect("journal mode should be queryable");

        assert_eq!(migrations, 5);
        assert_eq!(foreign_keys, 1);
        assert_eq!(journal_mode.to_ascii_lowercase(), "wal");

        pool.close().await;
        remove_database(&path);
    }

    #[tokio::test]
    async fn rerunning_migrations_is_compatible_and_preserves_schema() {
        let path = temporary_database_path();
        let pool = initialize(&config(&path))
            .await
            .expect("synthetic database should initialize");

        sqlx::migrate!("./migrations")
            .run(&pool)
            .await
            .expect("applied migrations should be a no-op");
        let table_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name IN
             ('accounts', 'profiles', 'profile_shares', 'recovery_envelopes', 'sessions',
               'password_key_envelopes', 'account_sharing_keys', 'profile_share_grants')",
        )
        .fetch_one(&pool)
        .await
        .expect("schema should be queryable");

        assert_eq!(table_count, 8);

        pool.close().await;
        remove_database(&path);
    }

    #[tokio::test]
    async fn sharing_migrations_preserve_legacy_rows_and_create_empty_new_tables() {
        let path = temporary_database_path();
        prepare_database_path(&path).unwrap();
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(
                SqliteConnectOptions::new()
                    .filename(&path)
                    .create_if_missing(true)
                    .foreign_keys(true),
            )
            .await
            .unwrap();
        for migration in [
            include_str!("../migrations/0001_initial.sql"),
            include_str!("../migrations/0002_sessions.sql"),
            include_str!("../migrations/0003_password_key_envelopes.sql"),
        ] {
            sqlx::raw_sql(migration).execute(&pool).await.unwrap();
        }

        let profile_id = "11111111-1111-4111-8111-111111111111";
        sqlx::query(
            "INSERT INTO accounts (id, username, password_hash)
             VALUES ('aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', 'synthetic-owner', 'synthetic-hash'),
                    ('bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb', 'synthetic-recipient', 'synthetic-hash')",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO profiles (id, owner_id, ciphertext, nonce)
             VALUES (?, 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', ?, ?)",
        )
        .bind(profile_id)
        .bind([7u8; 16].as_slice())
        .bind([8u8; 12].as_slice())
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO profile_shares (profile_id, recipient_id, wrapped_key, permission)
             VALUES (?, 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb', X'53594E544845544943', 'read')",
        )
        .bind(profile_id)
        .execute(&pool)
        .await
        .unwrap();

        sqlx::raw_sql(include_str!("../migrations/0004_profile_sharing.sql"))
            .execute(&pool)
            .await
            .unwrap();
        sqlx::raw_sql(include_str!("../migrations/0005_share_disclosure_mask.sql"))
            .execute(&pool)
            .await
            .unwrap();

        let legacy: (Vec<u8>, String) = sqlx::query_as(
            "SELECT wrapped_key, permission FROM profile_shares
             WHERE profile_id = ? AND recipient_id = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb'",
        )
        .bind(profile_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(legacy.0, b"SYNTHETIC");
        assert_eq!(legacy.1, "read");
        let new_shares: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM profile_share_grants")
            .fetch_one(&pool)
            .await
            .unwrap();
        let recipient_keys: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM account_sharing_keys")
            .fetch_one(&pool)
            .await
            .unwrap();
        let selection_column: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM pragma_table_info('profile_share_grants')
             WHERE name = 'selected_fields'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(new_shares, 0);
        assert_eq!(recipient_keys, 0);
        assert_eq!(selection_column, 1);

        pool.close().await;
        remove_database(&path);
    }

    #[tokio::test]
    async fn additive_key_migration_preserves_a_synthetic_previous_schema_account() {
        let path = temporary_database_path();
        prepare_database_path(&path).unwrap();
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(
                SqliteConnectOptions::new()
                    .filename(&path)
                    .create_if_missing(true)
                    .foreign_keys(true),
            )
            .await
            .unwrap();

        sqlx::raw_sql(include_str!("../migrations/0001_initial.sql"))
            .execute(&pool)
            .await
            .unwrap();
        sqlx::raw_sql(include_str!("../migrations/0002_sessions.sql"))
            .execute(&pool)
            .await
            .unwrap();
        let data_key = zeroize::Zeroizing::new(crate::security::encryption::generate_key());
        let recovery_key = zeroize::Zeroizing::new(crate::security::encryption::generate_key());
        let old_recovery_envelope = crate::security::encryption::wrap_key_for_recovery(
            &data_key[..],
            &recovery_key[..],
            "synthetic-legacy-account",
        )
        .unwrap();
        assert_eq!(old_recovery_envelope.len(), 65);
        sqlx::query(
            "INSERT INTO accounts (id, username, password_hash)
             VALUES ('synthetic-legacy-account', 'synthetic-legacy-user', 'synthetic-hash')",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO recovery_envelopes (account_id, wrapped_key)
             VALUES ('synthetic-legacy-account', ?)",
        )
        .bind(&old_recovery_envelope)
        .execute(&pool)
        .await
        .unwrap();

        sqlx::raw_sql(include_str!(
            "../migrations/0003_password_key_envelopes.sql"
        ))
        .execute(&pool)
        .await
        .unwrap();
        let recovered_envelope: Vec<u8> = sqlx::query_scalar(
            "SELECT wrapped_key FROM recovery_envelopes
             WHERE account_id = 'synthetic-legacy-account'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        let new_rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM password_key_envelopes")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(recovered_envelope, old_recovery_envelope);
        assert_eq!(new_rows, 0, "legacy accounts must not be backfilled");

        pool.close().await;
        remove_database(&path);
    }

    #[tokio::test]
    async fn password_envelope_schema_enforces_format_uniqueness_and_account_ownership() {
        let path = temporary_database_path();
        let pool = initialize(&config(&path)).await.unwrap();
        sqlx::query(
            "INSERT INTO accounts (id, username, password_hash)
             VALUES ('synthetic-key-owner', 'synthetic-key-owner', 'synthetic-hash')",
        )
        .execute(&pool)
        .await
        .unwrap();
        let mut envelope = vec![0u8; 82];
        envelope[..4].copy_from_slice(b"PVPK");
        envelope[4] = 1;
        envelope[5] = 1;
        let insert = sqlx::query(
            "INSERT INTO password_key_envelopes
             (account_id, wrapped_key, crypto_version, kdf_profile)
             VALUES ('synthetic-key-owner', ?, 1, 1)",
        )
        .bind(&envelope)
        .execute(&pool)
        .await;
        assert!(insert.is_ok());

        let duplicate = sqlx::query(
            "INSERT INTO password_key_envelopes
             (account_id, wrapped_key, crypto_version, kdf_profile)
             VALUES ('synthetic-key-owner', ?, 1, 1)",
        )
        .bind(&envelope)
        .execute(&pool)
        .await;
        assert!(duplicate.is_err());

        let invalid = sqlx::query(
            "INSERT INTO password_key_envelopes
             (account_id, wrapped_key, crypto_version, kdf_profile)
             VALUES ('missing-synthetic-owner', ?, 1, 1)",
        )
        .bind(&envelope)
        .execute(&pool)
        .await;
        assert!(invalid.is_err());

        let malformed = sqlx::query(
            "UPDATE password_key_envelopes SET wrapped_key = X'00'
             WHERE account_id = 'synthetic-key-owner'",
        )
        .execute(&pool)
        .await;
        assert!(malformed.is_err());

        pool.close().await;
        remove_database(&path);
    }

    #[tokio::test]
    async fn database_transaction_rolls_back_uncommitted_rows() {
        let path = temporary_database_path();
        let pool = initialize(&config(&path))
            .await
            .expect("synthetic database should initialize");
        let mut transaction = pool.begin().await.expect("transaction should begin");

        sqlx::query(
            "INSERT INTO accounts (id, username, password_hash)
             VALUES ('synthetic-account', 'synthetic-user', 'not-a-real-password-hash')",
        )
        .execute(&mut *transaction)
        .await
        .expect("synthetic row should insert");
        transaction
            .rollback()
            .await
            .expect("transaction should roll back");

        let account_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM accounts")
            .fetch_one(&pool)
            .await
            .expect("account table should be queryable");
        assert_eq!(account_count, 0);

        pool.close().await;
        remove_database(&path);
    }

    #[tokio::test]
    async fn database_rejects_broken_foreign_key_references() {
        let path = temporary_database_path();
        let pool = initialize(&config(&path))
            .await
            .expect("synthetic database should initialize");

        let result = sqlx::query(
            "INSERT INTO profiles (id, owner_id, ciphertext, nonce)
             VALUES ('synthetic-profile', 'missing-account', X'00', X'000000000000000000000000')",
        )
        .execute(&pool)
        .await;

        assert!(result.is_err());

        pool.close().await;
        remove_database(&path);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn database_files_are_created_with_private_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let path = temporary_database_path();
        let pool = initialize(&config(&path))
            .await
            .expect("synthetic database should initialize");
        let database_mode = fs::metadata(&path)
            .expect("database file should exist")
            .permissions()
            .mode()
            & 0o777;
        let parent_mode = fs::metadata(path.parent().expect("parent should exist"))
            .expect("parent should exist")
            .permissions()
            .mode()
            & 0o777;

        assert_eq!(database_mode, 0o600);
        assert_eq!(parent_mode, 0o700);

        pool.close().await;
        remove_database(&path);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn existing_database_directory_must_already_be_private() {
        use std::os::unix::fs::PermissionsExt;

        let path = temporary_database_path();
        let parent = path.parent().expect("database parent should exist");
        fs::create_dir(parent).expect("synthetic directory should be created");
        fs::set_permissions(parent, fs::Permissions::from_mode(0o755))
            .expect("synthetic directory permissions should be set");

        let result = initialize(&config(&path)).await;

        assert!(result.is_err());
        assert!(!path.exists());
        fs::set_permissions(parent, fs::Permissions::from_mode(0o700))
            .expect("synthetic directory should become removable");
        fs::remove_dir(parent).expect("synthetic directory should be removed");
    }
}
