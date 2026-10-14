use sqlx::{
    sqlite::{SqliteConnectOptions, SqlitePoolOptions},
    SqlitePool,
};
use std::{
    error::Error,
    fs,
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};

async fn verify_database(pool: &SqlitePool) -> Result<(), Box<dyn Error>> {
    let result: String =
        sqlx::query_scalar("PRAGMA integrity_check")
            .fetch_one(pool)
            .await?;

    if result != "ok" {
        return Err(format!("Database integrity check failed: {result}").into());
    }

    let violations: i64 =
        sqlx::query_scalar(
            "SELECT COUNT(*) FROM pragma_foreign_key_check"
        )
        .fetch_one(pool)
        .await?;

    if violations != 0 {
        return Err(
            format!("Found {violations} foreign-key violations").into()
        );
    }

    Ok(())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let server_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let project_dir = server_dir
        .parent()
        .ok_or("Project directory not found")?;

    let db_path = project_dir.join("storage/persona.db");
    let backup_dir = project_dir.join("backups");

    if !db_path.is_file() {
        return Err(format!("Database not found: {}", db_path.display()).into());
    }

    fs::create_dir_all(&backup_dir)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(
            &backup_dir,
            fs::Permissions::from_mode(0o700),
        )?;
    }

    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)?
        .as_nanos();

    let backup_path =
        backup_dir.join(format!("persona-{timestamp}.sqlite3"));

    let source_options = SqliteConnectOptions::new()
        .filename(&db_path)
        .read_only(true)
        .foreign_keys(true);

    let source = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(source_options)
        .await?;

    verify_database(&source).await?;

    // VACUUM INTO creates a consistent snapshot, including committed WAL data.
    sqlx::query("VACUUM INTO ?")
        .bind(backup_path.to_string_lossy().to_string())
        .execute(&source)
        .await?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(
            &backup_path,
            fs::Permissions::from_mode(0o600),
        )?;
    }

    let backup_options = SqliteConnectOptions::new()
        .filename(&backup_path)
        .read_only(true)
        .foreign_keys(true);

    let backup = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(backup_options)
        .await?;

    if let Err(error) = verify_database(&backup).await {
        backup.close().await;
        source.close().await;
        let _ = fs::remove_file(&backup_path);
        return Err(error);
    }

    backup.close().await;
    source.close().await;

    println!("Backup created and verified.");
    println!("Path: {}", backup_path.display());

    Ok(())
}
