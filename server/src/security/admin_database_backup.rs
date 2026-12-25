//! Explicit, offline administrative SQLite disaster-recovery artifacts.
//!
//! This module is used only by the `backup` binary. It is not exposed through
//! the HTTP router and intentionally requires caller-supplied paths.

use super::backup_format::{
    ADMIN_DATABASE_BACKUP_MAGIC, BackupFormatError, decrypt_container, encrypt_container,
};
use sqlx::{
    SqlitePool,
    sqlite::{SqliteConnectOptions, SqlitePoolOptions},
};
#[cfg(test)]
use std::time::Instant;
use std::{
    error::Error,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
};
use uuid::Uuid;
use zeroize::Zeroizing;

pub const ADMIN_DATABASE_BACKUP_SCHEMA: u16 = 1;
pub const MAX_ADMIN_DATABASE_BYTES: usize = 256 * 1024 * 1024;
pub const MAX_ADMIN_BACKUP_FILE_BYTES: usize = MAX_ADMIN_DATABASE_BYTES + 66;
const PASSPHRASE_FILE_MAX_BYTES: usize = 1024;
const BACKUP_EXTENSION: &str = "pvdbbackup";
#[cfg(test)]
const SYNTHETIC_BENCHMARK_PASSPHRASE: &str = "synthetic admin backup benchmark passphrase";

type BackupResult<T> = Result<T, Box<dyn Error + Send + Sync>>;

pub async fn create_backup(
    source_path: &Path,
    backup_path: &Path,
    passphrase_file: &Path,
) -> BackupResult<()> {
    let source_path = fs::canonicalize(source_path)?;
    ensure_regular_file(&source_path, "source database")?;
    ensure_source_snapshot_size(&source_path)?;
    ensure_backup_target(backup_path)?;
    if same_target(&source_path, backup_path)? {
        return Err("source database and backup target must be different files".into());
    }
    let passphrase = read_passphrase(passphrase_file)?;
    let workspace = TempWorkspace::new(Some(private_temp_parent()))?;
    let snapshot_path = workspace.path.join("snapshot.sqlite3");

    let source = open_database_read_only(&source_path).await?;
    verify_database(&source).await?;
    sqlx::query("VACUUM INTO ?")
        .bind(snapshot_path.to_string_lossy().to_string())
        .execute(&source)
        .await?;
    source.close().await;

    let snapshot = open_database_read_only(&snapshot_path).await?;
    verify_database(&snapshot).await?;
    snapshot.close().await;

    let database_bytes = read_bounded(&snapshot_path, MAX_ADMIN_DATABASE_BYTES)?;
    let encrypted = encrypt_container(
        ADMIN_DATABASE_BACKUP_MAGIC,
        ADMIN_DATABASE_BACKUP_SCHEMA,
        &database_bytes,
        passphrase.as_str(),
        MAX_ADMIN_DATABASE_BYTES,
    )
    .map_err(format_error)?;
    let partial_path = unique_partial_path(backup_path)?;
    let partial = PartialFile::new(partial_path.clone());
    let mut file = create_private_file(&partial_path)?;
    file.write_all(&encrypted)?;
    file.sync_all()?;
    drop(file);
    publish_noclobber(&partial.path, backup_path)?;
    sync_parent(backup_path)?;
    Ok(())
}

pub async fn restore_backup(
    backup_path: &Path,
    destination_path: &Path,
    passphrase_file: &Path,
) -> BackupResult<()> {
    ensure_regular_file(backup_path, "encrypted database backup")?;
    ensure_restore_target(destination_path)?;
    if same_target(backup_path, destination_path)? {
        return Err("backup and restore destination must be different files".into());
    }
    let passphrase = read_passphrase(passphrase_file)?;
    let encrypted = read_bounded(backup_path, MAX_ADMIN_BACKUP_FILE_BYTES)?;
    let database_bytes = decrypt_container(
        &encrypted,
        ADMIN_DATABASE_BACKUP_MAGIC,
        ADMIN_DATABASE_BACKUP_SCHEMA,
        passphrase.as_str(),
        MAX_ADMIN_DATABASE_BYTES,
    )
    .map_err(format_error)?;

    let parent = normalized_parent(destination_path)?;
    let workspace = TempWorkspace::new(Some(parent))?;
    let staged_database = workspace.path.join("restored.sqlite3");
    {
        let mut file = create_private_file(&staged_database)?;
        file.write_all(&database_bytes)?;
        file.sync_all()?;
    }
    let restored = open_database_read_only(&staged_database).await?;
    verify_database(&restored).await?;
    restored.close().await;

    publish_noclobber(&staged_database, destination_path)?;
    sync_parent(destination_path)?;
    Ok(())
}

async fn open_database_read_only(path: &Path) -> Result<SqlitePool, sqlx::Error> {
    let options = SqliteConnectOptions::new()
        .filename(path)
        .read_only(true)
        .foreign_keys(true);
    SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(options)
        .await
}

async fn verify_database(pool: &SqlitePool) -> BackupResult<()> {
    let integrity: String = sqlx::query_scalar("PRAGMA integrity_check")
        .fetch_one(pool)
        .await?;
    if integrity != "ok" {
        return Err(format!("SQLite integrity check failed: {integrity}").into());
    }
    let violations: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM pragma_foreign_key_check")
        .fetch_one(pool)
        .await?;
    if violations != 0 {
        return Err(format!("SQLite foreign-key check found {violations} violation(s)").into());
    }
    Ok(())
}

fn read_passphrase(path: &Path) -> BackupResult<Zeroizing<String>> {
    ensure_regular_file(path, "passphrase file")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(path)?.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err("passphrase file must not be accessible by group or others".into());
        }
    }
    let mut bytes = read_bounded(path, PASSPHRASE_FILE_MAX_BYTES)?;
    if bytes.ends_with(b"\n") {
        bytes.pop();
        if bytes.ends_with(b"\r") {
            bytes.pop();
        }
    }
    let passphrase = match String::from_utf8(std::mem::take(&mut *bytes)) {
        Ok(passphrase) => passphrase,
        Err(error) => {
            let _invalid_bytes = Zeroizing::new(error.into_bytes());
            return Err("passphrase file must contain UTF-8 text".into());
        }
    };
    let passphrase = Zeroizing::new(passphrase);
    super::backup_format::validate_passphrase(passphrase.as_str()).map_err(format_error)?;
    Ok(passphrase)
}

fn read_bounded(path: &Path, maximum_bytes: usize) -> io::Result<Zeroizing<Vec<u8>>> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.file_type().is_file() || metadata.len() > maximum_bytes as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "file is not regular or exceeds the configured size limit",
        ));
    }
    let mut file = File::open(path)?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(metadata.len() as usize));
    Read::by_ref(&mut file)
        .take(maximum_bytes as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > maximum_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "file exceeds the configured size limit",
        ));
    }
    Ok(bytes)
}

fn ensure_regular_file(path: &Path, description: &str) -> BackupResult<()> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.file_type().is_file() {
        return Err(format!("{description} must be a regular, non-symlink file").into());
    }
    Ok(())
}

fn ensure_source_snapshot_size(path: &Path) -> BackupResult<()> {
    let mut estimated_bytes = fs::metadata(path)?.len();
    let mut wal_path = path.as_os_str().to_os_string();
    wal_path.push("-wal");
    let wal_path = PathBuf::from(wal_path);
    match fs::symlink_metadata(wal_path) {
        Ok(metadata) if metadata.file_type().is_file() => {
            estimated_bytes = estimated_bytes.saturating_add(metadata.len());
        }
        Ok(_) => return Err("SQLite WAL path is not a regular file".into()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    if estimated_bytes > MAX_ADMIN_DATABASE_BYTES as u64 {
        return Err(
            "source database and WAL exceed the 256 MiB administrative backup limit".into(),
        );
    }
    Ok(())
}

fn ensure_backup_target(path: &Path) -> BackupResult<()> {
    if path.extension().and_then(|value| value.to_str()) != Some(BACKUP_EXTENSION) {
        return Err("encrypted database backup output must end in .pvdbbackup".into());
    }
    ensure_new_target(path)
}

fn ensure_restore_target(path: &Path) -> BackupResult<()> {
    ensure_new_target(path)
}

fn ensure_new_target(path: &Path) -> BackupResult<()> {
    let parent = normalized_parent(path)?;
    if !parent.is_dir() {
        return Err("output parent directory must already exist".into());
    }
    match fs::symlink_metadata(path) {
        Ok(_) => return Err("output target already exists; refusing to overwrite it".into()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    Ok(())
}

fn same_target(source: &Path, destination: &Path) -> BackupResult<bool> {
    let parent = fs::canonicalize(normalized_parent(destination)?)?;
    let filename = destination
        .file_name()
        .ok_or("output target must have a file name")?;
    Ok(source == parent.join(filename))
}

fn normalized_parent(path: &Path) -> BackupResult<&Path> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    if parent.as_os_str().is_empty() {
        Ok(Path::new("."))
    } else {
        Ok(parent)
    }
}

fn unique_partial_path(target: &Path) -> BackupResult<PathBuf> {
    let parent = normalized_parent(target)?;
    let name = target
        .file_name()
        .ok_or("backup output must have a file name")?
        .to_string_lossy();
    Ok(parent.join(format!(".{name}.partial-{}", Uuid::new_v4())))
}

fn create_private_file(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    Ok(file)
}

fn publish_noclobber(staged: &Path, target: &Path) -> io::Result<()> {
    fs::hard_link(staged, target)
}

fn sync_parent(target: &Path) -> io::Result<()> {
    let parent = normalized_parent(target)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error.to_string()))?;
    File::open(parent)?.sync_all()
}

fn format_error(error: BackupFormatError) -> io::Error {
    let message = match error {
        BackupFormatError::InvalidPassphrase => "backup passphrase does not meet policy",
        BackupFormatError::InvalidFormat => "encrypted backup format is invalid",
        BackupFormatError::UnsupportedFormat => "encrypted backup version is unsupported",
        BackupFormatError::PayloadTooLarge => "encrypted backup exceeds the size limit",
        BackupFormatError::AuthenticationFailed => "backup passphrase or authentication is invalid",
        BackupFormatError::EncryptionFailed => "backup encryption failed",
    };
    io::Error::new(io::ErrorKind::InvalidData, message)
}

struct PartialFile {
    path: PathBuf,
}

impl PartialFile {
    fn new(path: PathBuf) -> Self {
        Self { path }
    }
}

impl Drop for PartialFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

struct TempWorkspace {
    path: PathBuf,
}

impl TempWorkspace {
    fn new(parent: Option<&Path>) -> io::Result<Self> {
        let parent = parent
            .map(Path::to_path_buf)
            .unwrap_or_else(std::env::temp_dir);
        for _ in 0..10 {
            let path = parent.join(format!("personavault-admin-{}", Uuid::new_v4()));
            let result = create_private_directory(&path);
            match result {
                Ok(()) => return Ok(Self { path }),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(error),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "could not allocate a unique private backup workspace",
        ))
    }
}

impl Drop for TempWorkspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn create_private_directory(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = fs::DirBuilder::new();
        builder.mode(0o700).create(path)?;
    }
    #[cfg(not(unix))]
    fs::create_dir(path)?;
    Ok(())
}

#[cfg(test)]
fn synthetic_workspace() -> io::Result<TempWorkspace> {
    TempWorkspace::new(Some(private_temp_parent()))
}

fn private_temp_parent() -> &'static Path {
    const APPROVED_TEMP: &str = "/tmp/opencode";
    if Path::new(APPROVED_TEMP).is_dir() {
        Path::new(APPROVED_TEMP)
    } else {
        Path::new("/tmp")
    }
}

#[cfg(test)]
async fn create_synthetic_database(path: &Path, row_count: usize) -> BackupResult<()> {
    let options = SqliteConnectOptions::new()
        .filename(path)
        .create_if_missing(true);
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(options)
        .await?;
    sqlx::query("CREATE TABLE synthetic_records (id INTEGER PRIMARY KEY, marker TEXT NOT NULL)")
        .execute(&pool)
        .await?;
    for row in 0..row_count {
        let marker = format!("synthetic-only-row-{row:06}-{}", "x".repeat(4096));
        sqlx::query("INSERT INTO synthetic_records (marker) VALUES (?)")
            .bind(marker)
            .execute(&pool)
            .await?;
    }
    pool.close().await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_PASSPHRASE: &str = "synthetic admin database backup passphrase";

    async fn synthetic_database(path: &Path, rows: usize) {
        create_synthetic_database(path, rows)
            .await
            .expect("temporary synthetic SQLite database should be created");
    }

    fn synthetic_passphrase_file(path: &Path) {
        let mut file =
            create_private_file(path).expect("synthetic passphrase file should be private");
        file.write_all(TEST_PASSPHRASE.as_bytes())
            .expect("synthetic passphrase should be written");
        file.sync_all().unwrap();
    }

    #[tokio::test]
    async fn admin_backup_round_trip_is_encrypted_verified_and_never_overwrites() {
        let workspace = synthetic_workspace().unwrap();
        let source = workspace.path.join("source.sqlite3");
        let backup = workspace.path.join("synthetic.pvdbbackup");
        let restored = workspace.path.join("restored.sqlite3");
        let passphrase_file = workspace.path.join("passphrase.txt");
        synthetic_database(&source, 4).await;
        synthetic_passphrase_file(&passphrase_file);

        create_backup(&source, &backup, &passphrase_file)
            .await
            .expect("synthetic database backup should succeed");
        let encrypted = fs::read(&backup).unwrap();
        assert_eq!(&encrypted[..8], ADMIN_DATABASE_BACKUP_MAGIC);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&backup).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        assert!(
            !encrypted
                .windows("synthetic-only-row".len())
                .any(|window| window == b"synthetic-only-row")
        );

        restore_backup(&backup, &restored, &passphrase_file)
            .await
            .expect("synthetic database restore should succeed");
        let restored_pool = open_database_read_only(&restored).await.unwrap();
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM synthetic_records")
            .fetch_one(&restored_pool)
            .await
            .unwrap();
        assert_eq!(count, 4);
        restored_pool.close().await;

        assert!(
            create_backup(&source, &backup, &passphrase_file)
                .await
                .is_err()
        );
        assert!(
            restore_backup(&backup, &restored, &passphrase_file)
                .await
                .is_err()
        );
        assert_eq!(fs::metadata(&restored).unwrap().len() > 0, true);
    }

    #[tokio::test]
    async fn wrong_passphrase_and_corrupted_admin_artifact_do_not_create_output() {
        let workspace = synthetic_workspace().unwrap();
        let source = workspace.path.join("source.sqlite3");
        let backup = workspace.path.join("synthetic.pvdbbackup");
        let output = workspace.path.join("must-not-exist.sqlite3");
        let passphrase_file = workspace.path.join("passphrase.txt");
        let wrong_passphrase_file = workspace.path.join("wrong-passphrase.txt");
        synthetic_database(&source, 1).await;
        synthetic_passphrase_file(&passphrase_file);
        let mut wrong = create_private_file(&wrong_passphrase_file).unwrap();
        wrong
            .write_all(b"another synthetic admin passphrase")
            .unwrap();
        wrong.sync_all().unwrap();
        create_backup(&source, &backup, &passphrase_file)
            .await
            .unwrap();

        assert!(
            restore_backup(&backup, &output, &wrong_passphrase_file)
                .await
                .is_err()
        );
        assert!(!output.exists());

        let mut artifact = fs::read(&backup).unwrap();
        let last = artifact.len() - 1;
        artifact[last] ^= 0x80;
        fs::write(&backup, artifact).unwrap();
        assert!(
            restore_backup(&backup, &output, &passphrase_file)
                .await
                .is_err()
        );
        assert!(!output.exists());
    }

    #[tokio::test]
    async fn administrative_snapshot_includes_committed_sqlite_wal_content() {
        let workspace = synthetic_workspace().unwrap();
        let source = workspace.path.join("wal-source.sqlite3");
        let backup = workspace.path.join("wal-snapshot.pvdbbackup");
        let restored = workspace.path.join("wal-restored.sqlite3");
        let passphrase_file = workspace.path.join("passphrase.txt");
        synthetic_passphrase_file(&passphrase_file);
        let options = SqliteConnectOptions::new()
            .filename(&source)
            .create_if_missing(true);
        let writer = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(options)
            .await
            .unwrap();
        sqlx::query("PRAGMA journal_mode = WAL")
            .execute(&writer)
            .await
            .unwrap();
        sqlx::query("PRAGMA wal_autocheckpoint = 0")
            .execute(&writer)
            .await
            .unwrap();
        sqlx::query("CREATE TABLE synthetic_wal_marker (value TEXT NOT NULL)")
            .execute(&writer)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO synthetic_wal_marker (value) VALUES ('committed synthetic WAL marker')",
        )
        .execute(&writer)
        .await
        .unwrap();
        let wal_path = PathBuf::from(format!("{}-wal", source.display()));
        assert!(fs::metadata(&wal_path).unwrap().len() > 0);

        create_backup(&source, &backup, &passphrase_file)
            .await
            .expect("VACUUM INTO should snapshot committed WAL data");
        writer.close().await;
        restore_backup(&backup, &restored, &passphrase_file)
            .await
            .expect("WAL-inclusive artifact should restore");
        let restored_pool = open_database_read_only(&restored).await.unwrap();
        let marker: String = sqlx::query_scalar("SELECT value FROM synthetic_wal_marker")
            .fetch_one(&restored_pool)
            .await
            .unwrap();
        assert_eq!(marker, "committed synthetic WAL marker");
        restored_pool.close().await;
    }

    #[tokio::test]
    #[ignore = "manual synthetic database backup/restore performance benchmark"]
    async fn synthetic_database_backup_restore_benchmark() {
        let workspace = synthetic_workspace().unwrap();
        let source = workspace.path.join("benchmark-source.sqlite3");
        let backup = workspace.path.join("benchmark.pvdbbackup");
        let restored = workspace.path.join("benchmark-restored.sqlite3");
        let passphrase_file = workspace.path.join("benchmark-passphrase.txt");
        let mut passphrase = create_private_file(&passphrase_file).unwrap();
        passphrase
            .write_all(SYNTHETIC_BENCHMARK_PASSPHRASE.as_bytes())
            .unwrap();
        passphrase.sync_all().unwrap();
        create_synthetic_database(&source, 2_048).await.unwrap();
        let source_bytes = fs::metadata(&source).unwrap().len();

        let started = Instant::now();
        create_backup(&source, &backup, &passphrase_file)
            .await
            .unwrap();
        let backup_duration = started.elapsed();

        let started = Instant::now();
        restore_backup(&backup, &restored, &passphrase_file)
            .await
            .unwrap();
        let restore_duration = started.elapsed();
        let encrypted_bytes = fs::metadata(&backup).unwrap().len();
        eprintln!(
            "synthetic admin backup benchmark: source={source_bytes} bytes, encrypted={encrypted_bytes} bytes, create={backup_duration:?}, restore={restore_duration:?}"
        );
    }
}
