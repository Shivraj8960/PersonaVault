mod security;
use axum::{
    extract::State,
    http::StatusCode,
    routing::{get, post},
    Json,
    Router,
};
use serde::Serialize;
use sqlx::{
    sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions},
    SqlitePool,
};
use std::{
    error::Error,
    fs,
    net::SocketAddr,
    path::PathBuf,
    time::Duration,
};
use tokio::net::TcpListener;
use tower_http::services::ServeDir;
use tracing_subscriber::EnvFilter;

#[derive(Clone)]
pub(crate) struct AppState {
    pub(crate) db: SqlitePool,
}

#[derive(Serialize)]
struct HealthResponse {
    application: &'static str,
    status: &'static str,
    database: &'static str,
    version: &'static str,
}

async fn health(
    State(state): State<AppState>,
) -> Result<Json<HealthResponse>, StatusCode> {
    sqlx::query_scalar::<_, i64>("SELECT 1")
        .fetch_one(&state.db)
        .await
        .map_err(|error| {
            tracing::error!("Database health check failed: {error}");
            StatusCode::SERVICE_UNAVAILABLE
        })?;

    Ok(Json(HealthResponse {
        application: "PERSONA Vault",
        status: "ok",
        database: "connected",
        version: "0.2.0",
    }))
}

async fn initialize_database() -> Result<SqlitePool, Box<dyn Error>> {
    let project_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));

    let storage_dir = project_dir
        .parent()
        .ok_or("Could not locate project directory")?
        .join("storage");

    fs::create_dir_all(&storage_dir)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(
            &storage_dir,
            fs::Permissions::from_mode(0o700),
        )?;
    }

    let db_path = storage_dir.join("persona.db");

    let options = SqliteConnectOptions::new()
        .filename(&db_path)
        .create_if_missing(true)
        .foreign_keys(true)
        .journal_mode(SqliteJournalMode::Wal)
        .busy_timeout(Duration::from_secs(5));

    let pool = SqlitePoolOptions::new()
        .max_connections(5)
        .connect_with(options)
        .await?;

    sqlx::migrate!("./migrations")
        .run(&pool)
        .await?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(
            &db_path,
            fs::Permissions::from_mode(0o600),
        )?;
    }

    tracing::info!("SQLite database initialized");
    Ok(pool)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let db = initialize_database().await?;
    let state = AppState { db };

    let frontend_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .ok_or("Could not locate project directory")?
        .join("frontend");

    let app = Router::new()
        .route("/api/health", get(health))
        .route("/api/register", post(security::register::register))
        .nest_service("/static", ServeDir::new(frontend_dir))
        .with_state(state);

    let address = SocketAddr::from(([127, 0, 0, 1], 8001));
    let listener = TcpListener::bind(address).await?;

    tracing::info!("PERSONA Vault listening on {address}");

    axum::serve(listener, app).await?;
    Ok(())
}
