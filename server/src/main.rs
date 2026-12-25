use personavault::{app, config::Config, db, state::AppState};
use std::{error::Error, net::SocketAddr, path::PathBuf};
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() {
    if let Err(error) = run().await {
        eprintln!("PERSONA Vault startup or runtime failure: {error}");
        std::process::exit(1);
    }
}

async fn run() -> Result<(), Box<dyn Error>> {
    let config = Config::load()?;

    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::new(config.log_level()))
        .try_init()
        .map_err(|_| "Logging could not be initialized")?;

    let db = db::initialize(&config).await?;
    let address = SocketAddr::new(config.host(), config.port());
    let listener = TcpListener::bind(address)
        .await
        .map_err(|_| "The configured server address could not be bound")?;

    let frontend_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .ok_or("Could not locate the project directory")?
        .join("frontend");
    let state = AppState::new(db, config);
    state.start_vault_key_reaper();
    let application = app::build_router(state, frontend_dir);

    tracing::info!("PERSONA Vault is listening on {address}");
    axum::serve(
        listener,
        application.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await
    .map_err(|_| "The HTTP server stopped unexpectedly")?;

    Ok(())
}
