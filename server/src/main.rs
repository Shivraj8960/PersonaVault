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
    .with_graceful_shutdown(shutdown_signal())
    .await
    .map_err(|_| "The HTTP server stopped unexpectedly")?;

    Ok(())
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};

        let mut terminate = match signal(SignalKind::terminate()) {
            Ok(signal) => signal,
            Err(_) => {
                tracing::error!("Could not register the SIGTERM shutdown handler");
                return;
            }
        };

        tokio::select! {
            result = tokio::signal::ctrl_c() => {
                if result.is_err() {
                    tracing::error!("Could not receive the interrupt shutdown signal");
                }
            }
            _ = terminate.recv() => {}
        }
    }

    #[cfg(not(unix))]
    if tokio::signal::ctrl_c().await.is_err() {
        tracing::error!("Could not receive the interrupt shutdown signal");
    }

    tracing::info!("Shutdown signal received; draining in-flight HTTP requests");
}
