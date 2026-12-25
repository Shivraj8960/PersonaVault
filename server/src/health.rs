use crate::{error::ApiError, state::AppState};
use axum::{Json, extract::State};
use serde::Serialize;

#[derive(Serialize)]
pub(crate) struct HealthResponse {
    application: &'static str,
    status: &'static str,
    database: &'static str,
    version: &'static str,
}

pub(crate) async fn health(
    State(state): State<AppState>,
) -> Result<Json<HealthResponse>, ApiError> {
    sqlx::query_scalar::<_, i64>("SELECT 1")
        .fetch_one(&state.db)
        .await
        .map_err(|_| {
            tracing::error!("Health check database query failed");
            ApiError::service_unavailable()
        })?;

    Ok(Json(HealthResponse {
        application: "PERSONA Vault",
        status: "ok",
        database: "connected",
        version: env!("CARGO_PKG_VERSION"),
    }))
}
