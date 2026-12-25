use crate::{error::ApiError, repositories::sessions, security::session, state::AppState};
use axum::{
    body::Body,
    extract::State,
    http::Request,
    middleware::Next,
    response::{IntoResponse, Response},
};

#[derive(Clone, Debug)]
pub struct AuthenticatedAccount {
    pub id: String,
    pub username: String,
}

pub async fn require_authenticated(
    State(state): State<AppState>,
    mut request: Request<Body>,
    next: Next,
) -> Response {
    let Some(token) = session::session_token(request.headers()) else {
        return ApiError::unauthorized().into_response();
    };
    let token_hash = session::token_digest(&token);
    if state.prune_expired_vault_keys().is_err() {
        tracing::error!("Vault key store cleanup failed");
        return ApiError::internal().into_response();
    }
    let account = match sessions::find_account_for_token(
        &state.db,
        &token_hash,
        state.config.session_ttl().as_secs(),
        state.config.session_idle_ttl().as_secs(),
    )
    .await
    {
        Ok(Some(account)) => account,
        Ok(None) => {
            let _lifecycle = state.vault_lifecycle.write().await;
            state.bump_vault_epoch();
            if state.vault_keys.lock_session(&token_hash).is_err() {
                tracing::error!("Revoked session key cleanup failed");
                return ApiError::internal().into_response();
            }
            return ApiError::unauthorized().into_response();
        }
        Err(_) => {
            tracing::error!("Session validation failed");
            return ApiError::internal().into_response();
        }
    };

    request.extensions_mut().insert(AuthenticatedAccount {
        id: account.id,
        username: account.username,
    });
    next.run(request).await
}
