use crate::{
    error::ApiError, repositories::sessions, security::authentication::AuthenticatedAccount,
    state::AppState,
};
use axum::{
    Json,
    extract::Extension,
    extract::State,
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use rand_core::{OsRng, RngCore};
use serde::Serialize;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

const SESSION_COOKIE: &str = "persona_session";

#[derive(Serialize)]
struct MeResponse {
    id: String,
    username: String,
}

pub(crate) fn session_token(headers: &HeaderMap) -> Option<Zeroizing<String>> {
    let mut found = None;
    for cookie_header in headers.get_all(header::COOKIE) {
        let Ok(cookie_header) = cookie_header.to_str() else {
            return None;
        };
        for part in cookie_header.split(';') {
            let Some(token) = part.trim().strip_prefix("persona_session=") else {
                continue;
            };
            // Reject duplicate cookie names instead of accepting an ambiguous token.
            if found.is_some()
                || token.len() != 64
                || !token.bytes().all(|byte| byte.is_ascii_hexdigit())
            {
                return None;
            }
            found = Some(Zeroizing::new(token.to_owned()));
        }
    }
    found
}

pub(crate) fn token_digest(token: &str) -> String {
    Sha256::digest(token.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

pub(crate) fn generate_session_token() -> String {
    let mut token_bytes = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut token_bytes[..]);
    token_bytes
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

pub(crate) fn session_cookie(token: &str, max_age_seconds: u64, secure: bool) -> String {
    let secure_attribute = if secure { "; Secure" } else { "" };
    format!(
        "{SESSION_COOKIE}={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={max_age_seconds}{secure_attribute}"
    )
}

pub async fn me(Extension(account): Extension<AuthenticatedAccount>) -> Response {
    Json(MeResponse {
        id: account.id,
        username: account.username,
    })
    .into_response()
}

pub async fn logout(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    if let Some(token) = session_token(&headers) {
        let token_hash = token_digest(&token);
        let _lifecycle = state.vault_lifecycle.write().await;
        sessions::delete_by_hash(&state.db, &token_hash)
            .await
            .map_err(|_| {
                tracing::error!("Session invalidation failed");
                ApiError::internal()
            })?;
        state.bump_vault_epoch();
        state.vault_keys.lock_session(&token_hash).map_err(|_| {
            tracing::error!("Session vault key cleanup failed");
            ApiError::internal()
        })?;
    }

    let cookie = session_cookie("", 0, state.config.cookie_secure());

    let mut response = StatusCode::NO_CONTENT.into_response();
    response.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_str(&cookie).map_err(|_| ApiError::internal())?,
    );

    Ok(response)
}

pub async fn logout_all(
    State(state): State<AppState>,
    Extension(account): Extension<AuthenticatedAccount>,
) -> Result<Response, ApiError> {
    let _lifecycle = state.vault_lifecycle.write().await;
    sessions::delete_all_for_account(&state.db, &account.id)
        .await
        .map_err(|_| {
            tracing::error!("Account session invalidation failed");
            ApiError::internal()
        })?;
    state.bump_vault_epoch();
    state.vault_keys.lock_account(&account.id).map_err(|_| {
        tracing::error!("Account vault key cleanup failed");
        ApiError::internal()
    })?;

    let cookie = session_cookie("", 0, state.config.cookie_secure());
    let mut response = StatusCode::NO_CONTENT.into_response();
    response.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_str(&cookie).map_err(|_| ApiError::internal())?,
    );
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_cookie_parser_accepts_one_token_and_rejects_ambiguous_duplicates() {
        let token = "a".repeat(64);
        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            HeaderValue::from_str(&format!("theme=dark; persona_session={token}")).unwrap(),
        );
        assert_eq!(
            session_token(&headers).as_deref().map(String::as_str),
            Some(token.as_str())
        );

        headers.append(
            header::COOKIE,
            HeaderValue::from_str(&format!("persona_session={token}")).unwrap(),
        );
        assert!(session_token(&headers).is_none());
    }

    #[test]
    fn session_cookie_attributes_are_host_only_and_http_only() {
        let cookie = session_cookie("synthetic-token", 3600, true);
        assert!(cookie.contains("Path=/"));
        assert!(cookie.contains("HttpOnly"));
        assert!(cookie.contains("SameSite=Strict"));
        assert!(cookie.contains("Secure"));
        assert!(!cookie.to_ascii_lowercase().contains("domain="));
    }
}
