use crate::{
    error::{ApiError, ApiJson},
    repositories::{accounts, sessions},
    security::{
        abuse::ClientAddress,
        password::{self, DUMMY_PASSWORD_HASH, LoginVerification},
    },
    services::auth,
    state::AppState,
};
use axum::{
    Extension, Json,
    extract::State,
    http::{HeaderMap, HeaderValue, header},
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoginRequest {
    username: String,
    password: String,
}

#[derive(Serialize)]
pub struct LoginResponse {
    id: String,
    username: String,
    message: &'static str,
}

pub async fn login(
    State(state): State<AppState>,
    Extension(client): Extension<ClientAddress>,
    headers: HeaderMap,
    ApiJson(input): ApiJson<LoginRequest>,
) -> Result<Response, ApiError> {
    let password = Zeroizing::new(input.password);
    let Some(username) = auth::canonical_username(&input.username) else {
        return Err(ApiError::unauthorized());
    };
    if !auth::valid_login_password(&password) {
        return Err(ApiError::unauthorized());
    }
    if !state.abuse.allow_login(&client, &username) {
        return Err(ApiError::too_many_requests(60));
    }

    let account = accounts::find_by_username(&state.db, &username)
        .await
        .map_err(|_| {
            tracing::error!("Login account lookup failed");
            ApiError::internal()
        })?;

    let permit = state
        .kdf_slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| ApiError::service_unavailable())?;
    let stored_hash = account
        .as_ref()
        .map(|account| account.password_hash.clone());
    let verification = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        match stored_hash {
            Some(stored_hash) => match password::verify_for_login(&password, &stored_hash) {
                Ok(LoginVerification::Valid { replacement_hash }) => Ok((true, replacement_hash)),
                Ok(LoginVerification::Invalid) => Ok((false, None)),
                Ok(LoginVerification::MalformedHash) => {
                    // A damaged or unsupported stored hash must not become a fast
                    // username-existence oracle.
                    let _ = password::verify_password(&password, DUMMY_PASSWORD_HASH);
                    Ok((false, None))
                }
                Err(error) => Err(error),
            },
            None => {
                // Unknown accounts perform the same bounded Argon2id work as a
                // current account, while the result is always rejected.
                let _ = password::verify_password(&password, DUMMY_PASSWORD_HASH);
                Ok((false, None))
            }
        }
    })
    .await
    .map_err(|_| {
        tracing::error!("Password verification worker failed");
        ApiError::internal()
    })?
    .map_err(|_| {
        tracing::error!("Password verification or rehash failed");
        ApiError::internal()
    })?;

    let (verified, replacement_hash) = verification;
    if !verified {
        return Err(ApiError::unauthorized());
    }
    let account = account.ok_or_else(ApiError::unauthorized)?;

    let token = Zeroizing::new(super::session::generate_session_token());
    let token_hash = super::session::token_digest(&token);
    let previous_token_hash = super::session::session_token(&headers)
        .map(|old_token| super::session::token_digest(&old_token));
    {
        let _lifecycle = state.vault_lifecycle.write().await;
        let issued = sessions::create_rotating(
            &state.db,
            previous_token_hash.as_deref(),
            &token_hash,
            &account,
            replacement_hash.as_deref(),
            state.config.session_ttl().as_secs(),
            state.config.session_idle_ttl().as_secs(),
        )
        .await
        .map_err(|_| {
            tracing::error!("Session creation failed");
            ApiError::internal()
        })?;
        if !issued {
            return Err(ApiError::unauthorized());
        }
        state.abuse.login_succeeded(&username);
        if let Some(previous_token_hash) = previous_token_hash.as_deref() {
            state.bump_vault_epoch();
            if state.vault_keys.lock_session(previous_token_hash).is_err() {
                tracing::error!("Rotated session vault key cleanup failed");
                return Err(ApiError::internal());
            }
        }
    }

    let cookie = Zeroizing::new(super::session::session_cookie(
        &token,
        state.config.session_ttl().as_secs(),
        state.config.cookie_secure(),
    ));
    let mut response = Json(LoginResponse {
        id: account.id,
        username: account.username,
        message: "Login successful",
    })
    .into_response();
    response.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_str(&cookie).map_err(|_| ApiError::internal())?,
    );
    Ok(response)
}
