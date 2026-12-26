use super::recovery_key::IssuedKey;
use crate::{
    error::{ApiError, ApiJson},
    repositories::accounts,
    security::abuse::ClientAddress,
    services::auth,
    state::AppState,
};
use axum::{Extension, Json, extract::State, http::StatusCode};
use serde::{Deserialize, Serialize};
use sqlx::Error as SqlxError;
use uuid::Uuid;
use zeroize::Zeroizing;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegisterRequest {
    username: String,
    password: String,
}

#[derive(Serialize)]
pub struct RegisterResponse {
    id: String,
    username: String,
    message: &'static str,
    recovery_key: IssuedKey,
}

pub async fn register(
    State(state): State<AppState>,
    Extension(client): Extension<ClientAddress>,
    ApiJson(input): ApiJson<RegisterRequest>,
) -> Result<(StatusCode, Json<RegisterResponse>), ApiError> {
    let password = Zeroizing::new(input.password);
    let username = auth::canonical_username(&input.username).ok_or(ApiError::bad_request())?;
    if !auth::valid_registration_password(&password) {
        return Err(ApiError::bad_request());
    }
    if !state.abuse.allow_registration(&client) {
        return Err(ApiError::too_many_requests(3600));
    }

    let id = Uuid::new_v4().to_string();
    let data_key = Zeroizing::new(crate::security::encryption::generate_key());
    let recovery_key_bytes = Zeroizing::new(crate::security::encryption::generate_key());
    let sharing_key_material = crate::security::profile_sharing::generate_recipient_key_material(
        &data_key[..],
        Uuid::parse_str(&id).map_err(|_| ApiError::internal())?,
    )
    .map_err(|_| {
        tracing::error!("Account recipient-key creation failed");
        ApiError::internal()
    })?;
    let recovery_envelope = crate::security::encryption::wrap_key_for_recovery(
        &data_key[..],
        &recovery_key_bytes[..],
        &id,
    )
    .map_err(|_| {
        tracing::error!("Recovery envelope creation failed");
        ApiError::internal()
    })?;
    let worker_password = password;
    let worker_data_key = Zeroizing::new(*data_key);
    let worker_account_id = id.clone();
    let permit = state
        .kdf_slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| ApiError::service_unavailable())?;
    let (password_hash, password_envelope) = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let password_hash =
            crate::security::password::hash_password(&worker_password).map_err(|_| ())?;
        let password_envelope = crate::security::key_envelope::wrap_data_key_with_password(
            &worker_data_key[..],
            &worker_password,
            &worker_account_id,
        )
        .map_err(|_| ())?;
        Ok::<_, ()>((password_hash, password_envelope))
    })
    .await
    .map_err(|_| {
        tracing::error!("Account key initialization worker failed");
        ApiError::internal()
    })?
    .map_err(|_| {
        tracing::error!("Account key initialization failed");
        ApiError::internal()
    })?;

    if let Err(error) = accounts::create_with_key_envelopes(
        &state.db,
        accounts::NewAccountKeyEnvelopes {
            account_id: &id,
            username: &username,
            password_hash: &password_hash,
            password_wrapped_key: &password_envelope,
            recovery_wrapped_key: &recovery_envelope,
            sharing_public_key: &sharing_key_material.public_key,
            sharing_private_key_envelope: &sharing_key_material.private_key_envelope,
        },
    )
    .await
    {
        if let SqlxError::Database(ref database_error) = error
            && database_error.is_unique_violation()
        {
            return Err(ApiError::conflict());
        }
        tracing::error!("Account and recovery-envelope creation failed");
        return Err(ApiError::internal());
    }

    Ok((
        StatusCode::CREATED,
        Json(RegisterResponse {
            id,
            username,
            message: "Account created. Save your recovery key securely; it will not be shown again.",
            recovery_key: IssuedKey::from_bytes(&recovery_key_bytes),
        }),
    ))
}
