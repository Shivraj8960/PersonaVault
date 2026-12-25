use super::{
    abuse::ClientAddress,
    authentication::AuthenticatedAccount,
    encryption, key_envelope, password,
    recovery_key::{self, IssuedKey},
    session,
};
use crate::{
    error::{ApiError, ApiJson},
    repositories::{accounts, recovery},
    services::auth,
    state::AppState,
};
use axum::{Extension, Json, extract::State, http::HeaderMap};
use serde::{Deserialize, Serialize};
use tokio::sync::OwnedSemaphorePermit;
use zeroize::Zeroizing;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResetRequest {
    username: String,
    recovery_key: String,
    new_password: String,
}

#[derive(Serialize)]
pub struct ResetResult {
    message: &'static str,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RotateRequest {
    current_password: String,
}

#[derive(Serialize)]
pub struct RotationResult {
    recovery_key: IssuedKey,
}

#[derive(Serialize)]
pub struct RecoveryStatus {
    envelope_available: bool,
    crypto_version: Option<u8>,
    migration_required: bool,
    rotation_available: bool,
}

async fn lookup(state: &AppState, username: &str) -> Result<Option<recovery::Snapshot>, ApiError> {
    recovery::find(&state.db, username).await.map_err(|_| {
        tracing::error!("Recovery record lookup failed");
        ApiError::internal()
    })
}

fn kdf_slot(state: &AppState) -> Result<OwnedSemaphorePermit, ApiError> {
    state
        .kdf_slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| ApiError::too_many_requests(1))
}

pub async fn status(
    State(state): State<AppState>,
    Extension(owner): Extension<AuthenticatedAccount>,
) -> Result<Json<RecoveryStatus>, ApiError> {
    let record = lookup(&state, &owner.username)
        .await?
        .filter(|r| r.id == owner.id);
    let available = record.is_some();
    let rotation_available = record.is_some_and(|r| r.password_envelope.is_some());
    Ok(Json(RecoveryStatus {
        envelope_available: available,
        crypto_version: available.then_some(1),
        migration_required: available && !rotation_available,
        rotation_available,
    }))
}

pub async fn reset_password(
    State(state): State<AppState>,
    Extension(client): Extension<ClientAddress>,
    ApiJson(input): ApiJson<ResetRequest>,
) -> Result<Json<ResetResult>, ApiError> {
    let encoded_key = Zeroizing::new(input.recovery_key);
    let password = Zeroizing::new(input.new_password);
    let username = auth::canonical_username(&input.username);
    if !state
        .abuse
        .allow_recovery(&client, username.as_deref().unwrap_or(""), "reset")
    {
        return Err(ApiError::too_many_requests(60));
    }
    if !auth::valid_registration_password(&password) {
        return Err(ApiError::bad_request());
    }
    let username = username.ok_or_else(ApiError::unauthorized)?;
    let key = recovery_key::decode(&encoded_key).ok_or_else(ApiError::unauthorized)?;
    drop(encoded_key);
    let record = lookup(&state, &username).await?;
    // For a missing or unsupported record, perform the same small AEAD operation.
    // Dummy input can never authorize a reset: a real snapshot is also required.
    let mut dummy = [0u8; 65];
    dummy[..5].copy_from_slice(b"PVRE\x01");
    let (id, envelope) = record.as_ref().map_or(
        ("00000000-0000-0000-0000-000000000000", dummy.as_slice()),
        |r| (r.id.as_str(), r.recovery_envelope.as_slice()),
    );
    let data_key = encryption::unwrap_key_from_recovery(envelope, &key[..], id)
        .map_err(|_| ApiError::unauthorized())?;
    drop(key);
    let record = record.ok_or_else(ApiError::unauthorized)?;
    let permit = kdf_slot(&state)?;
    let id = record.id.clone();
    let (hash, envelope) = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let hash = password::hash_password(&password).map_err(|_| ApiError::internal())?;
        let wrapped = key_envelope::wrap_data_key_with_password(&data_key[..], &password, &id)
            .map_err(|_| ApiError::internal())?;
        Ok::<_, ApiError>((hash, wrapped))
    })
    .await
    .map_err(|_| ApiError::internal())??;

    // Once commit starts, finish invalidation even if the HTTP client disconnects.
    tokio::spawn(async move {
        let _lifecycle = state.vault_lifecycle.write().await;
        let changed =
            accounts::reset_password_and_revoke_sessions(&state.db, &record, &hash, &envelope)
                .await
                .map_err(|_| {
                    tracing::error!("Recovery transaction failed");
                    ApiError::internal()
                })?;
        if !changed {
            return Err(ApiError::unauthorized());
        }
        state.bump_vault_epoch();
        state.vault_keys.evict_account(&record.id);
        Ok(())
    })
    .await
    .map_err(|_| ApiError::internal())??;
    Ok(Json(ResetResult {
        message: "Password reset. Sign in again with your new password.",
    }))
}

pub async fn rotate_key(
    State(state): State<AppState>,
    Extension(owner): Extension<AuthenticatedAccount>,
    Extension(client): Extension<ClientAddress>,
    headers: HeaderMap,
    ApiJson(input): ApiJson<RotateRequest>,
) -> Result<Json<RotationResult>, ApiError> {
    let password = Zeroizing::new(input.current_password);
    if !state
        .abuse
        .allow_recovery(&client, &owner.username, "rotate")
    {
        return Err(ApiError::too_many_requests(60));
    }
    if !auth::valid_login_password(&password) {
        return Err(ApiError::unauthorized());
    }
    let token = session::session_token(&headers).ok_or_else(ApiError::unauthorized)?;
    let digest = session::token_digest(&token);
    let record = lookup(&state, &owner.username)
        .await?
        .filter(|r| r.id == owner.id)
        .ok_or_else(ApiError::unauthorized)?;
    let permit = kdf_slot(&state)?;
    let (record, replacement, key) = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        if !matches!(
            password::verify_password(&password, &record.password_hash),
            password::PasswordVerification::Valid { .. }
        ) {
            return Err(ApiError::unauthorized());
        }
        let wrapper = record
            .password_envelope
            .as_deref()
            .ok_or_else(ApiError::unauthorized)?;
        let data_key = key_envelope::unwrap_data_key_with_password(wrapper, &password, &record.id)
            .map_err(|_| ApiError::unauthorized())?;
        let key = Zeroizing::new(encryption::generate_key());
        let replacement = encryption::wrap_key_for_recovery(&data_key[..], &key[..], &record.id)
            .map_err(|_| ApiError::internal())?;
        Ok((record, replacement, key))
    })
    .await
    .map_err(|_| ApiError::internal())??;

    let _lifecycle = state.vault_lifecycle.write().await;
    let changed = recovery::rotate(
        &state.db,
        &record,
        &replacement,
        &digest,
        state.config.session_ttl().as_secs(),
    )
    .await
    .map_err(|_| {
        tracing::error!("Recovery key rotation failed");
        ApiError::internal()
    })?;
    if !changed {
        return Err(ApiError::unauthorized());
    }
    Ok(Json(RotationResult {
        recovery_key: IssuedKey::from_bytes(&key),
    }))
}
