use crate::{
    error::{ApiError, ApiJson},
    repositories::{accounts, sessions},
    security::{
        abuse::ClientAddress,
        authentication::AuthenticatedAccount,
        key_envelope,
        password::{self, PasswordVerification},
        session, sharing_keys,
    },
    services::auth,
    state::AppState,
};
use axum::{
    Extension, Json,
    extract::State,
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};
use std::time::Duration;
use zeroize::Zeroizing;

const VAULT_IDLE_LOCK: Duration = Duration::from_secs(15 * 60);
const MIGRATION_REQUIRED: &str =
    "This legacy account requires recovery-based key migration before vault access.";
const VAULT_UNAVAILABLE: &str =
    "The vault key is unavailable or invalid. No key material was changed.";

#[derive(Serialize)]
pub struct VaultStatusResponse {
    vault_state: &'static str,
    message: &'static str,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultUnlockRequest {
    password: String,
}

#[derive(Serialize)]
pub struct VaultMutationResponse {
    vault_state: &'static str,
    message: &'static str,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PasswordChangeRequest {
    current_password: String,
    new_password: String,
}

enum UnlockWorkError {
    Password,
    Envelope,
    Worker,
}

enum PasswordChangeWorkError {
    CurrentPassword,
    Envelope,
    Worker,
}

pub async fn status(
    State(state): State<AppState>,
    Extension(account): Extension<AuthenticatedAccount>,
    headers: HeaderMap,
) -> Result<Json<VaultStatusResponse>, ApiError> {
    let token_hash = authenticated_session_hash(&headers)?;
    let lifecycle = state.vault_lifecycle.read().await;
    let remaining = sessions::remaining_absolute_lifetime(
        &state.db,
        &token_hash,
        &account.id,
        state.config.session_ttl().as_secs(),
    )
    .await
    .map_err(|_| {
        tracing::error!("Vault status session validation failed");
        ApiError::internal()
    })?;
    if remaining.is_none() {
        drop(lifecycle);
        clear_expired_session_key(&state, &token_hash).await?;
        return Err(ApiError::unauthorized());
    }

    let unlocked = state
        .vault_keys
        .is_unlocked(&token_hash, &account.id)
        .map_err(|_| {
            tracing::error!("Vault status key lookup failed");
            ApiError::internal()
        })?;
    if unlocked {
        return Ok(Json(VaultStatusResponse {
            vault_state: "unlocked",
            message: "Vault unlocked in this session.",
        }));
    }

    let password_envelope = accounts::find_password_key_envelope(&state.db, &account.id)
        .await
        .map_err(|_| {
            tracing::error!("Vault status envelope lookup failed");
            ApiError::internal()
        })?;
    let recovery_envelope = accounts::find_recovery_envelope(&state.db, &account.id)
        .await
        .map_err(|_| {
            tracing::error!("Vault status recovery-envelope lookup failed");
            ApiError::internal()
        })?;
    match (password_envelope, recovery_envelope) {
        (Some(password), Some(recovery))
            if valid_password_envelope_record(&password)
                && valid_recovery_envelope_record(&recovery) =>
        {
            Ok(Json(VaultStatusResponse {
                vault_state: "locked",
                message: "Unlock the vault to enable key access in this session.",
            }))
        }
        (None, Some(recovery)) if valid_recovery_envelope_record(&recovery) => {
            Ok(Json(VaultStatusResponse {
                vault_state: "migration_required",
                message: MIGRATION_REQUIRED,
            }))
        }
        (Some(_), _) | (None, Some(_)) => Ok(Json(VaultStatusResponse {
            vault_state: "unavailable",
            message: VAULT_UNAVAILABLE,
        })),
        (None, None) => Ok(Json(VaultStatusResponse {
            vault_state: "unavailable",
            message: VAULT_UNAVAILABLE,
        })),
    }
}

pub async fn unlock(
    State(state): State<AppState>,
    Extension(account): Extension<AuthenticatedAccount>,
    Extension(client): Extension<ClientAddress>,
    headers: HeaderMap,
    ApiJson(input): ApiJson<VaultUnlockRequest>,
) -> Result<Json<VaultMutationResponse>, ApiError> {
    let password = Zeroizing::new(input.password);
    if !auth::valid_login_password(&password) {
        return Err(ApiError::unauthorized());
    }
    let token_hash = authenticated_session_hash(&headers)?;
    let unlock_epoch = state.vault_epoch();
    if !state.abuse.allow_vault_unlock(&client, &account.id) {
        return Err(ApiError::too_many_requests(60));
    }

    let current_account = accounts::find_by_id(&state.db, &account.id)
        .await
        .map_err(|_| {
            tracing::error!("Vault account lookup failed");
            ApiError::internal()
        })?
        .ok_or_else(ApiError::unauthorized)?;
    let envelope = load_password_envelope_or_legacy(&state, &account.id).await?;
    let stored_hash = current_account.password_hash.clone();
    let envelope_bytes = envelope.wrapped_key.clone();
    let worker_password = password;
    let permit = state
        .kdf_slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| ApiError::service_unavailable())?;
    let account_id = account.id.clone();
    let data_key = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        match password::verify_password(&worker_password, &stored_hash) {
            PasswordVerification::Valid { .. } => {}
            PasswordVerification::Invalid | PasswordVerification::MalformedHash => {
                return Err(UnlockWorkError::Password);
            }
        }
        key_envelope::unwrap_data_key_with_password(&envelope_bytes, &worker_password, &account_id)
            .map_err(|_| UnlockWorkError::Envelope)
    })
    .await
    .map_err(|_| UnlockWorkError::Worker)
    .map_err(|_| {
        tracing::error!("Vault unlock worker failed");
        ApiError::internal()
    })?
    .map_err(|error| match error {
        UnlockWorkError::Password => ApiError::unauthorized(),
        UnlockWorkError::Envelope => vault_unavailable_error(),
        UnlockWorkError::Worker => ApiError::internal(),
    })?;

    let lifecycle = state.vault_lifecycle.read().await;
    if state.vault_epoch() != unlock_epoch {
        return Err(ApiError::conflict());
    }
    let remaining = sessions::remaining_absolute_lifetime(
        &state.db,
        &token_hash,
        &account.id,
        state.config.session_ttl().as_secs(),
    )
    .await
    .map_err(|_| {
        tracing::error!("Vault unlock session revalidation failed");
        ApiError::internal()
    })?;
    let Some(remaining_seconds) = remaining else {
        drop(lifecycle);
        clear_expired_session_key(&state, &token_hash).await?;
        return Err(ApiError::unauthorized());
    };

    let latest_account = accounts::find_by_id(&state.db, &account.id)
        .await
        .map_err(|_| {
            tracing::error!("Vault unlock credential revalidation failed");
            ApiError::internal()
        })?
        .ok_or_else(ApiError::unauthorized)?;
    let latest_envelope = accounts::find_password_key_envelope(&state.db, &account.id)
        .await
        .map_err(|_| {
            tracing::error!("Vault unlock envelope revalidation failed");
            ApiError::internal()
        })?
        .ok_or_else(vault_unavailable_error)?;
    if latest_account.password_hash != current_account.password_hash
        || latest_envelope.wrapped_key != envelope.wrapped_key
        || !valid_password_envelope_record(&latest_envelope)
    {
        return Err(ApiError::conflict());
    }

    if sharing_keys::ensure_account_key(&state.db, &account.id, &data_key[..])
        .await
        .is_err()
    {
        // Sharing-key initialization is optional for account unlock. Keep
        // Task 1–6 vault access available; sharing routes fail closed until a
        // valid recipient-key envelope is present.
        tracing::warn!("Recipient sharing-key initialization deferred");
    }

    let absolute_lifetime = Duration::from_secs(remaining_seconds);
    let idle_timeout = VAULT_IDLE_LOCK
        .min(state.config.session_idle_ttl())
        .min(absolute_lifetime);
    state
        .vault_keys
        .unlock(
            &token_hash,
            &account.id,
            &data_key[..],
            absolute_lifetime,
            idle_timeout,
        )
        .map_err(|error| match error {
            crate::security::vault_keys::VaultKeyError::AlreadyUnlocked => ApiError::conflict(),
            _ => {
                tracing::error!("Vault key store rejected a valid unlock");
                ApiError::internal()
            }
        })?;
    state.abuse.vault_unlock_succeeded(&account.id);

    Ok(Json(VaultMutationResponse {
        vault_state: "unlocked",
        message: "Vault unlocked for this session.",
    }))
}

pub async fn lock(
    State(state): State<AppState>,
    Extension(account): Extension<AuthenticatedAccount>,
    headers: HeaderMap,
) -> Result<Json<VaultMutationResponse>, ApiError> {
    let token_hash = authenticated_session_hash(&headers)?;
    let _lifecycle = state.vault_lifecycle.write().await;
    let remaining = sessions::remaining_absolute_lifetime(
        &state.db,
        &token_hash,
        &account.id,
        state.config.session_ttl().as_secs(),
    )
    .await
    .map_err(|_| {
        tracing::error!("Vault lock session validation failed");
        ApiError::internal()
    })?;
    if remaining.is_none() {
        state.bump_vault_epoch();
        state.vault_keys.lock_session(&token_hash).map_err(|_| {
            tracing::error!("Expired vault key cleanup failed");
            ApiError::internal()
        })?;
        return Err(ApiError::unauthorized());
    }

    state.vault_keys.lock_session(&token_hash).map_err(|_| {
        tracing::error!("Vault lock failed");
        ApiError::internal()
    })?;
    state.bump_vault_epoch();
    Ok(Json(VaultMutationResponse {
        vault_state: "locked",
        message: "Vault locked for this session.",
    }))
}

pub async fn change_password(
    State(state): State<AppState>,
    Extension(account): Extension<AuthenticatedAccount>,
    Extension(client): Extension<ClientAddress>,
    headers: HeaderMap,
    ApiJson(input): ApiJson<PasswordChangeRequest>,
) -> Result<Response, ApiError> {
    let current_password = Zeroizing::new(input.current_password);
    let new_password = Zeroizing::new(input.new_password);
    if !auth::valid_login_password(&current_password)
        || !auth::valid_registration_password(&new_password)
        || current_password.as_str() == new_password.as_str()
    {
        return Err(ApiError::bad_request());
    }
    let token_hash = authenticated_session_hash(&headers)?;
    if !state.abuse.allow_vault_unlock(&client, &account.id) {
        return Err(ApiError::too_many_requests(60));
    }

    let current_account = accounts::find_by_id(&state.db, &account.id)
        .await
        .map_err(|_| {
            tracing::error!("Password change account lookup failed");
            ApiError::internal()
        })?
        .ok_or_else(ApiError::unauthorized)?;
    let envelope = load_password_envelope_or_legacy(&state, &account.id).await?;
    let envelope_bytes = envelope.wrapped_key.clone();
    let current_hash = current_account.password_hash.clone();
    let account_id = account.id.clone();
    let permit = state
        .kdf_slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| ApiError::service_unavailable())?;
    let replacement = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        match password::verify_password(&current_password, &current_hash) {
            PasswordVerification::Valid { .. } => {}
            PasswordVerification::Invalid | PasswordVerification::MalformedHash => {
                return Err(PasswordChangeWorkError::CurrentPassword);
            }
        }
        let data_key = key_envelope::unwrap_data_key_with_password(
            &envelope_bytes,
            &current_password,
            &account_id,
        )
        .map_err(|_| PasswordChangeWorkError::Envelope)?;
        let replacement_hash =
            password::hash_password(&new_password).map_err(|_| PasswordChangeWorkError::Worker)?;
        let replacement_envelope =
            key_envelope::wrap_data_key_with_password(&data_key[..], &new_password, &account_id)
                .map_err(|_| PasswordChangeWorkError::Worker)?;
        Ok::<_, PasswordChangeWorkError>((replacement_hash, replacement_envelope))
    })
    .await
    .map_err(|_| PasswordChangeWorkError::Worker)
    .map_err(|_| {
        tracing::error!("Password change worker failed");
        ApiError::internal()
    })?
    .map_err(|error| match error {
        PasswordChangeWorkError::CurrentPassword => ApiError::unauthorized(),
        PasswordChangeWorkError::Envelope => vault_unavailable_error(),
        PasswordChangeWorkError::Worker => ApiError::internal(),
    })?;

    let _lifecycle = state.vault_lifecycle.write().await;
    let remaining = sessions::remaining_absolute_lifetime(
        &state.db,
        &token_hash,
        &account.id,
        state.config.session_ttl().as_secs(),
    )
    .await
    .map_err(|_| {
        tracing::error!("Password change session revalidation failed");
        ApiError::internal()
    })?;
    if remaining.is_none() {
        state.bump_vault_epoch();
        state.vault_keys.lock_session(&token_hash).map_err(|_| {
            tracing::error!("Expired vault key cleanup failed");
            ApiError::internal()
        })?;
        return Err(ApiError::unauthorized());
    }

    let changed = accounts::change_password_and_revoke_sessions(
        &state.db,
        &account.id,
        &current_account.password_hash,
        &replacement.0,
        &envelope.wrapped_key,
        &replacement.1,
    )
    .await
    .map_err(|_| {
        tracing::error!("Password change transaction failed");
        ApiError::internal()
    })?;
    if !changed {
        return Err(ApiError::conflict());
    }
    state.bump_vault_epoch();
    state.vault_keys.lock_account(&account.id).map_err(|_| {
        tracing::error!("Password change vault-key invalidation failed");
        ApiError::internal()
    })?;
    state.abuse.vault_unlock_succeeded(&account.id);

    let cookie = session::session_cookie("", 0, state.config.cookie_secure());
    let mut response = StatusCode::NO_CONTENT.into_response();
    response.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_str(&cookie).map_err(|_| ApiError::internal())?,
    );
    Ok(response)
}

fn authenticated_session_hash(headers: &HeaderMap) -> Result<String, ApiError> {
    let token = session::session_token(headers).ok_or_else(ApiError::unauthorized)?;
    Ok(session::token_digest(&token))
}

async fn clear_expired_session_key(state: &AppState, token_hash: &str) -> Result<(), ApiError> {
    let _lifecycle = state.vault_lifecycle.write().await;
    state.bump_vault_epoch();
    state.vault_keys.lock_session(token_hash).map_err(|_| {
        tracing::error!("Expired session vault-key cleanup failed");
        ApiError::internal()
    })?;
    Ok(())
}

async fn load_password_envelope_or_legacy(
    state: &AppState,
    account_id: &str,
) -> Result<accounts::PasswordKeyEnvelope, ApiError> {
    let password_envelope = accounts::find_password_key_envelope(&state.db, account_id)
        .await
        .map_err(|_| {
            tracing::error!("Password key-envelope lookup failed");
            ApiError::internal()
        })?;
    let recovery_envelope = accounts::find_recovery_envelope(&state.db, account_id)
        .await
        .map_err(|_| {
            tracing::error!("Recovery key-envelope lookup failed");
            ApiError::internal()
        })?;
    match (password_envelope, recovery_envelope) {
        (Some(password), Some(recovery))
            if valid_password_envelope_record(&password)
                && valid_recovery_envelope_record(&recovery) =>
        {
            Ok(password)
        }
        (None, Some(recovery)) if valid_recovery_envelope_record(&recovery) => Err(ApiError::new(
            StatusCode::CONFLICT,
            "migration_required",
            MIGRATION_REQUIRED,
        )),
        _ => Err(vault_unavailable_error()),
    }
}

fn valid_password_envelope_record(envelope: &accounts::PasswordKeyEnvelope) -> bool {
    envelope.crypto_version == i64::from(key_envelope::PASSWORD_ENVELOPE_VERSION)
        && envelope.kdf_profile == i64::from(key_envelope::PASSWORD_KDF_PROFILE)
        && key_envelope::has_supported_envelope_header(&envelope.wrapped_key)
}

fn valid_recovery_envelope_record(envelope: &accounts::RecoveryKeyEnvelope) -> bool {
    envelope.crypto_version == 1
        && crate::security::encryption::has_supported_recovery_envelope_header(
            &envelope.wrapped_key,
        )
}

fn vault_unavailable_error() -> ApiError {
    ApiError::new(StatusCode::CONFLICT, "vault_unavailable", VAULT_UNAVAILABLE)
}
