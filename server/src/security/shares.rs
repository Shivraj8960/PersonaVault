use super::{
    abuse::ClientAddress,
    authentication::AuthenticatedAccount,
    profile_sharing::{
        self, EncryptedShareSnapshot, ProfileSharingError, ShareBinding, SharedFieldSelection,
        SharedProfileSnapshot,
    },
    profiles, sharing_keys,
};
use crate::{
    error::{ApiError, ApiJson},
    repositories::{accounts, profiles as profile_records, shares as records},
    services::auth,
    state::AppState,
};
use axum::{
    Extension, Json,
    extract::{Path, Query, State},
    http::StatusCode,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

const SHARE_UNAVAILABLE: &str = "The requested share is unavailable.";
const RECIPIENT_UNAVAILABLE: &str = "The recipient could not be used for sharing.";
const MAX_PAGE_SIZE: u32 = 50;
const MAX_PAGE_NUMBER: u32 = 10_000;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShareRequest {
    recipient_username: String,
    selection: SharedFieldSelection,
    expires_at: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SharePreviewRequest {
    recipient_username: String,
    selection: SharedFieldSelection,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShareRefreshRequest {
    expected_snapshot_revision: Uuid,
}

#[derive(Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct SharePageQuery {
    page: u32,
    page_size: u32,
}

#[derive(Serialize)]
pub struct SharePreviewResponse {
    preview: SharedProfileSnapshot,
}

#[derive(Serialize)]
pub struct ShareCreatedResponse {
    share_id: String,
    state: String,
    snapshot_revision: Uuid,
    snapshot_published_at: String,
    expires_at: Option<String>,
}

#[derive(Serialize)]
pub struct ShareMutationResponse {
    message: &'static str,
    state: Option<String>,
}

#[derive(Serialize)]
pub struct ShareListResponse {
    items: Vec<ShareListItem>,
    page: u32,
    page_size: u32,
    has_more: bool,
}

#[derive(Serialize)]
pub struct ShareListItem {
    share_id: String,
    profile_id: String,
    owner_username: String,
    recipient_username: String,
    state: String,
    permission: String,
    snapshot_revision: String,
    snapshot_published_at: String,
    created_at: String,
    expires_at: Option<String>,
    selection: SharedFieldSelection,
}

#[derive(Serialize)]
pub struct SharedSnapshotResponse {
    snapshot: SharedProfileSnapshot,
}

pub async fn preview(
    State(state): State<AppState>,
    Extension(owner): Extension<AuthenticatedAccount>,
    Extension(client): Extension<ClientAddress>,
    headers: axum::http::HeaderMap,
    Path(raw_profile_id): Path<String>,
    ApiJson(request): ApiJson<SharePreviewRequest>,
) -> Result<Json<SharePreviewResponse>, ApiError> {
    if !state
        .abuse
        .allow_share_recipient_resolution(&client, &owner.id)
    {
        return Err(ApiError::too_many_requests(3600));
    }
    let target = resolve_recipient(&state, &owner, &request.recipient_username).await?;
    let _lifecycle = state.vault_lifecycle.read().await;
    let data_key = profiles::unlocked_key(&state, &owner, &headers).await?;
    let profile_id = parse_uuid(&raw_profile_id)?;
    let source = profile_records::find(&state.db, &owner.id, &profile_id.to_string())
        .await
        .map_err(|_| internal_share_error("Share preview source lookup failed"))?
        .ok_or_else(ApiError::not_found)?;
    let document = profiles::decrypt_document(&source, &data_key[..])?;
    let binding = ShareBinding {
        share_id: Uuid::new_v4(),
        owner_account_id: parse_uuid(&owner.id)?,
        recipient_account_id: target,
        source_profile_id: profile_id,
        snapshot_revision: Uuid::new_v4(),
    };
    let published_at = profile_records::database_now(&state.db)
        .await
        .map_err(|_| internal_share_error("Share preview timestamp lookup failed"))?;
    let preview =
        profile_sharing::project_snapshot(&document, binding, published_at, request.selection)
            .map_err(selection_error)?;
    Ok(Json(SharePreviewResponse { preview }))
}

pub async fn create(
    State(state): State<AppState>,
    Extension(owner): Extension<AuthenticatedAccount>,
    Extension(client): Extension<ClientAddress>,
    headers: axum::http::HeaderMap,
    Path(raw_profile_id): Path<String>,
    ApiJson(request): ApiJson<ShareRequest>,
) -> Result<(StatusCode, Json<ShareCreatedResponse>), ApiError> {
    if !state.abuse.allow_share_invitation(&client, &owner.id)
        || !state
            .abuse
            .allow_share_recipient_resolution(&client, &owner.id)
    {
        return Err(ApiError::too_many_requests(3600));
    }
    let target_id = resolve_recipient(&state, &owner, &request.recipient_username).await?;
    if target_id.to_string() == owner.id {
        return Err(recipient_unavailable());
    }
    let selection_mask = request.selection.to_mask().map_err(selection_error)?;
    let expiry = validate_expiration(&state, request.expires_at.as_deref()).await?;

    let _lifecycle = state.vault_lifecycle.read().await;
    let data_key = profiles::unlocked_key(&state, &owner, &headers).await?;
    let profile_id = parse_uuid(&raw_profile_id)?;
    let source = profile_records::find(&state.db, &owner.id, &profile_id.to_string())
        .await
        .map_err(|_| internal_share_error("Share source lookup failed"))?
        .ok_or_else(ApiError::not_found)?;
    let document = profiles::decrypt_document(&source, &data_key[..])?;
    let recipient_key = accounts::find_sharing_key(&state.db, &target_id.to_string())
        .await
        .map_err(|_| internal_share_error("Share recipient-key lookup failed"))?
        .ok_or_else(recipient_unavailable)?;
    if recipient_key.crypto_version != 1
        || profile_sharing::validate_recipient_public_key(&recipient_key.public_key).is_err()
    {
        return Err(recipient_unavailable());
    }

    let share_id = Uuid::new_v4();
    let snapshot_revision = Uuid::new_v4();
    let published_at = profile_records::database_now(&state.db)
        .await
        .map_err(|_| internal_share_error("Share timestamp lookup failed"))?;
    let binding = ShareBinding {
        share_id,
        owner_account_id: parse_uuid(&owner.id)?,
        recipient_account_id: target_id,
        source_profile_id: profile_id,
        snapshot_revision,
    };
    let snapshot = profile_sharing::project_snapshot(
        &document,
        binding,
        published_at.clone(),
        request.selection,
    )
    .map_err(selection_error)?;
    let snapshot_plaintext = Zeroizing::new(
        serde_json::to_vec(&snapshot)
            .map_err(|_| internal_share_error("Share snapshot serialization failed"))?,
    );
    let permit = state
        .profile_sharing_slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| ApiError::too_many_requests(1))?;
    let sharing_key = profile_sharing::generate_sharing_key();
    let encrypted =
        profile_sharing::encrypt_snapshot(&sharing_key[..], binding, &snapshot_plaintext)
            .map_err(crypto_error)?;
    let wrapped_key =
        profile_sharing::wrap_sharing_key(&recipient_key.public_key, binding, &sharing_key[..])
            .map_err(crypto_error)?;
    drop(permit);

    let now = profile_records::database_now(&state.db)
        .await
        .map_err(|_| internal_share_error("Share timestamp lookup failed"))?;
    let result = records::create_if_current(
        &state.db,
        &source,
        records::NewShareRecord {
            share_id: &share_id.to_string(),
            recipient_id: &target_id.to_string(),
            wrapped_share_key: &wrapped_key,
            payload_nonce: &encrypted.nonce,
            payload_ciphertext: &encrypted.ciphertext,
            snapshot_revision: &snapshot_revision.to_string(),
            selected_fields: selection_mask,
            snapshot_published_at: &published_at,
            expires_at: expiry.as_deref(),
            now: &now,
        },
    )
    .await
    .map_err(|_| internal_share_error("Share creation transaction failed"))?;
    match result {
        records::CreateShareResult::Created => Ok((
            StatusCode::CREATED,
            Json(ShareCreatedResponse {
                share_id: share_id.to_string(),
                state: "pending".to_owned(),
                snapshot_revision,
                snapshot_published_at: published_at,
                expires_at: expiry,
            }),
        )),
        records::CreateShareResult::SourceChanged => Err(share_conflict()),
        records::CreateShareResult::AlreadyActive => Err(ApiError::conflict()),
        records::CreateShareResult::LimitReached => Err(ApiError::too_many_requests(3600)),
    }
}

pub async fn outgoing(
    State(state): State<AppState>,
    Extension(owner): Extension<AuthenticatedAccount>,
    Query(query): Query<SharePageQuery>,
) -> Result<Json<ShareListResponse>, ApiError> {
    let (page, page_size, offset) = validate_page(query)?;
    let now = profile_records::database_now(&state.db)
        .await
        .map_err(|_| internal_share_error("Outgoing share timestamp lookup failed"))?;
    let (mut rows, has_more) = records::list_outgoing(&state.db, &owner.id, page_size, offset)
        .await
        .map_err(|_| internal_share_error("Outgoing share query failed"))?;
    for row in &mut rows {
        if row
            .expires_at
            .as_deref()
            .is_some_and(|expiry| expiry <= now.as_str())
        {
            records::expire_for_owner(&state.db, &owner.id, &row.share_id, &now)
                .await
                .map_err(|_| internal_share_error("Outgoing share expiration failed"))?;
            row.state = "expired".to_owned();
        }
    }
    Ok(Json(ShareListResponse {
        items: rows.into_iter().map(list_item).collect(),
        page,
        page_size,
        has_more,
    }))
}

pub async fn incoming(
    State(state): State<AppState>,
    Extension(recipient): Extension<AuthenticatedAccount>,
    Query(query): Query<SharePageQuery>,
) -> Result<Json<ShareListResponse>, ApiError> {
    let (page, page_size, offset) = validate_page(query)?;
    let now = profile_records::database_now(&state.db)
        .await
        .map_err(|_| internal_share_error("Incoming share timestamp lookup failed"))?;
    let (mut rows, has_more) = records::list_incoming(&state.db, &recipient.id, page_size, offset)
        .await
        .map_err(|_| internal_share_error("Incoming share query failed"))?;
    for row in &mut rows {
        if row
            .expires_at
            .as_deref()
            .is_some_and(|expiry| expiry <= now.as_str())
        {
            records::expire_for_recipient(&state.db, &recipient.id, &row.share_id, &now)
                .await
                .map_err(|_| internal_share_error("Incoming share expiration failed"))?;
            row.state = "expired".to_owned();
        }
    }
    Ok(Json(ShareListResponse {
        items: rows.into_iter().map(list_item).collect(),
        page,
        page_size,
        has_more,
    }))
}

pub async fn accept(
    State(state): State<AppState>,
    Extension(recipient): Extension<AuthenticatedAccount>,
    Path(raw_share_id): Path<String>,
) -> Result<Json<ShareMutationResponse>, ApiError> {
    transition(&state, &recipient.id, &raw_share_id, Transition::Accept).await?;
    Ok(Json(ShareMutationResponse {
        message: "Invitation accepted.",
        state: Some("accepted".to_owned()),
    }))
}

pub async fn decline(
    State(state): State<AppState>,
    Extension(recipient): Extension<AuthenticatedAccount>,
    Path(raw_share_id): Path<String>,
) -> Result<Json<ShareMutationResponse>, ApiError> {
    transition(&state, &recipient.id, &raw_share_id, Transition::Decline).await?;
    Ok(Json(ShareMutationResponse {
        message: "Invitation declined.",
        state: Some("declined".to_owned()),
    }))
}

enum Transition {
    Accept,
    Decline,
}

async fn transition(
    state: &AppState,
    recipient_id: &str,
    raw_share_id: &str,
    transition: Transition,
) -> Result<(), ApiError> {
    let share_id = parse_uuid(raw_share_id)?.to_string();
    let now = profile_records::database_now(&state.db)
        .await
        .map_err(|_| internal_share_error("Invitation timestamp lookup failed"))?;
    let changed = match transition {
        Transition::Accept => records::accept(&state.db, recipient_id, &share_id, &now).await,
        Transition::Decline => records::decline(&state.db, recipient_id, &share_id, &now).await,
    }
    .map_err(|_| internal_share_error("Invitation transition failed"))?;
    if changed {
        Ok(())
    } else {
        Err(ApiError::not_found())
    }
}

pub async fn revoke(
    State(state): State<AppState>,
    Extension(owner): Extension<AuthenticatedAccount>,
    Path(raw_share_id): Path<String>,
) -> Result<Json<ShareMutationResponse>, ApiError> {
    let share_id = parse_uuid(&raw_share_id)?.to_string();
    let now = profile_records::database_now(&state.db)
        .await
        .map_err(|_| internal_share_error("Share revocation timestamp lookup failed"))?;
    let changed = records::revoke(&state.db, &owner.id, &share_id, &now)
        .await
        .map_err(|_| internal_share_error("Share revocation transaction failed"))?;
    if !changed {
        return Err(ApiError::not_found());
    }
    Ok(Json(ShareMutationResponse {
        message: "Sharing access revoked.",
        state: Some("revoked".to_owned()),
    }))
}

pub async fn remove_received(
    State(state): State<AppState>,
    Extension(recipient): Extension<AuthenticatedAccount>,
    Path(raw_share_id): Path<String>,
) -> Result<Json<ShareMutationResponse>, ApiError> {
    let share_id = parse_uuid(&raw_share_id)?.to_string();
    let now = profile_records::database_now(&state.db)
        .await
        .map_err(|_| internal_share_error("Received share removal timestamp lookup failed"))?;
    let changed = records::remove_received(&state.db, &recipient.id, &share_id, &now)
        .await
        .map_err(|_| internal_share_error("Received share removal transaction failed"))?;
    if !changed {
        return Err(ApiError::not_found());
    }
    Ok(Json(ShareMutationResponse {
        message: "Received profile removed.",
        state: Some("removed".to_owned()),
    }))
}

pub async fn refresh(
    State(state): State<AppState>,
    Extension(owner): Extension<AuthenticatedAccount>,
    headers: axum::http::HeaderMap,
    Path(raw_share_id): Path<String>,
    ApiJson(request): ApiJson<ShareRefreshRequest>,
) -> Result<Json<ShareCreatedResponse>, ApiError> {
    let share_id = parse_uuid(&raw_share_id)?;
    let owner_id = parse_uuid(&owner.id)?;
    let _lifecycle = state.vault_lifecycle.read().await;
    let data_key = profiles::unlocked_key(&state, &owner, &headers).await?;
    let existing = records::find_for_owner(&state.db, &owner.id, &share_id.to_string())
        .await
        .map_err(|_| internal_share_error("Share refresh lookup failed"))?
        .ok_or_else(ApiError::not_found)?;
    let current_revision = Uuid::parse_str(&existing.snapshot_revision)
        .map_err(|_| internal_share_error("Stored share revision is invalid"))?;
    if current_revision != request.expected_snapshot_revision {
        return Err(share_conflict());
    }
    let now = profile_records::database_now(&state.db)
        .await
        .map_err(|_| internal_share_error("Share refresh timestamp lookup failed"))?;
    if !matches!(existing.state.as_str(), "pending" | "accepted")
        || existing.recipient_removed_at.is_some()
        || existing
            .expires_at
            .as_deref()
            .is_some_and(|expiry| expiry <= now.as_str())
    {
        return Err(ApiError::not_found());
    }
    let selection =
        SharedFieldSelection::from_mask(existing.selected_fields).map_err(crypto_error)?;
    let profile_id = parse_uuid(&existing.profile_id)?;
    let source = profile_records::find(&state.db, &owner.id, &profile_id.to_string())
        .await
        .map_err(|_| internal_share_error("Share refresh source lookup failed"))?
        .ok_or_else(ApiError::not_found)?;
    let document = profiles::decrypt_document(&source, &data_key[..])?;
    let recipient_key = accounts::find_sharing_key(&state.db, &existing.recipient_id)
        .await
        .map_err(|_| internal_share_error("Share refresh recipient-key lookup failed"))?
        .ok_or_else(ApiError::not_found)?;
    if recipient_key.crypto_version != 1
        || profile_sharing::validate_recipient_public_key(&recipient_key.public_key).is_err()
    {
        return Err(ApiError::not_found());
    }

    let snapshot_revision = Uuid::new_v4();
    let published_at = profile_records::database_now(&state.db)
        .await
        .map_err(|_| internal_share_error("Share refresh timestamp lookup failed"))?;
    let binding = ShareBinding {
        share_id,
        owner_account_id: owner_id,
        recipient_account_id: parse_uuid(&existing.recipient_id)?,
        source_profile_id: profile_id,
        snapshot_revision,
    };
    let snapshot =
        profile_sharing::project_snapshot(&document, binding, published_at.clone(), selection)
            .map_err(selection_error)?;
    let plaintext = Zeroizing::new(
        serde_json::to_vec(&snapshot)
            .map_err(|_| internal_share_error("Share refresh serialization failed"))?,
    );
    let permit = state
        .profile_sharing_slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| ApiError::too_many_requests(1))?;
    let sharing_key = profile_sharing::generate_sharing_key();
    let encrypted = profile_sharing::encrypt_snapshot(&sharing_key[..], binding, &plaintext)
        .map_err(crypto_error)?;
    let wrapped_key =
        profile_sharing::wrap_sharing_key(&recipient_key.public_key, binding, &sharing_key[..])
            .map_err(crypto_error)?;
    drop(permit);

    let now = profile_records::database_now(&state.db)
        .await
        .map_err(|_| internal_share_error("Share refresh timestamp lookup failed"))?;
    let changed = records::refresh_if_current(
        &state.db,
        &source,
        records::ShareRefresh {
            owner_id: &owner.id,
            share_id: &share_id.to_string(),
            expected_snapshot_revision: &request.expected_snapshot_revision.to_string(),
            new_snapshot_revision: &snapshot_revision.to_string(),
            wrapped_share_key: &wrapped_key,
            payload_nonce: &encrypted.nonce,
            payload_ciphertext: &encrypted.ciphertext,
            published_at: &published_at,
            now: &now,
        },
    )
    .await
    .map_err(|_| internal_share_error("Share refresh transaction failed"))?;
    if !changed {
        return Err(share_conflict());
    }
    Ok(Json(ShareCreatedResponse {
        share_id: share_id.to_string(),
        state: existing.state,
        snapshot_revision,
        snapshot_published_at: published_at,
        expires_at: existing.expires_at,
    }))
}

pub async fn read_snapshot(
    State(state): State<AppState>,
    Extension(recipient): Extension<AuthenticatedAccount>,
    headers: axum::http::HeaderMap,
    Path(raw_share_id): Path<String>,
) -> Result<Json<SharedSnapshotResponse>, ApiError> {
    let share_id = parse_uuid(&raw_share_id)?;
    let _lifecycle = state.vault_lifecycle.read().await;
    let now = profile_records::database_now(&state.db)
        .await
        .map_err(|_| internal_share_error("Received share timestamp lookup failed"))?;
    let payload =
        records::find_accepted_payload(&state.db, &recipient.id, &share_id.to_string(), &now)
            .await
            .map_err(|_| internal_share_error("Received share lookup failed"))?
            .ok_or_else(ApiError::not_found)?;
    let account_key = profiles::unlocked_key(&state, &recipient, &headers).await?;
    if payload.permission != "read" || payload.crypto_version != 1 {
        return Err(ApiError::not_found());
    }
    let binding = ShareBinding {
        share_id,
        owner_account_id: parse_uuid(&payload.owner_id)?,
        recipient_account_id: parse_uuid(&payload.recipient_id)?,
        source_profile_id: parse_uuid(&payload.profile_id)?,
        snapshot_revision: parse_uuid(&payload.snapshot_revision)?,
    };
    let private_key =
        sharing_keys::load_unlocked_private_key(&state.db, &recipient.id, &account_key[..])
            .await
            .map_err(|_| ApiError::not_found())?;
    let permit = state
        .profile_sharing_slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| ApiError::too_many_requests(1))?;
    let sharing_key =
        profile_sharing::unwrap_sharing_key(&private_key, binding, &payload.wrapped_share_key)
            .map_err(crypto_error)?;
    let encrypted = EncryptedShareSnapshot {
        crypto_version: payload.crypto_version as u8,
        nonce: payload.payload_nonce,
        ciphertext: payload.payload_ciphertext,
    };
    let plaintext = profile_sharing::decrypt_snapshot(&sharing_key[..], binding, &encrypted)
        .map_err(crypto_error)?;
    let snapshot: SharedProfileSnapshot = serde_json::from_slice(&plaintext)
        .map_err(|_| crypto_error(ProfileSharingError::InvalidEnvelope))?;
    let selection =
        SharedFieldSelection::from_mask(payload.selected_fields).map_err(crypto_error)?;
    if !valid_snapshot(
        &snapshot,
        binding,
        &payload.snapshot_published_at,
        selection,
    ) {
        return Err(ApiError::not_found());
    }
    drop(permit);
    Ok(Json(SharedSnapshotResponse { snapshot }))
}

async fn resolve_recipient(
    state: &AppState,
    owner: &AuthenticatedAccount,
    username: &str,
) -> Result<Uuid, ApiError> {
    let canonical = auth::canonical_username(username).ok_or_else(recipient_unavailable)?;
    let Some(recipient) = accounts::find_by_username(&state.db, &canonical)
        .await
        .map_err(|_| internal_share_error("Recipient account lookup failed"))?
    else {
        return Err(recipient_unavailable());
    };
    let account_id = Uuid::parse_str(&recipient.id).map_err(|_| recipient_unavailable())?;
    if account_id.to_string() == owner.id {
        return Err(recipient_unavailable());
    }
    let Some(key) = accounts::find_sharing_key(&state.db, &recipient.id)
        .await
        .map_err(|_| internal_share_error("Recipient sharing-key lookup failed"))?
    else {
        return Err(recipient_unavailable());
    };
    if key.crypto_version != 1
        || profile_sharing::validate_recipient_public_key(&key.public_key).is_err()
    {
        return Err(recipient_unavailable());
    }
    Ok(account_id)
}

async fn validate_expiration(
    state: &AppState,
    expires_at: Option<&str>,
) -> Result<Option<String>, ApiError> {
    let Some(expires_at) = expires_at else {
        return Ok(None);
    };
    let requested = parse_utc_timestamp(expires_at).ok_or_else(ApiError::bad_request)?;
    let now: i64 = sqlx::query_scalar("SELECT CAST(strftime('%s', 'now') AS INTEGER)")
        .fetch_one(&state.db)
        .await
        .map_err(|_| internal_share_error("Share expiration validation failed"))?;
    if requested <= now || requested > now.saturating_add(365 * 24 * 60 * 60) {
        return Err(ApiError::bad_request());
    }
    let normalized = format!("{}.000Z", &expires_at[..19]);
    Ok(Some(normalized))
}

fn parse_utc_timestamp(input: &str) -> Option<i64> {
    if input.len() != 20 || !input.is_ascii() || !input.ends_with('Z') {
        return None;
    }
    let bytes = input.as_bytes();
    if bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[10] != b'T'
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return None;
    }
    let year = digits(&bytes[0..4])? as i64;
    let month = digits(&bytes[5..7])? as i64;
    let day = digits(&bytes[8..10])? as i64;
    let hour = digits(&bytes[11..13])? as i64;
    let minute = digits(&bytes[14..16])? as i64;
    let second = digits(&bytes[17..19])? as i64;
    if !(1970..=9999).contains(&year)
        || !(1..=12).contains(&month)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return None;
    }
    let leap_year = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days_in_month = match month {
        2 if leap_year => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    if day < 1 || day > days_in_month {
        return None;
    }

    let adjusted_year = year - i64::from(month <= 2);
    let era = adjusted_year / 400;
    let year_of_era = adjusted_year - era * 400;
    let adjusted_month = month + if month > 2 { -3 } else { 9 };
    let day_of_year = (153 * adjusted_month + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    let days_since_epoch = era * 146_097 + day_of_era - 719_468;
    Some(days_since_epoch * 86_400 + hour * 3_600 + minute * 60 + second)
}

fn digits(bytes: &[u8]) -> Option<u32> {
    bytes.iter().try_fold(0u32, |value, byte| {
        byte.is_ascii_digit()
            .then_some(value * 10 + u32::from(*byte - b'0'))
    })
}

fn validate_page(query: SharePageQuery) -> Result<(u32, u32, u64), ApiError> {
    let page_size = if query.page_size == 0 {
        20
    } else {
        query.page_size
    };
    let page = if query.page == 0 { 1 } else { query.page };
    if page > MAX_PAGE_NUMBER || !(1..=MAX_PAGE_SIZE).contains(&page_size) {
        return Err(ApiError::bad_request());
    }
    Ok((page, page_size, u64::from(page - 1) * u64::from(page_size)))
}

fn list_item(row: records::ShareSummary) -> ShareListItem {
    let selection = SharedFieldSelection::from_mask(row.selected_fields).unwrap_or_default();
    let state = if row.state == "accepted" && row.recipient_removed_at.is_some() {
        "removed".to_owned()
    } else {
        row.state
    };
    ShareListItem {
        share_id: row.share_id,
        profile_id: row.profile_id,
        owner_username: row.owner_username,
        recipient_username: row.recipient_username,
        state,
        permission: row.permission,
        snapshot_revision: row.snapshot_revision,
        snapshot_published_at: row.snapshot_published_at,
        created_at: row.created_at,
        expires_at: row.expires_at,
        selection,
    }
}

fn valid_snapshot(
    snapshot: &SharedProfileSnapshot,
    binding: ShareBinding,
    published_at: &str,
    selection: SharedFieldSelection,
) -> bool {
    snapshot.share_id == binding.share_id
        && snapshot.owner_account_id == binding.owner_account_id
        && snapshot.recipient_account_id == binding.recipient_account_id
        && snapshot.source_profile_id == binding.source_profile_id
        && snapshot.snapshot_revision == binding.snapshot_revision
        && snapshot.schema_version == 1
        && snapshot.crypto_version == 1
        && snapshot.published_at == published_at
        && snapshot.fields.basic.is_some() == selection.basic
        && (selection.photo || snapshot.fields.photo.is_none())
        && snapshot.fields.contact.is_some() == selection.contact
        && snapshot.fields.professional.is_some() == selection.professional
        && snapshot.fields.social_links.is_some() == selection.social_links
        && snapshot.fields.interests.is_some() == selection.interests
        && snapshot.fields.relationship_information.is_some() == selection.relationship_information
        && snapshot.fields.tags.is_some() == selection.tags
        && (selection.personal_notes || snapshot.fields.personal_notes.is_none())
}

fn parse_uuid(input: &str) -> Result<Uuid, ApiError> {
    Uuid::parse_str(input).map_err(|_| ApiError::not_found())
}

fn recipient_unavailable() -> ApiError {
    ApiError::new(
        StatusCode::NOT_FOUND,
        "recipient_unavailable",
        RECIPIENT_UNAVAILABLE,
    )
}

fn share_conflict() -> ApiError {
    ApiError::new(
        StatusCode::CONFLICT,
        "share_conflict",
        "The share changed before the operation completed. Reload sharing details and try again.",
    )
}

fn selection_error(error: ProfileSharingError) -> ApiError {
    match error {
        ProfileSharingError::EmptySelection => ApiError::bad_request(),
        _ => crypto_error(error),
    }
}

fn crypto_error(error: ProfileSharingError) -> ApiError {
    tracing::warn!(?error, "Profile sharing cryptographic operation failed");
    ApiError::new(StatusCode::CONFLICT, "share_unavailable", SHARE_UNAVAILABLE)
}

fn internal_share_error(log_message: &'static str) -> ApiError {
    tracing::error!("{log_message}");
    ApiError::internal()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expiration_parser_accepts_only_real_utc_seconds() {
        assert!(parse_utc_timestamp("2024-02-29T23:59:59Z").is_some());
        assert!(parse_utc_timestamp("2023-02-29T23:59:59Z").is_none());
        assert!(parse_utc_timestamp("2024-13-01T00:00:00Z").is_none());
        assert!(parse_utc_timestamp("2024-01-01T24:00:00Z").is_none());
        assert!(parse_utc_timestamp("2024-01-01T00:00:00+00:00").is_none());
        assert!(parse_utc_timestamp("2024-01-01T00:00:00.000Z").is_none());
    }

    #[test]
    fn share_page_defaults_are_bounded() {
        assert_eq!(
            validate_page(SharePageQuery::default()).unwrap(),
            (1, 20, 0)
        );
        assert!(
            validate_page(SharePageQuery {
                page: 1,
                page_size: 51,
            })
            .is_err()
        );
        assert!(
            validate_page(SharePageQuery {
                page: MAX_PAGE_NUMBER + 1,
                page_size: 20,
            })
            .is_err()
        );
    }
}
