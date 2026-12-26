use super::{
    authentication::AuthenticatedAccount,
    profile_encryption::{self, MAX_PROFILE_PLAINTEXT_BYTES},
    profile_model::{
        ProfileDocument, ProfileInput, ProfilePhoto, ProfilePhotoInput, ProfileValidationError,
        validate_input, validate_stored_fields,
    },
    profile_photo::{self, PhotoError},
    profile_search::{
        self, MAX_PROFILE_SEARCH_PLAINTEXT_BYTES, MAX_PROFILE_SEARCH_SCAN,
        PROFILE_SEARCH_BATCH_SIZE, ProfileSearchRequest, SearchCursor, SearchValidationError,
    },
    session,
};
use crate::{
    error::{ApiError, ApiJson},
    repositories::{profiles as records, sessions},
    state::AppState,
};
use axum::{
    Extension, Json,
    body::Body,
    extract::{Path, Query, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::Response,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::time::Duration;
use uuid::Uuid;
use zeroize::Zeroizing;

const VAULT_LOCKED: &str = "Unlock the vault in this session to access profiles.";
const PROFILE_UNAVAILABLE: &str = "The profile could not be safely read or written.";
const MAX_PAGE_SIZE: u32 = 50;
const DEFAULT_PAGE_SIZE: u32 = 20;
const MAX_PAGE_NUMBER: u32 = 10_000;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateProfileRequest {
    profile: ProfileInput,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateProfileRequest {
    expected_revision: Uuid,
    profile: ProfileInput,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeleteProfileRequest {
    expected_revision: Uuid,
}

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ProfilePageQuery {
    page: u32,
    page_size: u32,
}

impl Default for ProfilePageQuery {
    fn default() -> Self {
        Self {
            page: 1,
            page_size: DEFAULT_PAGE_SIZE,
        }
    }
}

#[derive(Serialize)]
pub struct ProfileResponse {
    profile: ProfileDocument,
}

#[derive(Serialize)]
pub struct ProfileListResponse {
    items: Vec<ProfileSummary>,
    page: u32,
    page_size: u32,
    has_more: bool,
}

#[derive(Serialize, Clone)]
pub struct ProfileSummary {
    profile_id: String,
    revision: Uuid,
    full_name: String,
    preferred_name: Option<String>,
    photo_url: Option<String>,
    relationship_category: Option<String>,
    occupation: Option<String>,
    organization: Option<String>,
    city: Option<String>,
    favorite: bool,
    tags: Vec<String>,
    created_at: String,
    modified_at: String,
}

#[derive(Serialize)]
pub struct ProfileSearchResponse {
    items: Vec<ProfileSummary>,
    complete: bool,
    scanned_count: u32,
    scan_limit: u32,
    next_cursor: Option<String>,
}

#[derive(Serialize)]
struct OrganizationCount {
    name: String,
    count: u32,
}

#[derive(Serialize)]
struct DashboardStatistics {
    total_profiles: u32,
    favorite_profiles: u32,
    categories: u32,
    tags: u32,
    profiles_with_photos: u32,
}

#[derive(Serialize)]
pub struct DashboardResponse {
    statistics: DashboardStatistics,
    category_counts: Vec<OrganizationCount>,
    tag_counts: Vec<OrganizationCount>,
    recently_updated: Vec<ProfileSummary>,
    recently_created: Vec<ProfileSummary>,
    scan_limit: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FavoriteRequest {
    expected_revision: Uuid,
    favorite: bool,
}

#[derive(Serialize)]
pub struct ProfileMutationResult {
    message: &'static str,
}

pub async fn create(
    State(state): State<AppState>,
    Extension(owner): Extension<AuthenticatedAccount>,
    headers: HeaderMap,
    ApiJson(request): ApiJson<CreateProfileRequest>,
) -> Result<(StatusCode, Json<ProfileResponse>), ApiError> {
    let _lifecycle = state.vault_lifecycle.read().await;
    let key = unlocked_key(&state, &owner, &headers).await?;
    let (mut fields, photo_input) = validate_input(request.profile).map_err(validation_error)?;
    fields.basic.photo = normalize_optional_photo(&state, photo_input).await?;
    let id = Uuid::new_v4().to_string();
    let timestamp = records::database_now(&state.db).await.map_err(|_| {
        tracing::error!("Profile creation timestamp lookup failed");
        ApiError::internal()
    })?;
    let document = ProfileDocument {
        profile_id: id.clone(),
        owner_account_id: owner.id.clone(),
        schema_version: 1,
        crypto_version: 1,
        created_at: timestamp.clone(),
        modified_at: timestamp.clone(),
        revision: Uuid::new_v4(),
        fields,
    };
    let plaintext = serialize_document(&document)?;
    let encrypted = profile_encryption::encrypt_profile(&key[..], &owner.id, &id, &plaintext)
        .map_err(|_| profile_unavailable())?;
    records::insert(
        &state.db,
        &id,
        &owner.id,
        &encrypted.ciphertext,
        &encrypted.nonce,
        encrypted.crypto_version,
        &timestamp,
    )
    .await
    .map_err(|_| {
        tracing::error!("Profile creation transaction failed");
        ApiError::internal()
    })?;
    Ok((
        StatusCode::CREATED,
        Json(ProfileResponse { profile: document }),
    ))
}

pub async fn list(
    State(state): State<AppState>,
    Extension(owner): Extension<AuthenticatedAccount>,
    headers: HeaderMap,
    Query(query): Query<ProfilePageQuery>,
) -> Result<Json<ProfileListResponse>, ApiError> {
    if query.page == 0
        || query.page > MAX_PAGE_NUMBER
        || query.page_size == 0
        || query.page_size > MAX_PAGE_SIZE
    {
        return Err(ApiError::bad_request());
    }
    let offset = u64::from(query.page - 1) * u64::from(query.page_size);
    let _lifecycle = state.vault_lifecycle.read().await;
    let key = unlocked_key(&state, &owner, &headers).await?;
    let (rows, has_more) = records::list(&state.db, &owner.id, query.page_size, offset)
        .await
        .map_err(|_| {
            tracing::error!("Profile list query failed");
            ApiError::internal()
        })?;
    let mut items = Vec::with_capacity(rows.len());
    for row in rows {
        let document = decrypt_document(&row, &key[..])?;
        items.push(profile_summary(document));
    }
    Ok(Json(ProfileListResponse {
        items,
        page: query.page,
        page_size: query.page_size,
        has_more,
    }))
}

pub async fn search(
    State(state): State<AppState>,
    Extension(owner): Extension<AuthenticatedAccount>,
    headers: HeaderMap,
    ApiJson(request): ApiJson<ProfileSearchRequest>,
) -> Result<Json<ProfileSearchResponse>, ApiError> {
    let _lifecycle = state.vault_lifecycle.read().await;
    let key = unlocked_key(&state, &owner, &headers).await?;
    let (criteria, supplied_cursor) =
        profile_search::normalize_request(request).map_err(search_validation_error)?;
    let permit = state
        .profile_search_slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| ApiError::too_many_requests(1))?;
    let token = session::session_token(&headers).ok_or_else(ApiError::unauthorized)?;
    let session_digest = session::token_digest(&token);
    let cursor = match supplied_cursor.as_deref() {
        Some(cursor) => profile_search::decode_cursor(
            &state.csrf_secret[..],
            &owner.id,
            &session_digest,
            &criteria,
            cursor,
        )
        .map_err(|_| invalid_search_cursor())?,
        None => SearchCursor {
            after_id: String::new(),
            scanned_count: 0,
            scanned_bytes: 0,
        },
    };
    let remaining = MAX_PROFILE_SEARCH_SCAN.saturating_sub(cursor.scanned_count);
    if remaining == 0 {
        return Err(profile_search_limit_error());
    }
    let batch_limit = remaining.min(PROFILE_SEARCH_BATCH_SIZE);
    let (rows, has_more) =
        records::scan_after_id(&state.db, &owner.id, &cursor.after_id, batch_limit)
            .await
            .map_err(|_| {
                tracing::error!("Profile search batch query failed");
                ApiError::internal()
            })?;
    let row_bytes = rows
        .iter()
        .map(|row| row.ciphertext.len().saturating_sub(16) as u64)
        .sum::<u64>();
    if cursor.scanned_bytes.saturating_add(row_bytes) > MAX_PROFILE_SEARCH_PLAINTEXT_BYTES {
        return Err(profile_search_limit_error());
    }
    let batch_count = rows.len() as u32;
    let last_id = rows
        .last()
        .map(|row| row.id.clone())
        .unwrap_or_else(|| cursor.after_id.clone());
    let key_for_worker: Zeroizing<[u8; 32]> = Zeroizing::new(*key);
    let criteria_for_worker = criteria.clone();
    let worker = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        rows.into_iter()
            .map(|row| {
                let document = decrypt_document(&row, &key_for_worker[..])?;
                Ok(profile_search::matches(&document, &criteria_for_worker)
                    .then(|| profile_summary(document)))
            })
            .collect::<Result<Vec<_>, ApiError>>()
    });
    let matches = tokio::time::timeout(Duration::from_secs(10), worker)
        .await
        .map_err(|_| profile_search_timeout_error())?
        .map_err(|_| {
            tracing::error!("Profile search worker failed");
            ApiError::internal()
        })??;
    let scanned_count = cursor.scanned_count.saturating_add(batch_count);
    let scanned_bytes = cursor.scanned_bytes.saturating_add(row_bytes);
    let next_cursor = if has_more && scanned_count < MAX_PROFILE_SEARCH_SCAN {
        Some(
            profile_search::encode_cursor(
                &state.csrf_secret[..],
                &owner.id,
                &session_digest,
                &criteria,
                &SearchCursor {
                    after_id: last_id,
                    scanned_count,
                    scanned_bytes,
                },
            )
            .map_err(|_| ApiError::internal())?,
        )
    } else {
        None
    };
    Ok(Json(ProfileSearchResponse {
        items: matches.into_iter().flatten().collect(),
        complete: !has_more,
        scanned_count,
        scan_limit: MAX_PROFILE_SEARCH_SCAN,
        next_cursor,
    }))
}

pub async fn dashboard(
    State(state): State<AppState>,
    Extension(owner): Extension<AuthenticatedAccount>,
    headers: HeaderMap,
) -> Result<Json<DashboardResponse>, ApiError> {
    let _lifecycle = state.vault_lifecycle.read().await;
    let key = unlocked_key(&state, &owner, &headers).await?;
    let response = tokio::time::timeout(
        Duration::from_secs(30),
        build_dashboard(
            &state.db,
            &owner.id,
            &key[..],
            state.profile_search_slots.clone(),
        ),
    )
    .await
    .map_err(|_| profile_search_timeout_error())??;
    Ok(Json(response))
}

async fn build_dashboard(
    pool: &sqlx::SqlitePool,
    owner_id: &str,
    key: &[u8],
    search_slots: std::sync::Arc<tokio::sync::Semaphore>,
) -> Result<DashboardResponse, ApiError> {
    const MAX_DISTINCT_ORGANIZATION_VALUES: usize = 10_000;
    let profile_count = records::count_for_owner(pool, owner_id)
        .await
        .map_err(|_| {
            tracing::error!("Profile dashboard count query failed");
            ApiError::internal()
        })?;
    if profile_count > u64::from(MAX_PROFILE_SEARCH_SCAN) {
        return Err(profile_search_limit_error());
    }

    let mut after_id = String::new();
    let mut scanned_count = 0u32;
    let mut scanned_bytes = 0u64;
    let mut favorite_profiles = 0u32;
    let mut profiles_with_photos = 0u32;
    let mut category_counts = BTreeMap::<String, (String, u32)>::new();
    let mut tag_counts = BTreeMap::<String, (String, u32)>::new();
    let mut summaries = Vec::with_capacity(profile_count as usize);

    loop {
        let (rows, has_more) =
            records::scan_after_id(pool, owner_id, &after_id, PROFILE_SEARCH_BATCH_SIZE)
                .await
                .map_err(|_| {
                    tracing::error!("Profile dashboard batch query failed");
                    ApiError::internal()
                })?;
        if rows.is_empty() {
            break;
        }
        let batch_bytes = rows
            .iter()
            .map(|row| row.ciphertext.len().saturating_sub(16) as u64)
            .sum::<u64>();
        scanned_bytes = scanned_bytes.saturating_add(batch_bytes);
        if scanned_bytes > MAX_PROFILE_SEARCH_PLAINTEXT_BYTES {
            return Err(profile_search_limit_error());
        }
        let next_after_id = rows
            .last()
            .map(|row| row.id.clone())
            .unwrap_or_else(|| after_id.clone());
        let key_bytes: [u8; 32] = key.try_into().map_err(|_| profile_unavailable())?;
        let key_for_worker = Zeroizing::new(key_bytes);
        let permit = search_slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| ApiError::too_many_requests(1))?;
        let documents = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            rows.into_iter()
                .map(|row| decrypt_document(&row, &key_for_worker[..]))
                .collect::<Result<Vec<_>, ApiError>>()
        })
        .await
        .map_err(|_| {
            tracing::error!("Profile dashboard decryption worker failed");
            ApiError::internal()
        })??;
        scanned_count = scanned_count.saturating_add(documents.len() as u32);
        for document in documents {
            let personal = &document.fields.personal;
            if personal.favorite {
                favorite_profiles += 1;
            }
            if document.fields.basic.photo.is_some() {
                profiles_with_photos += 1;
            }
            if let Some(category) = personal.relationship_category.as_deref() {
                increment_organization_count(
                    &mut category_counts,
                    category,
                    MAX_DISTINCT_ORGANIZATION_VALUES,
                )?;
            }
            for tag in &personal.tags {
                increment_organization_count(
                    &mut tag_counts,
                    tag,
                    MAX_DISTINCT_ORGANIZATION_VALUES,
                )?;
            }
            summaries.push(profile_summary(document));
        }
        if !has_more {
            break;
        }
        if scanned_count >= MAX_PROFILE_SEARCH_SCAN {
            return Err(profile_search_limit_error());
        }
        after_id = next_after_id;
    }

    let mut recently_updated = summaries.clone();
    recently_updated.sort_by(|left, right| {
        right
            .modified_at
            .cmp(&left.modified_at)
            .then_with(|| left.profile_id.cmp(&right.profile_id))
    });
    recently_updated.truncate(5);
    let mut recently_created = summaries;
    recently_created.sort_by(|left, right| {
        right
            .created_at
            .cmp(&left.created_at)
            .then_with(|| left.profile_id.cmp(&right.profile_id))
    });
    recently_created.truncate(5);

    Ok(DashboardResponse {
        statistics: DashboardStatistics {
            total_profiles: scanned_count,
            favorite_profiles,
            categories: category_counts.len() as u32,
            tags: tag_counts.len() as u32,
            profiles_with_photos,
        },
        category_counts: organization_counts(category_counts),
        tag_counts: organization_counts(tag_counts),
        recently_updated,
        recently_created,
        scan_limit: MAX_PROFILE_SEARCH_SCAN,
    })
}

fn increment_organization_count(
    counts: &mut BTreeMap<String, (String, u32)>,
    value: &str,
    max_distinct: usize,
) -> Result<(), ApiError> {
    let key = value.to_lowercase();
    if !counts.contains_key(&key) && counts.len() >= max_distinct {
        return Err(profile_search_limit_error());
    }
    let entry = counts.entry(key).or_insert_with(|| (value.to_owned(), 0));
    entry.1 = entry.1.saturating_add(1);
    Ok(())
}

fn organization_counts(counts: BTreeMap<String, (String, u32)>) -> Vec<OrganizationCount> {
    counts
        .into_values()
        .map(|(name, count)| OrganizationCount { name, count })
        .collect()
}

pub async fn photo(
    State(state): State<AppState>,
    Extension(owner): Extension<AuthenticatedAccount>,
    headers: HeaderMap,
    Path(raw_id): Path<String>,
) -> Result<Response, ApiError> {
    let id = parse_profile_id(&raw_id)?;
    let _lifecycle = state.vault_lifecycle.read().await;
    let key = unlocked_key(&state, &owner, &headers).await?;
    let row = records::find(&state.db, &owner.id, &id)
        .await
        .map_err(|_| {
            tracing::error!("Profile photograph query failed");
            ApiError::internal()
        })?
        .ok_or_else(ApiError::not_found)?;
    let document = decrypt_document(&row, &key[..])?;
    let photo = document
        .fields
        .basic
        .photo
        .ok_or_else(ApiError::not_found)?;
    let bytes = STANDARD
        .decode(photo.data_base64.as_bytes())
        .map_err(|_| profile_unavailable())?;
    let mut response = Response::new(Body::from(bytes));
    *response.status_mut() = StatusCode::OK;
    response
        .headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static("image/jpeg"));
    Ok(response)
}

pub async fn get(
    State(state): State<AppState>,
    Extension(owner): Extension<AuthenticatedAccount>,
    headers: HeaderMap,
    Path(raw_id): Path<String>,
) -> Result<Json<ProfileResponse>, ApiError> {
    let id = parse_profile_id(&raw_id)?;
    let _lifecycle = state.vault_lifecycle.read().await;
    let key = unlocked_key(&state, &owner, &headers).await?;
    let row = records::find(&state.db, &owner.id, &id)
        .await
        .map_err(|_| {
            tracing::error!("Profile detail query failed");
            ApiError::internal()
        })?
        .ok_or_else(ApiError::not_found)?;
    let document = decrypt_document(&row, &key[..])?;
    Ok(Json(ProfileResponse { profile: document }))
}

pub async fn update(
    State(state): State<AppState>,
    Extension(owner): Extension<AuthenticatedAccount>,
    headers: HeaderMap,
    Path(raw_id): Path<String>,
    ApiJson(request): ApiJson<UpdateProfileRequest>,
) -> Result<Json<ProfileResponse>, ApiError> {
    let id = parse_profile_id(&raw_id)?;
    let _lifecycle = state.vault_lifecycle.read().await;
    let key = unlocked_key(&state, &owner, &headers).await?;
    let (mut fields, photo_input) = validate_input(request.profile).map_err(validation_error)?;
    let old = records::find(&state.db, &owner.id, &id)
        .await
        .map_err(|_| {
            tracing::error!("Profile update lookup failed");
            ApiError::internal()
        })?
        .ok_or_else(ApiError::not_found)?;
    let current = decrypt_document(&old, &key[..])?;
    if current.revision != request.expected_revision {
        return Err(profile_conflict());
    }

    fields.basic.photo = normalize_optional_photo(&state, photo_input).await?;
    let timestamp = records::database_now(&state.db).await.map_err(|_| {
        tracing::error!("Profile update timestamp lookup failed");
        ApiError::internal()
    })?;
    let updated = ProfileDocument {
        profile_id: current.profile_id,
        owner_account_id: current.owner_account_id,
        schema_version: current.schema_version,
        crypto_version: 1,
        created_at: current.created_at,
        modified_at: timestamp.clone(),
        revision: Uuid::new_v4(),
        fields,
    };
    let plaintext = serialize_document(&updated)?;
    let encrypted = profile_encryption::encrypt_profile(&key[..], &owner.id, &id, &plaintext)
        .map_err(|_| profile_unavailable())?;
    let replaced = records::replace_if_current(
        &state.db,
        records::ProfileReplacement {
            owner_id: &owner.id,
            profile_id: &id,
            expected_ciphertext: &old.ciphertext,
            expected_nonce: &old.nonce,
            expected_crypto_version: old.crypto_version,
            ciphertext: &encrypted.ciphertext,
            nonce: &encrypted.nonce,
            crypto_version: encrypted.crypto_version,
            updated_at: &timestamp,
        },
    )
    .await
    .map_err(|_| {
        tracing::error!("Profile update transaction failed");
        ApiError::internal()
    })?;
    if !replaced {
        return Err(profile_conflict());
    }
    Ok(Json(ProfileResponse { profile: updated }))
}

pub async fn delete(
    State(state): State<AppState>,
    Extension(owner): Extension<AuthenticatedAccount>,
    headers: HeaderMap,
    Path(raw_id): Path<String>,
    ApiJson(request): ApiJson<DeleteProfileRequest>,
) -> Result<Json<ProfileMutationResult>, ApiError> {
    let id = parse_profile_id(&raw_id)?;
    let _lifecycle = state.vault_lifecycle.read().await;
    let key = unlocked_key(&state, &owner, &headers).await?;
    let old = records::find(&state.db, &owner.id, &id)
        .await
        .map_err(|_| {
            tracing::error!("Profile deletion lookup failed");
            ApiError::internal()
        })?
        .ok_or_else(ApiError::not_found)?;
    let current = decrypt_document(&old, &key[..])?;
    if current.revision != request.expected_revision {
        return Err(profile_conflict());
    }
    let deleted = records::delete_if_current(
        &state.db,
        &owner.id,
        &id,
        &old.ciphertext,
        &old.nonce,
        old.crypto_version,
    )
    .await
    .map_err(|_| {
        tracing::error!("Profile deletion transaction failed");
        ApiError::internal()
    })?;
    if !deleted {
        return Err(profile_conflict());
    }
    Ok(Json(ProfileMutationResult {
        message: "Profile deleted.",
    }))
}

pub async fn set_favorite(
    State(state): State<AppState>,
    Extension(owner): Extension<AuthenticatedAccount>,
    headers: HeaderMap,
    Path(raw_id): Path<String>,
    ApiJson(request): ApiJson<FavoriteRequest>,
) -> Result<Json<ProfileResponse>, ApiError> {
    let id = parse_profile_id(&raw_id)?;
    let _lifecycle = state.vault_lifecycle.read().await;
    let key = unlocked_key(&state, &owner, &headers).await?;
    let old = records::find(&state.db, &owner.id, &id)
        .await
        .map_err(|_| {
            tracing::error!("Profile favorite lookup failed");
            ApiError::internal()
        })?
        .ok_or_else(ApiError::not_found)?;
    let current = decrypt_document(&old, &key[..])?;
    if current.revision != request.expected_revision {
        return Err(profile_conflict());
    }
    let timestamp = records::database_now(&state.db).await.map_err(|_| {
        tracing::error!("Profile favorite timestamp lookup failed");
        ApiError::internal()
    })?;
    let mut updated = current;
    updated.fields.personal.favorite = request.favorite;
    updated.modified_at = timestamp.clone();
    updated.revision = Uuid::new_v4();
    let plaintext = serialize_document(&updated)?;
    let encrypted = profile_encryption::encrypt_profile(&key[..], &owner.id, &id, &plaintext)
        .map_err(|_| profile_unavailable())?;
    let replaced = records::replace_if_current(
        &state.db,
        records::ProfileReplacement {
            owner_id: &owner.id,
            profile_id: &id,
            expected_ciphertext: &old.ciphertext,
            expected_nonce: &old.nonce,
            expected_crypto_version: old.crypto_version,
            ciphertext: &encrypted.ciphertext,
            nonce: &encrypted.nonce,
            crypto_version: encrypted.crypto_version,
            updated_at: &timestamp,
        },
    )
    .await
    .map_err(|_| {
        tracing::error!("Profile favorite transaction failed");
        ApiError::internal()
    })?;
    if !replaced {
        return Err(profile_conflict());
    }
    Ok(Json(ProfileResponse { profile: updated }))
}

pub(crate) async fn unlocked_key(
    state: &AppState,
    owner: &AuthenticatedAccount,
    headers: &HeaderMap,
) -> Result<Zeroizing<[u8; 32]>, ApiError> {
    let token = session::session_token(headers).ok_or_else(ApiError::unauthorized)?;
    let token_hash = session::token_digest(&token);
    let remaining = sessions::remaining_absolute_lifetime(
        &state.db,
        &token_hash,
        &owner.id,
        state.config.session_ttl().as_secs(),
    )
    .await
    .map_err(|_| {
        tracing::error!("Profile session revalidation failed");
        ApiError::internal()
    })?;
    if remaining.is_none() {
        return Err(ApiError::unauthorized());
    }
    let key = state
        .vault_keys
        .key_for_session(&token_hash, &owner.id)
        .map_err(|error| match error {
            crate::security::vault_keys::VaultKeyError::Locked => {
                ApiError::new(StatusCode::LOCKED, "vault_locked", VAULT_LOCKED)
            }
            crate::security::vault_keys::VaultKeyError::AccountMismatch
            | crate::security::vault_keys::VaultKeyError::InvalidAccountId
            | crate::security::vault_keys::VaultKeyError::InvalidSessionBinding => {
                ApiError::unauthorized()
            }
            _ => {
                tracing::error!("Profile vault-key lookup failed");
                ApiError::internal()
            }
        })?;
    Ok(key)
}

async fn normalize_optional_photo(
    state: &AppState,
    input: Option<ProfilePhotoInput>,
) -> Result<Option<ProfilePhoto>, ApiError> {
    let Some(input) = input else {
        return Ok(None);
    };
    let permit = state
        .profile_image_slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| ApiError::too_many_requests(1))?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        profile_photo::normalize_photo(input)
    })
    .await
    .map_err(|_| {
        tracing::error!("Profile image worker failed");
        ApiError::internal()
    })?
    .map(Some)
    .map_err(photo_error)
}

fn serialize_document(document: &ProfileDocument) -> Result<Zeroizing<Vec<u8>>, ApiError> {
    let bytes = serde_json::to_vec(document).map_err(|_| profile_unavailable())?;
    if bytes.len() > MAX_PROFILE_PLAINTEXT_BYTES {
        return Err(ApiError::payload_too_large());
    }
    Ok(Zeroizing::new(bytes))
}

pub(crate) fn decrypt_document(
    row: &records::StoredProfile,
    key: &[u8],
) -> Result<ProfileDocument, ApiError> {
    if row.owner_id.is_empty()
        || row.nonce.len() != 12
        || row.ciphertext.len() < 16
        || row.ciphertext.len() > MAX_PROFILE_PLAINTEXT_BYTES + 16
    {
        return Err(profile_unavailable());
    }
    let plaintext = profile_encryption::decrypt_profile(
        key,
        &row.owner_id,
        &row.id,
        row.crypto_version,
        &row.nonce,
        &row.ciphertext,
    )
    .map_err(|_| profile_unavailable())?;
    let document: ProfileDocument =
        serde_json::from_slice(&plaintext).map_err(|_| profile_unavailable())?;
    if document.profile_id != row.id
        || document.owner_account_id != row.owner_id
        || document.schema_version != 1
        || document.crypto_version != 1
        || document.created_at != row.created_at
        || document.modified_at != row.updated_at
        || validate_stored_fields(&document.fields).is_err()
    {
        return Err(profile_unavailable());
    }
    Ok(document)
}

fn profile_summary(document: ProfileDocument) -> ProfileSummary {
    let fields = document.fields;
    let photo_url = fields
        .basic
        .photo
        .is_some()
        .then(|| format!("/api/profiles/{}/photo", document.profile_id));
    ProfileSummary {
        profile_id: document.profile_id,
        revision: document.revision,
        full_name: fields.basic.full_name,
        preferred_name: fields.basic.preferred_name,
        photo_url,
        relationship_category: fields.personal.relationship_category,
        occupation: fields.professional.occupation,
        organization: fields.professional.organization,
        city: fields.contact.current_city,
        favorite: fields.personal.favorite,
        tags: fields.personal.tags,
        created_at: document.created_at,
        modified_at: document.modified_at,
    }
}

fn parse_profile_id(raw_id: &str) -> Result<String, ApiError> {
    Uuid::parse_str(raw_id)
        .map(|id| id.to_string())
        .map_err(|_| ApiError::bad_request())
}

fn validation_error(error: ProfileValidationError) -> ApiError {
    match error {
        ProfileValidationError::Invalid => ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_profile",
            "The profile information is invalid.",
        ),
        ProfileValidationError::TooLarge => ApiError::payload_too_large(),
    }
}

fn photo_error(error: PhotoError) -> ApiError {
    match error {
        PhotoError::Invalid => ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_profile_photo",
            "The profile photograph is malformed or unsupported.",
        ),
        PhotoError::TooLarge => ApiError::payload_too_large(),
    }
}

fn profile_unavailable() -> ApiError {
    ApiError::new(
        StatusCode::CONFLICT,
        "profile_unavailable",
        PROFILE_UNAVAILABLE,
    )
}

fn profile_conflict() -> ApiError {
    ApiError::new(
        StatusCode::CONFLICT,
        "stale_profile",
        "The profile changed since it was loaded. Reload it before saving.",
    )
}

fn search_validation_error(error: SearchValidationError) -> ApiError {
    match error {
        SearchValidationError::Invalid => ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_profile_search",
            "The search or filter values are invalid.",
        ),
        SearchValidationError::TooLarge => ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "profile_search_too_large",
            "The search request exceeds a supported size limit.",
        ),
    }
}

fn invalid_search_cursor() -> ApiError {
    ApiError::bad_request()
}

fn profile_search_limit_error() -> ApiError {
    ApiError::new(
        StatusCode::PAYLOAD_TOO_LARGE,
        "profile_search_scan_limit",
        "The collection exceeds safe complete-search limits. Refine the search and start again.",
    )
}

fn profile_search_timeout_error() -> ApiError {
    ApiError::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "profile_search_timeout",
        "The private profile scan did not finish within its resource limit. Try again later.",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_uuid_parsing_preserves_record_identifier() {
        let id = Uuid::new_v4();
        assert_eq!(parse_profile_id(&id.to_string()).unwrap(), id.to_string());
        assert!(parse_profile_id("not-a-profile-id").is_err());
    }
}
