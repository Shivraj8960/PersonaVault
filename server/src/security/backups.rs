use super::{
    abuse::ClientAddress,
    authentication::AuthenticatedAccount,
    backup_format::{self, BackupFormatError, PORTABLE_BACKUP_MAGIC},
    password::{self, PasswordVerification},
    profile_encryption::{self, MAX_PROFILE_PLAINTEXT_BYTES},
    profile_model::{ProfileDocument, ProfileFields, ProfilePhotoInput, validate_stored_fields},
    profile_photo::{self, MAX_PHOTO_NORMALIZED_BYTES},
    profiles,
};
use crate::{
    error::{ApiError, ApiJson},
    repositories::{accounts, profiles as profile_records},
    state::AppState,
};
use axum::{
    Extension, Json,
    body::Body,
    extract::State,
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::Response,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{FromRow, Sqlite, SqlitePool, Transaction};
use std::{collections::HashSet, time::Duration};
use tokio::sync::OwnedSemaphorePermit;
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

pub const PORTABLE_BACKUP_PAYLOAD_SCHEMA: u16 = 1;
pub const MAX_PORTABLE_BACKUP_PROFILES: usize = 1_000;
pub const MAX_PORTABLE_BACKUP_PLAINTEXT_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_PORTABLE_BACKUP_FILE_BYTES: usize = MAX_PORTABLE_BACKUP_PLAINTEXT_BYTES + 50 + 16;
pub const MAX_PORTABLE_BACKUP_REQUEST_BYTES: usize = 12 * 1024 * 1024;
const MAX_PORTABLE_PHOTOGRAPH_BYTES: usize = 4 * 1024 * 1024;
const MAX_DESTINATION_DUPLICATE_SCAN_PROFILES: i64 = 10_000;
const MAX_DESTINATION_DUPLICATE_SCAN_BYTES: i64 = 64 * 1024 * 1024;
const BACKUP_OPERATION_TIMEOUT: Duration = Duration::from_secs(60);
const BACKUP_UNAVAILABLE: &str = "The backup could not be safely processed.";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportRequest {
    account_password: String,
    backup_passphrase: String,
    include_photographs: bool,
    #[serde(default)]
    profile_ids: Option<Vec<Uuid>>,
}

impl Drop for ExportRequest {
    fn drop(&mut self) {
        self.account_password.zeroize();
        self.backup_passphrase.zeroize();
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortableBackupRequest {
    backup_base64: String,
    backup_passphrase: String,
}

impl Drop for PortableBackupRequest {
    fn drop(&mut self) {
        self.backup_base64.zeroize();
        self.backup_passphrase.zeroize();
    }
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DuplicateHandling {
    ImportAsNew,
    SkipExactMatches,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImportRequest {
    backup_base64: String,
    backup_passphrase: String,
    duplicate_handling: DuplicateHandling,
}

impl Drop for ImportRequest {
    fn drop(&mut self) {
        self.backup_base64.zeroize();
        self.backup_passphrase.zeroize();
    }
}

#[derive(Serialize)]
pub struct InspectResponse {
    format_version: u8,
    payload_schema_version: u16,
    created_at: String,
    profile_count: usize,
    photograph_count: usize,
    duplicate_count: usize,
    duplicate_scan_complete: bool,
    duplicate_candidates: Vec<DuplicateCandidate>,
    estimated_import_bytes: usize,
    warnings: Vec<&'static str>,
}

#[derive(Debug, Serialize)]
struct DuplicateCandidate {
    backup_index: usize,
    display_name: String,
}

#[derive(Serialize)]
pub struct ImportResponse {
    imported_count: usize,
    skipped_duplicate_count: usize,
    imported_photograph_count: usize,
    message: &'static str,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PortableBackupPayload {
    schema_version: u16,
    created_at: String,
    photographs_included: bool,
    profiles: Vec<PortableProfile>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PortableProfile {
    fields: ProfileFields,
}

impl Drop for PortableBackupPayload {
    fn drop(&mut self) {
        self.created_at.zeroize();
        for profile in &mut self.profiles {
            zeroize_profile_fields(&mut profile.fields);
        }
    }
}

struct SensitiveDocument(ProfileDocument);

impl Drop for SensitiveDocument {
    fn drop(&mut self) {
        self.0.profile_id.zeroize();
        self.0.owner_account_id.zeroize();
        self.0.created_at.zeroize();
        self.0.modified_at.zeroize();
        zeroize_profile_fields(&mut self.0.fields);
    }
}

#[derive(Debug, FromRow)]
struct ExportedProfileRow {
    id: String,
    owner_id: String,
    ciphertext: Vec<u8>,
    nonce: Vec<u8>,
    crypto_version: i64,
    created_at: String,
    updated_at: String,
}

#[derive(Debug)]
struct PreparedProfile {
    id: String,
    ciphertext: Vec<u8>,
    nonce: Vec<u8>,
    crypto_version: i64,
    created_at: String,
}

#[derive(Debug)]
struct DuplicateScan {
    candidates: Vec<DuplicateCandidate>,
    complete: bool,
}

pub async fn export(
    State(state): State<AppState>,
    Extension(owner): Extension<AuthenticatedAccount>,
    Extension(client): Extension<ClientAddress>,
    headers: HeaderMap,
    ApiJson(mut request): ApiJson<ExportRequest>,
) -> Result<Response, ApiError> {
    if !state.abuse.allow_backup_export(&client, &owner.id) {
        return Err(ApiError::too_many_requests(3600));
    }
    let _work_permit = backup_work_permit(&state)?;
    let account_password = Zeroizing::new(std::mem::take(&mut request.account_password));
    let backup_passphrase = Zeroizing::new(std::mem::take(&mut request.backup_passphrase));
    let requested_ids = normalize_requested_ids(std::mem::take(&mut request.profile_ids))?;
    backup_format::validate_passphrase(backup_passphrase.as_str())
        .map_err(|_| ApiError::bad_request())?;
    let include_photographs = request.include_photographs;

    let _lifecycle = state.vault_lifecycle.read().await;
    let data_key = profiles::unlocked_key(&state, &owner, &headers).await?;
    let account = accounts::find_by_id(&state.db, &owner.id)
        .await
        .map_err(|_| internal_backup_error("Backup account lookup failed"))?
        .ok_or_else(ApiError::unauthorized)?;
    let stored_hash = Zeroizing::new(account.password_hash);
    let password_permit = state
        .kdf_slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| ApiError::too_many_requests(1))?;
    let password_check = tokio::time::timeout(
        BACKUP_OPERATION_TIMEOUT,
        tokio::task::spawn_blocking(move || {
            let _permit = password_permit;
            password::verify_password(account_password.as_str(), stored_hash.as_str())
        }),
    )
    .await
    .map_err(|_| backup_unavailable())?
    .map_err(|_| internal_backup_error("Fresh backup authorization worker failed"))?;
    if !matches!(password_check, PasswordVerification::Valid { .. }) {
        return Err(ApiError::unauthorized());
    }

    let selected_rows = load_export_rows(&state.db, &owner.id, requested_ids.as_deref()).await?;
    let created_at = profile_records::database_now(&state.db)
        .await
        .map_err(|_| internal_backup_error("Backup timestamp lookup failed"))?;
    let owner_id = owner.id.clone();
    let kdf_permit = state
        .backup_kdf_slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| ApiError::too_many_requests(1))?;
    let response_bytes = tokio::time::timeout(
        BACKUP_OPERATION_TIMEOUT,
        tokio::task::spawn_blocking(move || {
            let _kdf_permit = kdf_permit;
            let profiles = selected_rows
                .into_iter()
                .map(|row| {
                    let document = profiles::decrypt_document(&row.into_stored(), &data_key[..])?;
                    if document.owner_account_id != owner_id {
                        return Err(backup_unavailable());
                    }
                    let mut fields = document.fields;
                    if !include_photographs {
                        fields.basic.photo = None;
                    }
                    Ok(PortableProfile { fields })
                })
                .collect::<Result<Vec<_>, ApiError>>()?;
            let mut payload = PortableBackupPayload {
                schema_version: PORTABLE_BACKUP_PAYLOAD_SCHEMA,
                created_at,
                photographs_included: include_photographs,
                profiles,
            };
            validate_payload(&mut payload)?;
            let plaintext = Zeroizing::new(
                serde_json::to_vec(&payload)
                    .map_err(|_| internal_backup_error("Portable backup serialization failed"))?,
            );
            let bytes = backup_format::encrypt_container(
                PORTABLE_BACKUP_MAGIC,
                PORTABLE_BACKUP_PAYLOAD_SCHEMA,
                &plaintext,
                backup_passphrase.as_str(),
                MAX_PORTABLE_BACKUP_PLAINTEXT_BYTES,
            )
            .map_err(map_format_error)?;
            Ok::<_, ApiError>(bytes)
        }),
    )
    .await
    .map_err(|_| backup_unavailable())?
    .map_err(|_| internal_backup_error("Portable backup worker failed"))??;

    let mut response = Response::new(Body::from(response_bytes));
    *response.status_mut() = StatusCode::OK;
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    response.headers_mut().insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_static("attachment; filename=\"persona-vault-profiles.pvbackup\""),
    );
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(response)
}

pub async fn inspect(
    State(state): State<AppState>,
    Extension(owner): Extension<AuthenticatedAccount>,
    Extension(client): Extension<ClientAddress>,
    headers: HeaderMap,
    ApiJson(mut request): ApiJson<PortableBackupRequest>,
) -> Result<Json<InspectResponse>, ApiError> {
    if !state.abuse.allow_backup_import(&client, &owner.id) {
        request.backup_base64.zeroize();
        request.backup_passphrase.zeroize();
        return Err(ApiError::too_many_requests(3600));
    }
    let _work_permit = backup_work_permit(&state)?;
    let _lifecycle = state.vault_lifecycle.read().await;
    let data_key = profiles::unlocked_key(&state, &owner, &headers).await?;
    let kdf_permit = backup_kdf_permit(&state)?;
    let (payload, parsed_backups) = decrypt_request_payload(&mut request, kdf_permit).await?;
    let duplicate_scan = scan_duplicates(&state.db, &owner.id, &data_key[..], &payload).await?;
    let duplicate_count = duplicate_scan.candidates.len();
    let photograph_count = photograph_count(&payload);
    let estimated_import_bytes = estimate_payload_bytes(&payload)?;
    let mut warnings = vec![
        "Imported profiles are copied as new destination-owned records and re-encrypted.",
        "This portable file excludes received shared profiles and all sharing permissions and keys.",
        "A portable backup is a transferable copy; anyone with both file and passphrase can decrypt it.",
    ];
    if !payload.photographs_included {
        warnings.push("Photographs were excluded when this backup was created.");
    }
    if !duplicate_scan.complete {
        warnings
            .push("Exact duplicate analysis was limited by the destination collection safety cap.");
    }
    let response = InspectResponse {
        format_version: backup_format::BACKUP_FORMAT_VERSION,
        payload_schema_version: payload.schema_version,
        created_at: payload.created_at.clone(),
        profile_count: payload.profiles.len(),
        photograph_count,
        duplicate_count,
        duplicate_scan_complete: duplicate_scan.complete,
        duplicate_candidates: duplicate_scan.candidates,
        estimated_import_bytes,
        warnings,
    };
    drop(parsed_backups);
    Ok(Json(response))
}

pub async fn import(
    State(state): State<AppState>,
    Extension(owner): Extension<AuthenticatedAccount>,
    Extension(client): Extension<ClientAddress>,
    headers: HeaderMap,
    ApiJson(mut request): ApiJson<ImportRequest>,
) -> Result<Json<ImportResponse>, ApiError> {
    if !state.abuse.allow_backup_import(&client, &owner.id) {
        request.backup_base64.zeroize();
        request.backup_passphrase.zeroize();
        return Err(ApiError::too_many_requests(3600));
    }
    let _work_permit = backup_work_permit(&state)?;
    let _lifecycle = state.vault_lifecycle.read().await;
    let data_key = profiles::unlocked_key(&state, &owner, &headers).await?;
    let kdf_permit = backup_kdf_permit(&state)?;
    let duplicate_handling = request.duplicate_handling;
    let mut portable_request = PortableBackupRequest {
        backup_base64: std::mem::take(&mut request.backup_base64),
        backup_passphrase: std::mem::take(&mut request.backup_passphrase),
    };
    let (payload, parsed_backups) =
        decrypt_request_payload(&mut portable_request, kdf_permit).await?;
    let mut transaction = state
        .db
        .begin()
        .await
        .map_err(|_| internal_backup_error("Portable import transaction start failed"))?;

    let mut duplicate_fingerprints = if duplicate_handling == DuplicateHandling::SkipExactMatches {
        match destination_fingerprints(&mut transaction, &owner.id, &data_key[..]).await? {
            Some(fingerprints) => fingerprints,
            None => {
                transaction
                    .rollback()
                    .await
                    .map_err(|_| internal_backup_error("Portable import rollback failed"))?;
                return Err(backup_limit_error(
                    "Destination collection exceeds the safe duplicate-scan limit. Import as new profiles or reduce the collection first.",
                ));
            }
        }
    } else {
        HashSet::new()
    };

    let mut import_indices = Vec::with_capacity(payload.profiles.len());
    let mut skipped_duplicate_count = 0usize;
    for (index, profile) in payload.profiles.iter().enumerate() {
        let fingerprint = if duplicate_handling == DuplicateHandling::SkipExactMatches {
            Some(fields_fingerprint(&profile.fields)?)
        } else {
            None
        };
        if fingerprint.is_some_and(|fingerprint| !duplicate_fingerprints.insert(fingerprint)) {
            skipped_duplicate_count += 1;
        } else {
            import_indices.push(index);
        }
    }

    let imported_photograph_count = import_indices
        .iter()
        .filter(|index| payload.profiles[**index].fields.basic.photo.is_some())
        .count();
    let timestamp = profile_records::database_now(&state.db)
        .await
        .map_err(|_| internal_backup_error("Portable import timestamp lookup failed"))?;
    let owner_id = owner.id.clone();
    let key_for_worker = Zeroizing::new(*data_key);
    let sensitive_profiles = import_indices
        .iter()
        .map(|index| SensitiveFields(payload.profiles[*index].fields.clone()))
        .collect::<Vec<_>>();
    let prepared = tokio::time::timeout(
        BACKUP_OPERATION_TIMEOUT,
        tokio::task::spawn_blocking(move || {
            prepare_import_profiles(
                sensitive_profiles,
                &key_for_worker[..],
                &owner_id,
                &timestamp,
            )
        }),
    )
    .await
    .map_err(|_| backup_unavailable())?
    .map_err(|_| internal_backup_error("Portable import preparation worker failed"))??;

    for profile in &prepared {
        sqlx::query(
            "INSERT INTO profiles
             (id, owner_id, ciphertext, nonce, crypto_version, created_at, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&profile.id)
        .bind(&owner.id)
        .bind(&profile.ciphertext)
        .bind(&profile.nonce)
        .bind(profile.crypto_version)
        .bind(&profile.created_at)
        .bind(&profile.created_at)
        .execute(&mut *transaction)
        .await
        .map_err(|_| {
            tracing::error!("Portable profile import insert failed; transaction will roll back");
            internal_backup_error("Portable import transaction failed")
        })?;
    }
    transaction
        .commit()
        .await
        .map_err(|_| internal_backup_error("Portable import transaction commit failed"))?;
    drop(parsed_backups);
    Ok(Json(ImportResponse {
        imported_count: prepared.len(),
        skipped_duplicate_count,
        imported_photograph_count,
        message: "Profiles were imported as new destination-owned encrypted records.",
    }))
}

impl ExportedProfileRow {
    fn into_stored(self) -> profile_records::StoredProfile {
        profile_records::StoredProfile {
            id: self.id,
            owner_id: self.owner_id,
            ciphertext: self.ciphertext,
            nonce: self.nonce,
            crypto_version: self.crypto_version,
            created_at: self.created_at,
            updated_at: self.updated_at,
        }
    }
}

fn normalize_requested_ids(
    profile_ids: Option<Vec<Uuid>>,
) -> Result<Option<Vec<String>>, ApiError> {
    let Some(profile_ids) = profile_ids else {
        return Ok(None);
    };
    if profile_ids.is_empty() || profile_ids.len() > MAX_PORTABLE_BACKUP_PROFILES {
        return Err(backup_limit_error(
            "The selected export set is outside the supported limit.",
        ));
    }
    let mut seen = HashSet::with_capacity(profile_ids.len());
    let mut normalized = Vec::with_capacity(profile_ids.len());
    for id in profile_ids {
        if !seen.insert(id) {
            return Err(ApiError::bad_request());
        }
        normalized.push(id.to_string());
    }
    Ok(Some(normalized))
}

async fn load_export_rows(
    pool: &SqlitePool,
    owner_id: &str,
    selected_ids: Option<&[String]>,
) -> Result<Vec<ExportedProfileRow>, ApiError> {
    let mut transaction = pool
        .begin()
        .await
        .map_err(|_| internal_backup_error("Portable export snapshot start failed"))?;
    let rows = if let Some(selected_ids) = selected_ids {
        let mut selected = Vec::with_capacity(selected_ids.len());
        for id in selected_ids {
            let row = sqlx::query_as::<_, ExportedProfileRow>(
                "SELECT id, owner_id, ciphertext, nonce, crypto_version, created_at, updated_at
                 FROM profiles WHERE owner_id = ? AND id = ?",
            )
            .bind(owner_id)
            .bind(id)
            .fetch_optional(&mut *transaction)
            .await
            .map_err(|_| internal_backup_error("Selected profile export lookup failed"))?
            .ok_or_else(ApiError::not_found)?;
            selected.push(row);
        }
        selected
    } else {
        let rows = sqlx::query_as::<_, ExportedProfileRow>(
            "SELECT id, owner_id, ciphertext, nonce, crypto_version, created_at, updated_at
             FROM profiles WHERE owner_id = ? ORDER BY id ASC LIMIT ?",
        )
        .bind(owner_id)
        .bind((MAX_PORTABLE_BACKUP_PROFILES + 1) as i64)
        .fetch_all(&mut *transaction)
        .await
        .map_err(|_| internal_backup_error("Owned profile export lookup failed"))?;
        if rows.len() > MAX_PORTABLE_BACKUP_PROFILES {
            transaction
                .rollback()
                .await
                .map_err(|_| internal_backup_error("Portable export snapshot rollback failed"))?;
            return Err(backup_limit_error(
                "The owned collection exceeds the portable export profile limit.",
            ));
        }
        rows
    };
    let ciphertext_bytes = rows.iter().map(|row| row.ciphertext.len()).sum::<usize>();
    if ciphertext_bytes > MAX_PORTABLE_BACKUP_PLAINTEXT_BYTES + rows.len() * 16 {
        transaction
            .rollback()
            .await
            .map_err(|_| internal_backup_error("Portable export snapshot rollback failed"))?;
        return Err(backup_limit_error(
            "The selected profiles exceed the portable export size limit.",
        ));
    }
    transaction
        .commit()
        .await
        .map_err(|_| internal_backup_error("Portable export snapshot commit failed"))?;
    Ok(rows)
}

async fn decrypt_request_payload(
    request: &mut PortableBackupRequest,
    kdf_permit: OwnedSemaphorePermit,
) -> Result<(PortableBackupPayload, Zeroizing<Vec<u8>>), ApiError> {
    let file = decode_backup_base64(&request.backup_base64)?;
    request.backup_base64.zeroize();
    let passphrase = Zeroizing::new(std::mem::take(&mut request.backup_passphrase));
    let result = tokio::time::timeout(
        BACKUP_OPERATION_TIMEOUT,
        tokio::task::spawn_blocking(move || {
            let _kdf = kdf_permit;
            let plaintext = backup_format::decrypt_container(
                &file,
                PORTABLE_BACKUP_MAGIC,
                PORTABLE_BACKUP_PAYLOAD_SCHEMA,
                passphrase.as_str(),
                MAX_PORTABLE_BACKUP_PLAINTEXT_BYTES,
            )
            .map_err(map_format_error)?;
            let mut payload: PortableBackupPayload =
                serde_json::from_slice(&plaintext).map_err(|_| ApiError::bad_request())?;
            validate_payload(&mut payload)?;
            Ok::<_, ApiError>((payload, plaintext))
        }),
    )
    .await
    .map_err(|_| backup_unavailable())?
    .map_err(|_| internal_backup_error("Portable backup inspection worker failed"))??;
    Ok(result)
}

fn decode_backup_base64(value: &str) -> Result<Zeroizing<Vec<u8>>, ApiError> {
    let maximum_encoded = MAX_PORTABLE_BACKUP_FILE_BYTES.div_ceil(3).saturating_mul(4);
    if value.is_empty() || value.len() > maximum_encoded {
        return Err(backup_limit_error(
            "The portable backup file exceeds the supported size.",
        ));
    }
    let bytes = STANDARD
        .decode(value.as_bytes())
        .map_err(|_| ApiError::bad_request())?;
    if bytes.len() > MAX_PORTABLE_BACKUP_FILE_BYTES {
        return Err(backup_limit_error(
            "The portable backup file exceeds the supported size.",
        ));
    }
    Ok(Zeroizing::new(bytes))
}

fn validate_payload(payload: &mut PortableBackupPayload) -> Result<(), ApiError> {
    if payload.schema_version != PORTABLE_BACKUP_PAYLOAD_SCHEMA
        || !valid_backup_timestamp(&payload.created_at)
        || payload.profiles.len() > MAX_PORTABLE_BACKUP_PROFILES
    {
        return Err(ApiError::bad_request());
    }
    let mut photograph_bytes = 0usize;
    let mut serialized_total = 0usize;
    for profile in &mut payload.profiles {
        if !payload.photographs_included && profile.fields.basic.photo.is_some() {
            return Err(ApiError::bad_request());
        }
        if let Some(photo) = &profile.fields.basic.photo {
            if photo.mime_type != "image/jpeg" {
                return Err(ApiError::bad_request());
            }
            let decoded = Zeroizing::new(
                STANDARD
                    .decode(photo.data_base64.as_bytes())
                    .map_err(|_| ApiError::bad_request())?,
            );
            if decoded.len() > MAX_PHOTO_NORMALIZED_BYTES {
                return Err(backup_limit_error(
                    "A portable backup photograph exceeds the supported size.",
                ));
            }
            photograph_bytes = photograph_bytes.checked_add(decoded.len()).ok_or_else(|| {
                backup_limit_error("Portable backup photograph totals are too large.")
            })?;
            let input = ProfilePhotoInput {
                data_base64: photo.data_base64.clone(),
            };
            let normalized =
                profile_photo::normalize_photo(input).map_err(|_| ApiError::bad_request())?;
            profile.fields.basic.photo = Some(normalized);
        }
        validate_stored_fields(&profile.fields).map_err(|_| ApiError::bad_request())?;
        let serialized = Zeroizing::new(
            serde_json::to_vec(&profile.fields)
                .map_err(|_| internal_backup_error("Profile validation serialization failed"))?,
        );
        if serialized.len() > MAX_PROFILE_PLAINTEXT_BYTES {
            return Err(backup_limit_error(
                "An imported profile exceeds the profile size limit.",
            ));
        }
        serialized_total = serialized_total
            .checked_add(serialized.len())
            .ok_or_else(|| backup_limit_error("Portable backup contents are too large."))?;
    }
    if photograph_bytes > MAX_PORTABLE_PHOTOGRAPH_BYTES
        || serialized_total > MAX_PORTABLE_BACKUP_PLAINTEXT_BYTES
    {
        return Err(backup_limit_error(
            "Portable backup contents exceed the supported size.",
        ));
    }
    let encoded =
        Zeroizing::new(serde_json::to_vec(payload).map_err(|_| {
            internal_backup_error("Portable payload validation serialization failed")
        })?);
    if encoded.len() > MAX_PORTABLE_BACKUP_PLAINTEXT_BYTES {
        return Err(backup_limit_error(
            "Portable backup contents exceed the supported size.",
        ));
    }
    Ok(())
}

fn valid_backup_timestamp(value: &str) -> bool {
    value.len() == 24
        && value.is_ascii()
        && value.as_bytes()[4] == b'-'
        && value.as_bytes()[7] == b'-'
        && value.as_bytes()[10] == b'T'
        && value.as_bytes()[13] == b':'
        && value.as_bytes()[16] == b':'
        && value.as_bytes()[19] == b'.'
        && value.as_bytes()[23] == b'Z'
        && value.bytes().enumerate().all(|(index, byte)| {
            matches!(index, 4 | 7 | 10 | 13 | 16 | 19 | 23) || byte.is_ascii_digit()
        })
}

async fn scan_duplicates(
    pool: &SqlitePool,
    owner_id: &str,
    data_key: &[u8],
    payload: &PortableBackupPayload,
) -> Result<DuplicateScan, ApiError> {
    let mut transaction = pool
        .begin()
        .await
        .map_err(|_| internal_backup_error("Duplicate scan snapshot start failed"))?;
    let fingerprints = destination_fingerprints(&mut transaction, owner_id, data_key).await?;
    transaction
        .commit()
        .await
        .map_err(|_| internal_backup_error("Duplicate scan snapshot commit failed"))?;
    let Some(fingerprints) = fingerprints else {
        return Ok(DuplicateScan {
            candidates: Vec::new(),
            complete: false,
        });
    };
    let mut candidates = Vec::new();
    let mut fingerprints = fingerprints;
    for (index, profile) in payload.profiles.iter().enumerate() {
        if !fingerprints.insert(fields_fingerprint(&profile.fields)?) {
            candidates.push(DuplicateCandidate {
                backup_index: index,
                display_name: profile.fields.basic.full_name.clone(),
            });
        }
    }
    Ok(DuplicateScan {
        candidates,
        complete: true,
    })
}

async fn destination_fingerprints(
    transaction: &mut Transaction<'_, Sqlite>,
    owner_id: &str,
    data_key: &[u8],
) -> Result<Option<HashSet<[u8; 32]>>, ApiError> {
    let (profile_count, ciphertext_bytes): (i64, i64) = sqlx::query_as(
        "SELECT COUNT(*), COALESCE(SUM(length(ciphertext)), 0)
         FROM profiles WHERE owner_id = ?",
    )
    .bind(owner_id)
    .fetch_one(&mut **transaction)
    .await
    .map_err(|_| internal_backup_error("Destination duplicate-limit query failed"))?;
    if profile_count > MAX_DESTINATION_DUPLICATE_SCAN_PROFILES
        || ciphertext_bytes > MAX_DESTINATION_DUPLICATE_SCAN_BYTES
    {
        return Ok(None);
    }
    let rows = sqlx::query_as::<_, profile_records::StoredProfile>(
        "SELECT id, owner_id, ciphertext, nonce, crypto_version, created_at, updated_at
         FROM profiles WHERE owner_id = ? ORDER BY id ASC",
    )
    .bind(owner_id)
    .fetch_all(&mut **transaction)
    .await
    .map_err(|_| internal_backup_error("Destination duplicate-scan query failed"))?;
    let mut key = Zeroizing::new([0u8; 32]);
    if data_key.len() != key.len() {
        return Err(internal_backup_error(
            "Destination vault key length is invalid",
        ));
    }
    key.copy_from_slice(data_key);
    let result = tokio::task::spawn_blocking(move || {
        let mut fingerprints = HashSet::with_capacity(rows.len());
        for row in rows {
            let document = profiles::decrypt_document(&row, &key[..])?;
            fingerprints.insert(fields_fingerprint(&document.fields)?);
        }
        Ok::<_, ApiError>(fingerprints)
    })
    .await
    .map_err(|_| internal_backup_error("Destination duplicate-scan worker failed"))??;
    Ok(Some(result))
}

fn fields_fingerprint(fields: &ProfileFields) -> Result<[u8; 32], ApiError> {
    let serialized = Zeroizing::new(
        serde_json::to_vec(fields)
            .map_err(|_| internal_backup_error("Profile duplicate fingerprint failed"))?,
    );
    Ok(Sha256::digest(&serialized[..]).into())
}

fn prepare_import_profiles(
    mut profiles: Vec<SensitiveFields>,
    data_key: &[u8],
    owner_id: &str,
    timestamp: &str,
) -> Result<Vec<PreparedProfile>, ApiError> {
    let mut prepared = Vec::with_capacity(profiles.len());
    for fields in profiles.drain(..) {
        // Photos were decoded and normalized once during authenticated payload
        // validation. Re-encoding here would make exact-match fingerprints
        // drift on each import of the same JPEG.
        validate_stored_fields(&fields.0).map_err(|_| ApiError::bad_request())?;
        let id = Uuid::new_v4().to_string();
        let document = SensitiveDocument(ProfileDocument {
            profile_id: id.clone(),
            owner_account_id: owner_id.to_owned(),
            schema_version: 1,
            crypto_version: 1,
            created_at: timestamp.to_owned(),
            modified_at: timestamp.to_owned(),
            revision: Uuid::new_v4(),
            fields: fields.0.clone(),
        });
        let plaintext = Zeroizing::new(
            serde_json::to_vec(&document.0)
                .map_err(|_| internal_backup_error("Imported profile serialization failed"))?,
        );
        if plaintext.len() > MAX_PROFILE_PLAINTEXT_BYTES {
            return Err(backup_limit_error(
                "An imported profile exceeds the profile size limit.",
            ));
        }
        let encrypted = profile_encryption::encrypt_profile(data_key, owner_id, &id, &plaintext)
            .map_err(|_| backup_unavailable())?;
        prepared.push(PreparedProfile {
            id,
            ciphertext: encrypted.ciphertext,
            nonce: encrypted.nonce.to_vec(),
            crypto_version: encrypted.crypto_version,
            created_at: timestamp.to_owned(),
        });
    }
    Ok(prepared)
}

fn zeroize_profile_fields(fields: &mut ProfileFields) {
    fields.basic.full_name.zeroize();
    zeroize_option(&mut fields.basic.preferred_name);
    zeroize_option(&mut fields.basic.date_of_birth);
    zeroize_option(&mut fields.basic.birthplace);
    zeroize_option(&mut fields.basic.pronouns);
    zeroize_option(&mut fields.basic.nationality);
    if let Some(photo) = &mut fields.basic.photo {
        photo.mime_type.zeroize();
        photo.data_base64.zeroize();
    }
    for item in &mut fields.contact.phone_numbers {
        item.zeroize();
    }
    for item in &mut fields.contact.email_addresses {
        item.zeroize();
    }
    zeroize_option(&mut fields.contact.current_city);
    zeroize_option(&mut fields.contact.address);
    zeroize_option(&mut fields.contact.country);
    zeroize_option(&mut fields.contact.personal_website);
    zeroize_option(&mut fields.professional.occupation);
    zeroize_option(&mut fields.professional.organization);
    zeroize_option(&mut fields.professional.job_title);
    zeroize_option(&mut fields.professional.educational_institution);
    zeroize_option(&mut fields.professional.education);
    for item in &mut fields.professional.skills {
        item.zeroize();
    }
    for item in &mut fields.professional.professional_interests {
        item.zeroize();
    }
    zeroize_option(&mut fields.social.linkedin);
    zeroize_option(&mut fields.social.github);
    zeroize_option(&mut fields.social.instagram);
    zeroize_option(&mut fields.social.facebook);
    for link in &mut fields.social.other {
        link.label.zeroize();
        link.url.zeroize();
    }
    zeroize_option(&mut fields.personal.relationship_category);
    for item in &mut fields.personal.interests {
        item.zeroize();
    }
    for item in &mut fields.personal.hobbies {
        item.zeroize();
    }
    for date in &mut fields.personal.important_dates {
        date.label.zeroize();
        date.date.zeroize();
    }
    for item in &mut fields.personal.tags {
        item.zeroize();
    }
    zeroize_option(&mut fields.personal.notes);
}

fn zeroize_option(value: &mut Option<String>) {
    if let Some(value) = value {
        value.zeroize();
    }
}

fn photograph_count(payload: &PortableBackupPayload) -> usize {
    payload
        .profiles
        .iter()
        .filter(|profile| profile.fields.basic.photo.is_some())
        .count()
}

fn estimate_payload_bytes(payload: &PortableBackupPayload) -> Result<usize, ApiError> {
    let mut total = 0usize;
    for profile in &payload.profiles {
        let serialized = Zeroizing::new(
            serde_json::to_vec(&profile.fields)
                .map_err(|_| internal_backup_error("Portable backup estimate failed"))?,
        );
        total = total
            .checked_add(serialized.len())
            .ok_or_else(|| backup_limit_error("Portable backup contents are too large."))?;
    }
    Ok(total)
}

fn backup_work_permit(state: &AppState) -> Result<OwnedSemaphorePermit, ApiError> {
    state
        .backup_work_slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| ApiError::too_many_requests(1))
}

fn backup_kdf_permit(state: &AppState) -> Result<OwnedSemaphorePermit, ApiError> {
    state
        .backup_kdf_slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| ApiError::too_many_requests(1))
}

fn map_format_error(error: BackupFormatError) -> ApiError {
    match error {
        BackupFormatError::PayloadTooLarge => {
            backup_limit_error("The portable backup exceeds the supported size.")
        }
        BackupFormatError::InvalidPassphrase
        | BackupFormatError::InvalidFormat
        | BackupFormatError::UnsupportedFormat
        | BackupFormatError::AuthenticationFailed
        | BackupFormatError::EncryptionFailed => ApiError::bad_request(),
    }
}

fn backup_limit_error(message: &'static str) -> ApiError {
    ApiError::new(StatusCode::PAYLOAD_TOO_LARGE, "backup_limit", message)
}

fn backup_unavailable() -> ApiError {
    ApiError::new(
        StatusCode::BAD_REQUEST,
        "backup_unavailable",
        BACKUP_UNAVAILABLE,
    )
}

fn internal_backup_error(log_message: &'static str) -> ApiError {
    tracing::error!("{log_message}");
    ApiError::internal()
}

struct SensitiveFields(ProfileFields);

impl Drop for SensitiveFields {
    fn drop(&mut self) {
        zeroize_profile_fields(&mut self.0);
    }
}
