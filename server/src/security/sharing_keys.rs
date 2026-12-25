use super::profile_sharing::{
    self, ProfileSharingError, RecipientPrivateKey, generate_recipient_key_material,
};
use crate::repositories::accounts;
use sqlx::SqlitePool;
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SharingKeyError {
    InvalidAccount,
    Missing,
    Database,
    Crypto,
}

/// Lazily initialize a recipient key for a pre-sharing account after its
/// owner successfully unlocked the vault. Insert-if-absent resolves concurrent
/// first unlocks; every caller reloads and validates the persisted winner.
pub async fn ensure_account_key(
    pool: &SqlitePool,
    account_id: &str,
    account_data_key: &[u8],
) -> Result<(), SharingKeyError> {
    let account_uuid = Uuid::parse_str(account_id).map_err(|_| SharingKeyError::InvalidAccount)?;
    if accounts::find_sharing_key(pool, account_id)
        .await
        .map_err(|_| SharingKeyError::Database)?
        .is_none()
    {
        let generated = generate_recipient_key_material(account_data_key, account_uuid)
            .map_err(map_crypto_error)?;
        accounts::insert_sharing_key_if_absent(
            pool,
            account_id,
            &generated.public_key,
            &generated.private_key_envelope,
        )
        .await
        .map_err(|_| SharingKeyError::Database)?;
    }

    let persisted = accounts::find_sharing_key(pool, account_id)
        .await
        .map_err(|_| SharingKeyError::Database)?
        .ok_or(SharingKeyError::Missing)?;
    profile_sharing::unlock_recipient_private_key(
        account_data_key,
        account_uuid,
        persisted.crypto_version,
        &persisted.public_key,
        &persisted.private_key_envelope,
    )
    .map_err(map_crypto_error)?;
    Ok(())
}

/// Load the recipient private key only after the caller has established the
/// authenticated session and unlocked that account's vault.
pub async fn load_unlocked_private_key(
    pool: &SqlitePool,
    account_id: &str,
    account_data_key: &[u8],
) -> Result<RecipientPrivateKey, SharingKeyError> {
    let account_uuid = Uuid::parse_str(account_id).map_err(|_| SharingKeyError::InvalidAccount)?;
    let persisted = accounts::find_sharing_key(pool, account_id)
        .await
        .map_err(|_| SharingKeyError::Database)?
        .ok_or(SharingKeyError::Missing)?;
    profile_sharing::unlock_recipient_private_key(
        account_data_key,
        account_uuid,
        persisted.crypto_version,
        &persisted.public_key,
        &persisted.private_key_envelope,
    )
    .map_err(map_crypto_error)
}

fn map_crypto_error(error: ProfileSharingError) -> SharingKeyError {
    match error {
        ProfileSharingError::InvalidContext => SharingKeyError::InvalidAccount,
        ProfileSharingError::InvalidKeyLength
        | ProfileSharingError::InvalidEnvelope
        | ProfileSharingError::UnsupportedVersion
        | ProfileSharingError::AuthenticationFailed => SharingKeyError::Crypto,
        ProfileSharingError::EmptySelection
        | ProfileSharingError::PlaintextTooLarge
        | ProfileSharingError::EncryptionFailed
        | ProfileSharingError::KeyOperationFailed => SharingKeyError::Crypto,
    }
}
