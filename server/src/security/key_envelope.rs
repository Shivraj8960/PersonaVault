use crate::security::encryption::{EncryptionError, KEY_LEN, NONCE_LEN, decrypt, encrypt};
use argon2::{Algorithm, Argon2, Params, Version};
use rand_core::{OsRng, RngCore};
use zeroize::Zeroizing;

/// Fixed, version-1 password-wrapping profile. Keep this separate from the
/// password-verifier PHC format: these parameters are encoded by the envelope's
/// profile identifier and must remain bounded before any stored value is used.
pub const PASSWORD_WRAP_MEMORY_KIB: u32 = 19 * 1024;
pub const PASSWORD_WRAP_TIME_COST: u32 = 2;
pub const PASSWORD_WRAP_PARALLELISM: u32 = 1;

const MAGIC: &[u8; 4] = b"PVPK";
pub const PASSWORD_ENVELOPE_VERSION: u8 = 1;
pub const PASSWORD_KDF_PROFILE: u8 = 1;
const SALT_LEN: usize = 16;
const HEADER_LEN: usize = 4 + 1 + 1 + SALT_LEN + NONCE_LEN;
const TAG_LEN: usize = 16;
pub const PASSWORD_ENVELOPE_LEN: usize = HEADER_LEN + KEY_LEN + TAG_LEN;
const MAX_ACCOUNT_ID_BYTES: usize = 256;
const MAX_PASSWORD_BYTES: usize = 1024;

pub fn has_supported_envelope_header(envelope: &[u8]) -> bool {
    envelope.len() == PASSWORD_ENVELOPE_LEN
        && &envelope[..4] == MAGIC
        && envelope[4] == PASSWORD_ENVELOPE_VERSION
        && envelope[5] == PASSWORD_KDF_PROFILE
}

/// Wrap a random 32-byte account data-encryption key using a password-derived
/// key. The caller must persist this envelope atomically with the account state.
///
/// Format: `PVPK | version | KDF profile | 16-byte salt | 12-byte nonce |
/// ChaCha20-Poly1305 ciphertext+tag`. The account ID is authenticated as AAD.
pub fn wrap_data_key_with_password(
    data_key: &[u8],
    password: &str,
    account_id: &str,
) -> Result<Vec<u8>, EncryptionError> {
    validate_inputs(data_key, password, account_id)?;

    let mut salt = [0u8; SALT_LEN];
    OsRng.fill_bytes(&mut salt);
    let wrapping_key = derive_wrapping_key(password, &salt)?;
    let aad = password_envelope_aad(account_id, PASSWORD_ENVELOPE_VERSION, PASSWORD_KDF_PROFILE);
    let (nonce, ciphertext) = encrypt(&wrapping_key[..], data_key, &aad)?;

    let mut envelope = Vec::with_capacity(PASSWORD_ENVELOPE_LEN);
    envelope.extend_from_slice(MAGIC);
    envelope.push(PASSWORD_ENVELOPE_VERSION);
    envelope.push(PASSWORD_KDF_PROFILE);
    envelope.extend_from_slice(&salt);
    envelope.extend_from_slice(&nonce);
    envelope.extend_from_slice(&ciphertext);
    Ok(envelope)
}

/// Unwrap a password-protected data key. The returned key zeroizes on drop.
pub fn unwrap_data_key_with_password(
    envelope: &[u8],
    password: &str,
    account_id: &str,
) -> Result<Zeroizing<[u8; KEY_LEN]>, EncryptionError> {
    if envelope.len() != PASSWORD_ENVELOPE_LEN
        || account_id.is_empty()
        || account_id.len() > MAX_ACCOUNT_ID_BYTES
    {
        return Err(EncryptionError::InvalidEnvelope);
    }
    if &envelope[..4] != MAGIC {
        return Err(EncryptionError::InvalidEnvelope);
    }
    if envelope[4] != PASSWORD_ENVELOPE_VERSION {
        return Err(EncryptionError::UnsupportedVersion);
    }
    if envelope[5] != PASSWORD_KDF_PROFILE {
        return Err(EncryptionError::UnsupportedVersion);
    }
    if password.is_empty() || password.len() > MAX_PASSWORD_BYTES {
        return Err(EncryptionError::InvalidPasswordLength);
    }

    let salt: &[u8; SALT_LEN] = envelope[6..6 + SALT_LEN]
        .try_into()
        .map_err(|_| EncryptionError::InvalidEnvelope)?;
    let nonce_start = 6 + SALT_LEN;
    let nonce = &envelope[nonce_start..nonce_start + NONCE_LEN];
    let ciphertext = &envelope[HEADER_LEN..];
    let wrapping_key = derive_wrapping_key(password, salt)?;
    let aad = password_envelope_aad(account_id, envelope[4], envelope[5]);
    let plaintext = Zeroizing::new(decrypt(&wrapping_key[..], nonce, ciphertext, &aad)?);

    if plaintext.len() != KEY_LEN {
        return Err(EncryptionError::InvalidDataKeyLength);
    }

    let mut data_key = Zeroizing::new([0u8; KEY_LEN]);
    data_key.copy_from_slice(&plaintext);
    Ok(data_key)
}

fn validate_inputs(
    data_key: &[u8],
    password: &str,
    account_id: &str,
) -> Result<(), EncryptionError> {
    if data_key.len() != KEY_LEN {
        return Err(EncryptionError::InvalidDataKeyLength);
    }
    if password.is_empty() || password.len() > MAX_PASSWORD_BYTES {
        return Err(EncryptionError::InvalidPasswordLength);
    }
    if account_id.is_empty() || account_id.len() > MAX_ACCOUNT_ID_BYTES {
        return Err(EncryptionError::InvalidEnvelope);
    }
    Ok(())
}

fn derive_wrapping_key(
    password: &str,
    salt: &[u8; SALT_LEN],
) -> Result<Zeroizing<[u8; KEY_LEN]>, EncryptionError> {
    let params = Params::new(
        PASSWORD_WRAP_MEMORY_KIB,
        PASSWORD_WRAP_TIME_COST,
        PASSWORD_WRAP_PARALLELISM,
        Some(KEY_LEN),
    )
    .map_err(|_| EncryptionError::KdfFailed)?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut wrapping_key = Zeroizing::new([0u8; KEY_LEN]);
    argon2
        .hash_password_into(password.as_bytes(), salt, &mut wrapping_key[..])
        .map_err(|_| EncryptionError::KdfFailed)?;
    Ok(wrapping_key)
}

fn password_envelope_aad(account_id: &str, envelope_version: u8, kdf_profile: u8) -> Vec<u8> {
    let mut aad = b"PERSONA-Vault:password-data-key-envelope\0".to_vec();
    aad.push(envelope_version);
    aad.push(kdf_profile);
    aad.extend_from_slice(&(account_id.len() as u32).to_be_bytes());
    aad.extend_from_slice(account_id.as_bytes());
    aad
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security::encryption::generate_key;

    const TEST_PASSWORD: &str = "synthetic account password; never a real credential";
    const TEST_ACCOUNT: &str = "synthetic-account-001";

    #[test]
    fn password_envelope_round_trip_uses_versioned_authenticated_format() {
        let data_key = Zeroizing::new(generate_key());
        let envelope =
            wrap_data_key_with_password(&data_key[..], TEST_PASSWORD, TEST_ACCOUNT).unwrap();

        assert_eq!(envelope.len(), PASSWORD_ENVELOPE_LEN);
        assert_eq!(&envelope[..4], MAGIC);
        assert_eq!(envelope[4], PASSWORD_ENVELOPE_VERSION);
        assert_eq!(envelope[5], PASSWORD_KDF_PROFILE);
        assert_ne!(&envelope[HEADER_LEN..], &data_key[..]);

        let recovered =
            unwrap_data_key_with_password(&envelope, TEST_PASSWORD, TEST_ACCOUNT).unwrap();
        assert_eq!(&recovered[..], &data_key[..]);
    }

    #[test]
    fn each_envelope_uses_a_new_salt_and_nonce() {
        let data_key = Zeroizing::new(generate_key());
        let first =
            wrap_data_key_with_password(&data_key[..], TEST_PASSWORD, TEST_ACCOUNT).unwrap();
        let second =
            wrap_data_key_with_password(&data_key[..], TEST_PASSWORD, TEST_ACCOUNT).unwrap();

        assert_ne!(first, second);
        assert_ne!(&first[6..6 + SALT_LEN], &second[6..6 + SALT_LEN]);
        assert_ne!(
            &first[6 + SALT_LEN..HEADER_LEN],
            &second[6 + SALT_LEN..HEADER_LEN]
        );
    }

    #[test]
    fn wrong_password_and_account_are_rejected() {
        let data_key = Zeroizing::new(generate_key());
        let envelope =
            wrap_data_key_with_password(&data_key[..], TEST_PASSWORD, TEST_ACCOUNT).unwrap();

        assert_eq!(
            unwrap_data_key_with_password(&envelope, "wrong synthetic password", TEST_ACCOUNT),
            Err(EncryptionError::AuthenticationFailed)
        );
        assert_eq!(
            unwrap_data_key_with_password(&envelope, TEST_PASSWORD, "another-account"),
            Err(EncryptionError::AuthenticationFailed)
        );
    }

    #[test]
    fn malformed_or_unsupported_password_envelopes_fail_closed() {
        let data_key = Zeroizing::new(generate_key());
        let envelope =
            wrap_data_key_with_password(&data_key[..], TEST_PASSWORD, TEST_ACCOUNT).unwrap();

        assert_eq!(
            unwrap_data_key_with_password(
                &envelope[..envelope.len() - 1],
                TEST_PASSWORD,
                TEST_ACCOUNT
            ),
            Err(EncryptionError::InvalidEnvelope)
        );

        let mut unsupported_version = envelope.clone();
        unsupported_version[4] = 99;
        assert_eq!(
            unwrap_data_key_with_password(&unsupported_version, TEST_PASSWORD, TEST_ACCOUNT),
            Err(EncryptionError::UnsupportedVersion)
        );

        let mut unsupported_profile = envelope;
        unsupported_profile[5] = 99;
        assert_eq!(
            unwrap_data_key_with_password(&unsupported_profile, TEST_PASSWORD, TEST_ACCOUNT),
            Err(EncryptionError::UnsupportedVersion)
        );
    }

    #[test]
    fn password_and_data_key_lengths_are_bounded() {
        assert_eq!(
            wrap_data_key_with_password(&[0u8; 16], TEST_PASSWORD, TEST_ACCOUNT),
            Err(EncryptionError::InvalidDataKeyLength)
        );
        assert_eq!(
            wrap_data_key_with_password(&[0u8; KEY_LEN], "", TEST_ACCOUNT),
            Err(EncryptionError::InvalidPasswordLength)
        );
        assert_eq!(
            wrap_data_key_with_password(
                &[0u8; KEY_LEN],
                &"p".repeat(MAX_PASSWORD_BYTES + 1),
                TEST_ACCOUNT
            ),
            Err(EncryptionError::InvalidPasswordLength)
        );
    }
}
