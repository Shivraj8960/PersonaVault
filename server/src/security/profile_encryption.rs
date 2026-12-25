use crate::security::encryption::{EncryptionError, KEY_LEN, NONCE_LEN, decrypt, encrypt};
use zeroize::Zeroizing;

pub const PROFILE_CRYPTO_VERSION: i64 = 1;
pub const MAX_PROFILE_PLAINTEXT_BYTES: usize = 1024 * 1024;
const MAX_IDENTIFIER_BYTES: usize = 256;

#[derive(Debug, PartialEq, Eq)]
pub struct EncryptedProfile {
    pub crypto_version: i64,
    pub nonce: [u8; NONCE_LEN],
    pub ciphertext: Vec<u8>,
}

/// Encrypt profile bytes with the account data key. The owner and profile IDs,
/// plus the format version, are authenticated so ciphertext cannot be moved
/// across records or accounts.
pub fn encrypt_profile(
    data_key: &[u8],
    owner_id: &str,
    profile_id: &str,
    plaintext: &[u8],
) -> Result<EncryptedProfile, EncryptionError> {
    validate_identifiers(data_key, owner_id, profile_id)?;
    if plaintext.len() > MAX_PROFILE_PLAINTEXT_BYTES {
        return Err(EncryptionError::PlaintextTooLarge);
    }

    let aad = profile_aad(owner_id, profile_id, PROFILE_CRYPTO_VERSION);
    let (nonce, ciphertext) = encrypt(data_key, plaintext, &aad)?;
    Ok(EncryptedProfile {
        crypto_version: PROFILE_CRYPTO_VERSION,
        nonce,
        ciphertext,
    })
}

/// Authenticate and decrypt profile bytes. Plaintext is held in a zeroizing
/// buffer so callers can keep it scoped to the operation that needs it.
pub fn decrypt_profile(
    data_key: &[u8],
    owner_id: &str,
    profile_id: &str,
    crypto_version: i64,
    nonce: &[u8],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, EncryptionError> {
    validate_identifiers(data_key, owner_id, profile_id)?;
    if crypto_version != PROFILE_CRYPTO_VERSION {
        return Err(EncryptionError::UnsupportedVersion);
    }
    let aad = profile_aad(owner_id, profile_id, crypto_version);
    let plaintext = decrypt(data_key, nonce, ciphertext, &aad)?;
    Ok(Zeroizing::new(plaintext))
}

fn validate_identifiers(
    data_key: &[u8],
    owner_id: &str,
    profile_id: &str,
) -> Result<(), EncryptionError> {
    if data_key.len() != KEY_LEN {
        return Err(EncryptionError::InvalidKeyLength);
    }
    if owner_id.is_empty()
        || profile_id.is_empty()
        || owner_id.len() > MAX_IDENTIFIER_BYTES
        || profile_id.len() > MAX_IDENTIFIER_BYTES
    {
        return Err(EncryptionError::InvalidEnvelope);
    }
    Ok(())
}

fn profile_aad(owner_id: &str, profile_id: &str, version: i64) -> Vec<u8> {
    let mut aad = b"PERSONA-Vault:profile-encryption\0".to_vec();
    aad.extend_from_slice(&version.to_be_bytes());
    aad.extend_from_slice(&(owner_id.len() as u32).to_be_bytes());
    aad.extend_from_slice(owner_id.as_bytes());
    aad.extend_from_slice(&(profile_id.len() as u32).to_be_bytes());
    aad.extend_from_slice(profile_id.as_bytes());
    aad
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security::encryption::generate_key;

    #[test]
    fn profile_round_trip_binds_record_owner_and_format_version() {
        let data_key = Zeroizing::new(generate_key());
        let encrypted = encrypt_profile(
            &data_key[..],
            "synthetic-owner",
            "synthetic-profile",
            b"private",
        )
        .unwrap();

        assert_eq!(encrypted.crypto_version, PROFILE_CRYPTO_VERSION);
        assert_ne!(encrypted.ciphertext, b"private");
        let plaintext = decrypt_profile(
            &data_key[..],
            "synthetic-owner",
            "synthetic-profile",
            encrypted.crypto_version,
            &encrypted.nonce,
            &encrypted.ciphertext,
        )
        .unwrap();
        assert_eq!(&plaintext[..], b"private");

        assert_eq!(
            decrypt_profile(
                &data_key[..],
                "different-owner",
                "synthetic-profile",
                encrypted.crypto_version,
                &encrypted.nonce,
                &encrypted.ciphertext
            ),
            Err(EncryptionError::AuthenticationFailed)
        );
        assert_eq!(
            decrypt_profile(
                &data_key[..],
                "synthetic-owner",
                "different-profile",
                encrypted.crypto_version,
                &encrypted.nonce,
                &encrypted.ciphertext
            ),
            Err(EncryptionError::AuthenticationFailed)
        );
        assert_eq!(
            decrypt_profile(
                &data_key[..],
                "synthetic-owner",
                "synthetic-profile",
                PROFILE_CRYPTO_VERSION + 1,
                &encrypted.nonce,
                &encrypted.ciphertext
            ),
            Err(EncryptionError::UnsupportedVersion)
        );
    }

    #[test]
    fn profile_ciphertext_tampering_is_rejected() {
        let data_key = Zeroizing::new(generate_key());
        let mut encrypted = encrypt_profile(
            &data_key[..],
            "synthetic-owner",
            "synthetic-profile",
            b"private",
        )
        .unwrap();
        encrypted.ciphertext[0] ^= 1;

        assert_eq!(
            decrypt_profile(
                &data_key[..],
                "synthetic-owner",
                "synthetic-profile",
                encrypted.crypto_version,
                &encrypted.nonce,
                &encrypted.ciphertext
            ),
            Err(EncryptionError::AuthenticationFailed)
        );
    }

    #[test]
    fn each_profile_encryption_uses_a_fresh_nonce() {
        let data_key = Zeroizing::new(generate_key());
        let first = encrypt_profile(
            &data_key[..],
            "synthetic-owner",
            "synthetic-profile",
            b"private",
        )
        .unwrap();
        let second = encrypt_profile(
            &data_key[..],
            "synthetic-owner",
            "synthetic-profile",
            b"private",
        )
        .unwrap();
        assert_ne!(first.nonce, second.nonce);
        assert_ne!(first.ciphertext, second.ciphertext);
    }

    #[test]
    fn profile_aad_identifiers_are_unambiguously_length_prefixed() {
        let data_key = Zeroizing::new(generate_key());
        let encrypted = encrypt_profile(&data_key[..], "x:profile:y", "z", b"private").unwrap();

        assert_eq!(
            decrypt_profile(
                &data_key[..],
                "x",
                "y:profile:z",
                encrypted.crypto_version,
                &encrypted.nonce,
                &encrypted.ciphertext
            ),
            Err(EncryptionError::AuthenticationFailed)
        );
    }

    #[test]
    fn profile_inputs_are_bounded_and_validated() {
        let data_key = Zeroizing::new(generate_key());
        assert_eq!(
            encrypt_profile(
                &data_key[..],
                "synthetic-owner",
                "synthetic-profile",
                &vec![0u8; MAX_PROFILE_PLAINTEXT_BYTES + 1]
            ),
            Err(EncryptionError::PlaintextTooLarge)
        );
        assert_eq!(
            encrypt_profile(&data_key[..], "", "synthetic-profile", b"private"),
            Err(EncryptionError::InvalidEnvelope)
        );
        assert_eq!(
            encrypt_profile(
                &[0u8; 16],
                "synthetic-owner",
                "synthetic-profile",
                b"private"
            ),
            Err(EncryptionError::InvalidKeyLength)
        );
    }
}
