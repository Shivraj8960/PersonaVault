use chacha20poly1305::{
    ChaCha20Poly1305, Key, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use rand_core::{OsRng, RngCore};
use zeroize::Zeroizing;

pub const KEY_LEN: usize = 32;
pub const NONCE_LEN: usize = 12;

#[derive(Debug, PartialEq, Eq)]
pub enum EncryptionError {
    InvalidKeyLength,
    InvalidNonceLength,
    EncryptionFailed,
    AuthenticationFailed,
    InvalidEnvelope,
    UnsupportedVersion,
    InvalidDataKeyLength,
    InvalidPasswordLength,
    KdfFailed,
    PlaintextTooLarge,
}

pub fn generate_key() -> [u8; KEY_LEN] {
    let mut key = [0u8; KEY_LEN];
    OsRng.fill_bytes(&mut key);
    key
}

pub fn encrypt(
    key_bytes: &[u8],
    plaintext: &[u8],
    associated_data: &[u8],
) -> Result<([u8; NONCE_LEN], Vec<u8>), EncryptionError> {
    let key_array: &[u8; KEY_LEN] = key_bytes
        .try_into()
        .map_err(|_| EncryptionError::InvalidKeyLength)?;

    let cipher = ChaCha20Poly1305::new(Key::from_slice(key_array));

    let mut nonce_bytes = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce_bytes);

    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: plaintext,
                aad: associated_data,
            },
        )
        .map_err(|_| EncryptionError::EncryptionFailed)?;

    Ok((nonce_bytes, ciphertext))
}

pub fn decrypt(
    key_bytes: &[u8],
    nonce_bytes: &[u8],
    ciphertext: &[u8],
    associated_data: &[u8],
) -> Result<Vec<u8>, EncryptionError> {
    let key_array: &[u8; KEY_LEN] = key_bytes
        .try_into()
        .map_err(|_| EncryptionError::InvalidKeyLength)?;

    let nonce_array: &[u8; NONCE_LEN] = nonce_bytes
        .try_into()
        .map_err(|_| EncryptionError::InvalidNonceLength)?;

    let cipher = ChaCha20Poly1305::new(Key::from_slice(key_array));

    cipher
        .decrypt(
            Nonce::from_slice(nonce_array),
            Payload {
                msg: ciphertext,
                aad: associated_data,
            },
        )
        .map_err(|_| EncryptionError::AuthenticationFailed)
}

const RECOVERY_MAGIC: &[u8; 4] = b"PVRE";
const RECOVERY_VERSION: u8 = 1;
const RECOVERY_HEADER_LEN: usize = 4 + 1 + NONCE_LEN;
const RECOVERY_DATA_KEY_LEN: usize = KEY_LEN;

pub fn has_supported_recovery_envelope_header(envelope: &[u8]) -> bool {
    envelope.len() == RECOVERY_HEADER_LEN + RECOVERY_DATA_KEY_LEN + 16
        && &envelope[..4] == RECOVERY_MAGIC
        && envelope[4] == RECOVERY_VERSION
}

fn recovery_aad(account_id: &str) -> Vec<u8> {
    let mut aad = b"PERSONA-Vault:recovery-envelope:v1:".to_vec();
    aad.extend_from_slice(account_id.as_bytes());
    aad
}

/// Wrap a 32-byte data-encryption key for recovery.
///
/// The recovery key must be a separate, randomly generated 32-byte secret.
/// The returned envelope is suitable for storage in recovery_envelopes.wrapped_key.
/// The caller is responsible for securely delivering and protecting the recovery key.
pub fn wrap_key_for_recovery(
    data_key: &[u8],
    recovery_key: &[u8],
    account_id: &str,
) -> Result<Vec<u8>, EncryptionError> {
    if data_key.len() != RECOVERY_DATA_KEY_LEN {
        return Err(EncryptionError::InvalidDataKeyLength);
    }

    if account_id.is_empty() {
        return Err(EncryptionError::InvalidEnvelope);
    }

    let aad = recovery_aad(account_id);
    let (nonce, ciphertext) = encrypt(recovery_key, data_key, &aad)?;

    let mut envelope = Vec::with_capacity(RECOVERY_HEADER_LEN + ciphertext.len());
    envelope.extend_from_slice(RECOVERY_MAGIC);
    envelope.push(RECOVERY_VERSION);
    envelope.extend_from_slice(&nonce);
    envelope.extend_from_slice(&ciphertext);

    Ok(envelope)
}

/// Recover a 32-byte data-encryption key from a recovery envelope.
///
/// Account ID binding prevents an envelope from being moved to another account.
pub fn unwrap_key_from_recovery(
    envelope: &[u8],
    recovery_key: &[u8],
    account_id: &str,
) -> Result<Zeroizing<[u8; RECOVERY_DATA_KEY_LEN]>, EncryptionError> {
    if envelope.len() < RECOVERY_HEADER_LEN + 16 || account_id.is_empty() {
        return Err(EncryptionError::InvalidEnvelope);
    }

    if &envelope[..4] != RECOVERY_MAGIC {
        return Err(EncryptionError::InvalidEnvelope);
    }

    if envelope[4] != RECOVERY_VERSION {
        return Err(EncryptionError::UnsupportedVersion);
    }

    let nonce = &envelope[5..RECOVERY_HEADER_LEN];
    let ciphertext = &envelope[RECOVERY_HEADER_LEN..];
    let aad = recovery_aad(account_id);

    let plaintext = Zeroizing::new(decrypt(recovery_key, nonce, ciphertext, &aad)?);
    if plaintext.len() != RECOVERY_DATA_KEY_LEN {
        return Err(EncryptionError::InvalidDataKeyLength);
    }
    let mut data_key = Zeroizing::new([0u8; RECOVERY_DATA_KEY_LEN]);
    data_key.copy_from_slice(&plaintext);
    Ok(data_key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_envelope_round_trip() {
        let data_key = generate_key();
        let recovery_key = generate_key();
        let account_id = "test-account-001";

        let envelope = wrap_key_for_recovery(&data_key, &recovery_key, account_id).unwrap();

        let recovered = unwrap_key_from_recovery(&envelope, &recovery_key, account_id).unwrap();

        assert_eq!(&recovered[..], &data_key[..]);
        assert_eq!(&envelope[..4], RECOVERY_MAGIC);
        assert_eq!(envelope[4], RECOVERY_VERSION);
        assert_eq!(
            envelope.len(),
            RECOVERY_HEADER_LEN + RECOVERY_DATA_KEY_LEN + 16
        );
    }

    #[test]
    fn recovery_rejects_wrong_key() {
        let data_key = generate_key();
        let recovery_key = generate_key();
        let wrong_recovery_key = generate_key();

        let envelope = wrap_key_for_recovery(&data_key, &recovery_key, "account-A").unwrap();

        assert_eq!(
            unwrap_key_from_recovery(&envelope, &wrong_recovery_key, "account-A"),
            Err(EncryptionError::AuthenticationFailed)
        );
    }

    #[test]
    fn recovery_rejects_different_account() {
        let data_key = generate_key();
        let recovery_key = generate_key();

        let envelope = wrap_key_for_recovery(&data_key, &recovery_key, "account-A").unwrap();

        assert_eq!(
            unwrap_key_from_recovery(&envelope, &recovery_key, "account-B"),
            Err(EncryptionError::AuthenticationFailed)
        );
    }

    #[test]
    fn recovery_rejects_tampered_envelope() {
        let data_key = generate_key();
        let recovery_key = generate_key();

        let mut envelope = wrap_key_for_recovery(&data_key, &recovery_key, "account-A").unwrap();

        let last = envelope.len() - 1;
        envelope[last] ^= 1;

        assert_eq!(
            unwrap_key_from_recovery(&envelope, &recovery_key, "account-A"),
            Err(EncryptionError::AuthenticationFailed)
        );
    }

    #[test]
    fn recovery_rejects_invalid_format_and_version() {
        let recovery_key = generate_key();

        assert_eq!(
            unwrap_key_from_recovery(b"bad", &recovery_key, "account-A"),
            Err(EncryptionError::InvalidEnvelope)
        );

        let data_key = generate_key();
        let mut envelope = wrap_key_for_recovery(&data_key, &recovery_key, "account-A").unwrap();
        envelope[4] = 99;

        assert_eq!(
            unwrap_key_from_recovery(&envelope, &recovery_key, "account-A"),
            Err(EncryptionError::UnsupportedVersion)
        );
    }

    #[test]
    fn recovery_rejects_invalid_data_key_length() {
        let recovery_key = generate_key();

        assert_eq!(
            wrap_key_for_recovery(&[1u8; 16], &recovery_key, "account-A"),
            Err(EncryptionError::InvalidDataKeyLength)
        );
    }

    #[test]
    fn encrypt_decrypt_round_trip() {
        let key = generate_key();
        let plaintext = b"private profile test data";
        let aad = b"profile:42:owner:7";

        let (nonce, ciphertext) = encrypt(&key, plaintext, aad).unwrap();
        let recovered = decrypt(&key, &nonce, &ciphertext, aad).unwrap();

        assert_eq!(recovered, plaintext);
        assert_ne!(ciphertext, plaintext);
    }

    #[test]
    fn tampered_ciphertext_is_rejected() {
        let key = generate_key();
        let (nonce, mut ciphertext) = encrypt(&key, b"secret", b"profile:1").unwrap();

        ciphertext[0] ^= 1;

        assert_eq!(
            decrypt(&key, &nonce, &ciphertext, b"profile:1"),
            Err(EncryptionError::AuthenticationFailed)
        );
    }

    #[test]
    fn wrong_key_is_rejected() {
        let key = generate_key();
        let wrong_key = generate_key();
        let (nonce, ciphertext) = encrypt(&key, b"secret", b"profile:1").unwrap();

        assert_eq!(
            decrypt(&wrong_key, &nonce, &ciphertext, b"profile:1"),
            Err(EncryptionError::AuthenticationFailed)
        );
    }

    #[test]
    fn changed_associated_data_is_rejected() {
        let key = generate_key();
        let (nonce, ciphertext) = encrypt(&key, b"secret", b"profile:1").unwrap();

        assert_eq!(
            decrypt(&key, &nonce, &ciphertext, b"profile:2"),
            Err(EncryptionError::AuthenticationFailed)
        );
    }

    #[test]
    fn invalid_key_and_nonce_lengths_are_rejected() {
        assert_eq!(
            encrypt(&[0u8; 16], b"secret", b"aad"),
            Err(EncryptionError::InvalidKeyLength)
        );

        assert_eq!(
            decrypt(&[0u8; KEY_LEN], &[0u8; 8], b"ciphertext", b"aad"),
            Err(EncryptionError::InvalidNonceLength)
        );
    }
}
