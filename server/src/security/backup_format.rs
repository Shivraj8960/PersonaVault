use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    ChaCha20Poly1305, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use rand_core::{OsRng, RngCore};
use zeroize::Zeroizing;

pub const BACKUP_FORMAT_VERSION: u8 = 1;
pub const BACKUP_CIPHER_ID_CHACHA20_POLY1305: u8 = 1;
pub const BACKUP_KDF_ID_ARGON2ID: u8 = 1;
pub const BACKUP_KDF_PROFILE_64M_3P: u8 = 1;
pub const BACKUP_KDF_MEMORY_KIB: u32 = 64 * 1024;
pub const BACKUP_KDF_TIME_COST: u32 = 3;
pub const BACKUP_KDF_PARALLELISM: u32 = 1;
pub const BACKUP_PASSPHRASE_MIN_CHARS: usize = 12;
pub const BACKUP_PASSPHRASE_MAX_BYTES: usize = 1024;

const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const KEY_LEN: usize = 32;
const TAG_LEN: usize = 16;
const MAGIC_LEN: usize = 8;
const HEADER_LEN: usize = MAGIC_LEN + 1 + 1 + 1 + 1 + SALT_LEN + NONCE_LEN + 8 + 2;
const AAD_DOMAIN: &[u8] = b"PERSONA-Vault:encrypted-backup\0";

pub const PORTABLE_BACKUP_MAGIC: &[u8; MAGIC_LEN] = b"PVBACKUP";
pub const ADMIN_DATABASE_BACKUP_MAGIC: &[u8; MAGIC_LEN] = b"PVDBACK1";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackupFormatError {
    InvalidPassphrase,
    InvalidFormat,
    UnsupportedFormat,
    PayloadTooLarge,
    AuthenticationFailed,
    EncryptionFailed,
}

pub fn validate_passphrase(passphrase: &str) -> Result<(), BackupFormatError> {
    if passphrase.len() > BACKUP_PASSPHRASE_MAX_BYTES
        || passphrase.chars().count() < BACKUP_PASSPHRASE_MIN_CHARS
    {
        return Err(BackupFormatError::InvalidPassphrase);
    }
    Ok(())
}

/// Encrypt one bounded payload. The complete fixed header is authenticated as
/// AAD, including identifiers, KDF profile, salt, nonce, length, and schema.
pub fn encrypt_container(
    magic: &[u8; MAGIC_LEN],
    payload_schema: u16,
    plaintext: &[u8],
    passphrase: &str,
    maximum_plaintext_bytes: usize,
) -> Result<Vec<u8>, BackupFormatError> {
    validate_passphrase(passphrase)?;
    if plaintext.len() > maximum_plaintext_bytes {
        return Err(BackupFormatError::PayloadTooLarge);
    }

    let mut salt = [0u8; SALT_LEN];
    let mut nonce = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut nonce);
    let key = derive_backup_key(passphrase, &salt)?;

    let ciphertext_len = plaintext
        .len()
        .checked_add(TAG_LEN)
        .ok_or(BackupFormatError::PayloadTooLarge)?;
    let ciphertext_len_u64 =
        u64::try_from(ciphertext_len).map_err(|_| BackupFormatError::PayloadTooLarge)?;

    let mut header = Vec::with_capacity(HEADER_LEN);
    header.extend_from_slice(magic);
    header.push(BACKUP_FORMAT_VERSION);
    header.push(BACKUP_CIPHER_ID_CHACHA20_POLY1305);
    header.push(BACKUP_KDF_ID_ARGON2ID);
    header.push(BACKUP_KDF_PROFILE_64M_3P);
    header.extend_from_slice(&salt);
    header.extend_from_slice(&nonce);
    header.extend_from_slice(&ciphertext_len_u64.to_be_bytes());
    header.extend_from_slice(&payload_schema.to_be_bytes());

    let aad = authenticated_header(&header);
    let cipher = ChaCha20Poly1305::new_from_slice(&key[..])
        .map_err(|_| BackupFormatError::EncryptionFailed)?;
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| BackupFormatError::EncryptionFailed)?;
    if ciphertext.len() != ciphertext_len {
        return Err(BackupFormatError::EncryptionFailed);
    }

    let mut output = Vec::with_capacity(HEADER_LEN + ciphertext.len());
    output.extend_from_slice(&header);
    output.extend_from_slice(&ciphertext);
    Ok(output)
}

/// Strictly parse and authenticate one whole-file container. No KDF work is
/// performed until fixed identifiers, exact lengths, and caller caps pass.
pub fn decrypt_container(
    file: &[u8],
    expected_magic: &[u8; MAGIC_LEN],
    expected_schema: u16,
    passphrase: &str,
    maximum_plaintext_bytes: usize,
) -> Result<Zeroizing<Vec<u8>>, BackupFormatError> {
    validate_passphrase(passphrase)?;
    let maximum_file_bytes = HEADER_LEN
        .checked_add(maximum_plaintext_bytes)
        .and_then(|size| size.checked_add(TAG_LEN))
        .ok_or(BackupFormatError::PayloadTooLarge)?;
    if file.len() > maximum_file_bytes {
        return Err(BackupFormatError::PayloadTooLarge);
    }
    if file.len() < HEADER_LEN + TAG_LEN {
        return Err(BackupFormatError::InvalidFormat);
    }
    if &file[..MAGIC_LEN] != expected_magic {
        return Err(BackupFormatError::InvalidFormat);
    }
    if file[MAGIC_LEN] != BACKUP_FORMAT_VERSION
        || file[MAGIC_LEN + 1] != BACKUP_CIPHER_ID_CHACHA20_POLY1305
        || file[MAGIC_LEN + 2] != BACKUP_KDF_ID_ARGON2ID
        || file[MAGIC_LEN + 3] != BACKUP_KDF_PROFILE_64M_3P
    {
        return Err(BackupFormatError::UnsupportedFormat);
    }

    let salt_start = MAGIC_LEN + 4;
    let salt_end = salt_start + SALT_LEN;
    let nonce_end = salt_end + NONCE_LEN;
    let declared_ciphertext_len = u64::from_be_bytes(
        file[nonce_end..nonce_end + 8]
            .try_into()
            .map_err(|_| BackupFormatError::InvalidFormat)?,
    );
    let declared_ciphertext_len =
        usize::try_from(declared_ciphertext_len).map_err(|_| BackupFormatError::PayloadTooLarge)?;
    let schema = u16::from_be_bytes(
        file[nonce_end + 8..HEADER_LEN]
            .try_into()
            .map_err(|_| BackupFormatError::InvalidFormat)?,
    );
    if schema != expected_schema {
        return Err(BackupFormatError::UnsupportedFormat);
    }
    if declared_ciphertext_len < TAG_LEN
        || declared_ciphertext_len > maximum_plaintext_bytes.saturating_add(TAG_LEN)
        || file.len() != HEADER_LEN.saturating_add(declared_ciphertext_len)
    {
        return Err(BackupFormatError::InvalidFormat);
    }

    let salt: &[u8; SALT_LEN] = file[salt_start..salt_end]
        .try_into()
        .map_err(|_| BackupFormatError::InvalidFormat)?;
    let nonce = &file[salt_end..nonce_end];
    let key = derive_backup_key(passphrase, salt)?;
    let aad = authenticated_header(&file[..HEADER_LEN]);
    let cipher = ChaCha20Poly1305::new_from_slice(&key[..])
        .map_err(|_| BackupFormatError::EncryptionFailed)?;
    let plaintext = cipher
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: &file[HEADER_LEN..],
                aad: &aad,
            },
        )
        .map_err(|_| BackupFormatError::AuthenticationFailed)?;
    if plaintext.len() > maximum_plaintext_bytes {
        return Err(BackupFormatError::PayloadTooLarge);
    }
    Ok(Zeroizing::new(plaintext))
}

fn derive_backup_key(
    passphrase: &str,
    salt: &[u8; SALT_LEN],
) -> Result<Zeroizing<[u8; KEY_LEN]>, BackupFormatError> {
    let parameters = Params::new(
        BACKUP_KDF_MEMORY_KIB,
        BACKUP_KDF_TIME_COST,
        BACKUP_KDF_PARALLELISM,
        Some(KEY_LEN),
    )
    .map_err(|_| BackupFormatError::UnsupportedFormat)?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, parameters);
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    argon2
        .hash_password_into(passphrase.as_bytes(), salt, &mut key[..])
        .map_err(|_| BackupFormatError::EncryptionFailed)?;
    Ok(key)
}

fn authenticated_header(header: &[u8]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(AAD_DOMAIN.len() + header.len());
    aad.extend_from_slice(AAD_DOMAIN);
    aad.extend_from_slice(header);
    aad
}

#[cfg(test)]
mod tests {
    use super::*;

    const PASS: &str = "synthetic portable backup passphrase";
    const PAYLOAD: &[u8] = b"synthetic backup payload; no personal information";

    #[test]
    fn container_round_trips_and_fresh_randomness_is_used() {
        let first = encrypt_container(PORTABLE_BACKUP_MAGIC, 1, PAYLOAD, PASS, 1024).unwrap();
        let second = encrypt_container(PORTABLE_BACKUP_MAGIC, 1, PAYLOAD, PASS, 1024).unwrap();
        assert_ne!(first, second);
        assert_ne!(&first[12..28], &second[12..28], "salt must be fresh");
        assert_ne!(&first[28..40], &second[28..40], "nonce must be fresh");
        assert_eq!(
            decrypt_container(&first, PORTABLE_BACKUP_MAGIC, 1, PASS, 1024).unwrap()[..],
            PAYLOAD[..]
        );
    }

    #[test]
    fn wrong_passphrase_and_modified_ciphertext_fail_authentication() {
        let mut file = encrypt_container(PORTABLE_BACKUP_MAGIC, 1, PAYLOAD, PASS, 1024).unwrap();
        assert_eq!(
            decrypt_container(
                &file,
                PORTABLE_BACKUP_MAGIC,
                1,
                "incorrect synthetic passphrase",
                1024
            ),
            Err(BackupFormatError::AuthenticationFailed)
        );
        let last = file.len() - 1;
        file[last] ^= 0x80;
        assert_eq!(
            decrypt_container(&file, PORTABLE_BACKUP_MAGIC, 1, PASS, 1024),
            Err(BackupFormatError::AuthenticationFailed)
        );
    }

    #[test]
    fn header_modification_truncation_and_trailing_bytes_fail_closed() {
        let file = encrypt_container(PORTABLE_BACKUP_MAGIC, 1, PAYLOAD, PASS, 1024).unwrap();
        let mut changed_salt = file.clone();
        changed_salt[20] ^= 0x01;
        assert_eq!(
            decrypt_container(&changed_salt, PORTABLE_BACKUP_MAGIC, 1, PASS, 1024),
            Err(BackupFormatError::AuthenticationFailed)
        );
        assert_eq!(
            decrypt_container(
                &file[..file.len() - 1],
                PORTABLE_BACKUP_MAGIC,
                1,
                PASS,
                1024
            ),
            Err(BackupFormatError::InvalidFormat)
        );
        let mut trailing = file.clone();
        trailing.push(0);
        assert_eq!(
            decrypt_container(&trailing, PORTABLE_BACKUP_MAGIC, 1, PASS, 1024),
            Err(BackupFormatError::InvalidFormat)
        );
    }

    #[test]
    fn unsupported_identifiers_and_kdf_parameters_are_rejected_before_kdf() {
        let file = encrypt_container(PORTABLE_BACKUP_MAGIC, 1, PAYLOAD, PASS, 1024).unwrap();
        let mut version = file.clone();
        version[8] = 2;
        assert_eq!(
            decrypt_container(&version, PORTABLE_BACKUP_MAGIC, 1, PASS, 1024),
            Err(BackupFormatError::UnsupportedFormat)
        );
        let mut profile = file.clone();
        profile[11] = 2;
        assert_eq!(
            decrypt_container(&profile, PORTABLE_BACKUP_MAGIC, 1, PASS, 1024),
            Err(BackupFormatError::UnsupportedFormat)
        );
        assert_eq!(
            decrypt_container(&file, ADMIN_DATABASE_BACKUP_MAGIC, 1, PASS, 1024),
            Err(BackupFormatError::InvalidFormat)
        );
    }

    #[test]
    fn strict_passphrase_and_size_limits_apply() {
        assert_eq!(
            encrypt_container(PORTABLE_BACKUP_MAGIC, 1, PAYLOAD, "too-short", 1024),
            Err(BackupFormatError::InvalidPassphrase)
        );
        assert_eq!(
            encrypt_container(PORTABLE_BACKUP_MAGIC, 1, &[0; 1025], PASS, 1024),
            Err(BackupFormatError::PayloadTooLarge)
        );
        let file = encrypt_container(PORTABLE_BACKUP_MAGIC, 1, PAYLOAD, PASS, 1024).unwrap();
        assert_eq!(
            decrypt_container(&file, PORTABLE_BACKUP_MAGIC, 1, PASS, 8),
            Err(BackupFormatError::PayloadTooLarge)
        );
    }
}
