use argon2::{
    Algorithm, Argon2, Params, Version,
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString, rand_core::OsRng},
};

/// Current Argon2id profile: 19 MiB, two passes, one lane, 32-byte output,
/// random 128-bit salt, and Argon2 version 1.3 (19).
pub const ARGON2ID_MEMORY_KIB: u32 = 19 * 1024;
pub const ARGON2ID_TIME_COST: u32 = 2;
pub const ARGON2ID_PARALLELISM: u32 = 1;
const ARGON2ID_OUTPUT_BYTES: usize = 32;
const MAX_STORED_MEMORY_KIB: u32 = 64 * 1024;
const MAX_STORED_TIME_COST: u32 = 4;
const MAX_STORED_PARALLELISM: u32 = 4;
const MAX_STORED_HASH_BYTES: usize = 512;

/// A fixed, synthetic Argon2id hash used only to equalize unknown-user login work.
pub const DUMMY_PASSWORD_HASH: &str = "$argon2id$v=19$m=19456,t=2,p=1$mOYnQV/7FOXKlraadgiuyQ$c6YQxJTSHFz6G5xVTaZR4N9y9ulH+T+lQHMtDEovHAs";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PasswordVerification {
    Invalid,
    MalformedHash,
    Valid { needs_rehash: bool },
}

#[derive(Debug, PartialEq, Eq)]
pub enum LoginVerification {
    Invalid,
    MalformedHash,
    Valid { replacement_hash: Option<String> },
}

fn current_argon2() -> Result<Argon2<'static>, argon2::password_hash::Error> {
    let params = Params::new(
        ARGON2ID_MEMORY_KIB,
        ARGON2ID_TIME_COST,
        ARGON2ID_PARALLELISM,
        Some(ARGON2ID_OUTPUT_BYTES),
    )?;
    Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
}

pub fn hash_password(password: &str) -> Result<String, argon2::password_hash::Error> {
    if password.len() > 1024 {
        return Err(argon2::password_hash::Error::Password);
    }

    let salt = SaltString::generate(&mut OsRng);
    let hash = current_argon2()?.hash_password(password.as_bytes(), &salt)?;
    Ok(hash.to_string())
}

pub fn verify_password(password: &str, stored_hash: &str) -> PasswordVerification {
    if password.len() > 1024 || stored_hash.len() > MAX_STORED_HASH_BYTES {
        return PasswordVerification::Invalid;
    }

    let Ok(parsed_hash) = PasswordHash::new(stored_hash) else {
        return PasswordVerification::MalformedHash;
    };
    let Some((params, needs_rehash)) = acceptable_stored_hash(&parsed_hash) else {
        return PasswordVerification::MalformedHash;
    };
    let Ok(argon2) = current_argon2() else {
        return PasswordVerification::MalformedHash;
    };

    if argon2
        .verify_password(password.as_bytes(), &parsed_hash)
        .is_ok()
    {
        // The accepted PHC parameters above bound this work to 64 MiB and four
        // passes, even if a stored hash has been corrupted or tampered with.
        let _ = params;
        PasswordVerification::Valid { needs_rehash }
    } else {
        if needs_rehash && let Ok(dummy_hash) = PasswordHash::new(DUMMY_PASSWORD_HASH) {
            // Old, cheaper hashes otherwise make failed logins noticeably faster
            // than both current hashes and unknown-user dummy verification.
            let _ = argon2.verify_password(password.as_bytes(), &dummy_hash);
        }
        PasswordVerification::Invalid
    }
}

pub fn verify_for_login(
    password: &str,
    stored_hash: &str,
) -> Result<LoginVerification, argon2::password_hash::Error> {
    match verify_password(password, stored_hash) {
        PasswordVerification::Invalid => Ok(LoginVerification::Invalid),
        PasswordVerification::MalformedHash => Ok(LoginVerification::MalformedHash),
        PasswordVerification::Valid {
            needs_rehash: false,
        } => Ok(LoginVerification::Valid {
            replacement_hash: None,
        }),
        PasswordVerification::Valid { needs_rehash: true } => {
            let replacement_hash = hash_password(password)?;
            Ok(LoginVerification::Valid {
                replacement_hash: Some(replacement_hash),
            })
        }
    }
}

fn acceptable_stored_hash(hash: &PasswordHash<'_>) -> Option<(Params, bool)> {
    if hash.algorithm.as_str() != "argon2id" {
        return None;
    }

    let version = hash.version.unwrap_or(0x13);
    if version != 0x10 && version != 0x13 {
        return None;
    }

    let params = Params::try_from(hash).ok()?;
    let output_len = params.output_len().unwrap_or(Params::DEFAULT_OUTPUT_LEN);
    if params.m_cost() > MAX_STORED_MEMORY_KIB
        || params.t_cost() > MAX_STORED_TIME_COST
        || params.p_cost() > MAX_STORED_PARALLELISM
        || !(16..=64).contains(&output_len)
        || !params.keyid().is_empty()
        || !params.data().is_empty()
    {
        return None;
    }

    let needs_rehash = version != 0x13
        || params.m_cost() != ARGON2ID_MEMORY_KIB
        || params.t_cost() != ARGON2ID_TIME_COST
        || params.p_cost() != ARGON2ID_PARALLELISM
        || output_len != ARGON2ID_OUTPUT_BYTES;

    Some((params, needs_rehash))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{hint::black_box, time::Instant};
    use zeroize::Zeroizing;

    #[test]
    fn password_hashing_and_verification_work() {
        let password = Zeroizing::new("Example-Strong-Password-123!".to_owned());
        let hash = hash_password(&password).expect("hashing should succeed");

        assert_ne!(hash, password.as_str());
        assert!(matches!(
            verify_password(&password, &hash),
            PasswordVerification::Valid {
                needs_rehash: false
            }
        ));
        assert_eq!(
            verify_password("Incorrect-Password", &hash),
            PasswordVerification::Invalid
        );
    }

    #[test]
    fn each_hash_uses_a_new_cryptographic_salt() {
        let password = "synthetic-long-password-for-salt-test";
        let first = hash_password(password).unwrap();
        let second = hash_password(password).unwrap();

        assert_ne!(first, second);
        assert!(matches!(
            verify_password(password, &first),
            PasswordVerification::Valid { .. }
        ));
        assert!(matches!(
            verify_password(password, &second),
            PasswordVerification::Valid { .. }
        ));
    }

    #[test]
    fn malformed_and_resource_exhausting_hashes_are_safely_rejected() {
        assert_eq!(
            verify_password("synthetic-password", "not-a-phc-hash"),
            PasswordVerification::MalformedHash
        );
        let excessive = "$argon2id$v=19$m=4294967295,t=4294967295,p=1$c29tZXNhbHQ$YWJj";
        assert_eq!(
            verify_password("synthetic-password", excessive),
            PasswordVerification::MalformedHash
        );
    }

    #[test]
    fn fixed_dummy_hash_is_a_valid_current_argon2id_phc_hash() {
        assert_eq!(
            verify_password("not-the-synthetic-dummy-password", DUMMY_PASSWORD_HASH),
            PasswordVerification::Invalid
        );
    }

    #[test]
    fn outdated_argon2id_hashes_are_rehashed_after_successful_verification() {
        let old_params = Params::new(8 * 1024, 1, 1, Some(32)).unwrap();
        let old_hasher = Argon2::new(Algorithm::Argon2id, Version::V0x13, old_params);
        let salt = SaltString::generate(&mut OsRng);
        let old_hash = old_hasher
            .hash_password(b"synthetic legacy passphrase", &salt)
            .unwrap()
            .to_string();

        let verification = verify_for_login("synthetic legacy passphrase", &old_hash).unwrap();
        let LoginVerification::Valid {
            replacement_hash: Some(replacement_hash),
        } = verification
        else {
            panic!("valid legacy credentials should produce a replacement hash");
        };
        assert_ne!(replacement_hash, old_hash);
        assert!(matches!(
            verify_password("synthetic legacy passphrase", &replacement_hash),
            PasswordVerification::Valid {
                needs_rehash: false
            }
        ));
        assert_eq!(
            verify_for_login("wrong synthetic passphrase", &old_hash).unwrap(),
            LoginVerification::Invalid
        );
    }

    #[test]
    #[ignore = "manual synthetic Argon2id timing benchmark"]
    fn benchmark_current_argon2id_parameters() {
        let mut samples = Vec::new();
        for _ in 0..5 {
            let started = Instant::now();
            black_box(hash_password(black_box(
                "synthetic benchmark password; never use as a credential",
            )))
            .expect("benchmark hashing should succeed");
            samples.push(started.elapsed().as_millis());
        }
        samples.sort_unstable();
        eprintln!(
            "Synthetic Argon2id profile: m={} KiB, t={}, p={}; 5-run median={} ms",
            ARGON2ID_MEMORY_KIB,
            ARGON2ID_TIME_COST,
            ARGON2ID_PARALLELISM,
            samples[samples.len() / 2]
        );
    }
}
