use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

const KEY_LEN: usize = 32;
const MAX_SESSION_HASH_LEN: usize = 64;
const MAX_ACCOUNT_ID_BYTES: usize = 256;
const MAX_UNLOCK_LIFETIME: Duration = Duration::from_secs(30 * 24 * 60 * 60);
const MAX_UNLOCKED_SESSIONS: usize = 10_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultKeyError {
    InvalidSessionBinding,
    InvalidAccountId,
    InvalidKeyLength,
    InvalidLifetime,
    AlreadyUnlocked,
    CapacityReached,
    Locked,
    AccountMismatch,
    StoreUnavailable,
}

struct SessionKey {
    account_id: String,
    data_key: Zeroizing<[u8; KEY_LEN]>,
    absolute_expires_at: Instant,
    idle_timeout: Duration,
    last_used_at: Instant,
}

/// Process-local, zeroizing DEK store keyed by the digest of an authenticated
/// session token. This store intentionally does not persist keys.
#[derive(Default)]
pub struct VaultKeyStore {
    sessions: Mutex<HashMap<String, SessionKey>>,
}

impl VaultKeyStore {
    /// Retain a DEK for one session. `absolute_lifetime` must be the remaining
    /// lifetime of the authenticated session, not a fresh session TTL.
    pub fn unlock(
        &self,
        session_hash: &str,
        account_id: &str,
        data_key: &[u8],
        absolute_lifetime: Duration,
        idle_timeout: Duration,
    ) -> Result<(), VaultKeyError> {
        self.unlock_at(
            session_hash,
            account_id,
            data_key,
            absolute_lifetime,
            idle_timeout,
            Instant::now(),
        )
    }

    /// Return a zeroizing copy of the DEK and refresh its in-memory idle
    /// deadline. Callers must never serialize or persist the returned value.
    pub fn key_for_session(
        &self,
        session_hash: &str,
        account_id: &str,
    ) -> Result<Zeroizing<[u8; KEY_LEN]>, VaultKeyError> {
        self.key_for_session_at(session_hash, account_id, Instant::now())
    }

    /// Inspect lock state without extending the idle deadline.
    pub fn is_unlocked(&self, session_hash: &str, account_id: &str) -> Result<bool, VaultKeyError> {
        validate_session_hash(session_hash)?;
        validate_account_id(account_id)?;
        let now = Instant::now();
        let mut sessions = self
            .sessions
            .lock()
            .map_err(|_| VaultKeyError::StoreUnavailable)?;
        let Some(entry) = sessions.get(session_hash) else {
            return Ok(false);
        };
        if entry_is_expired(entry, now) {
            sessions.remove(session_hash);
            return Ok(false);
        }
        if entry.account_id != account_id {
            return Err(VaultKeyError::AccountMismatch);
        }
        Ok(true)
    }

    /// Lock one session and zeroize its stored key when the entry is dropped.
    pub fn lock_session(&self, session_hash: &str) -> Result<bool, VaultKeyError> {
        validate_session_hash(session_hash)?;
        let mut sessions = self
            .sessions
            .lock()
            .map_err(|_| VaultKeyError::StoreUnavailable)?;
        Ok(sessions.remove(session_hash).is_some())
    }

    /// Revoke all in-memory keys belonging to an account.
    pub fn lock_account(&self, account_id: &str) -> Result<usize, VaultKeyError> {
        validate_account_id(account_id)?;
        Ok(self.evict_account(account_id))
    }

    // Revocation must finish after durable commit. Even when readers are
    // failing closed on a poisoned mutex, we can still remove and drop keys.
    pub(crate) fn evict_account(&self, account_id: &str) -> usize {
        let mut sessions = self
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let before = sessions.len();
        sessions.retain(|_, entry| entry.account_id != account_id);
        before - sessions.len()
    }

    /// Remove idle or absolutely expired keys. Call this during authenticated
    /// request processing so expired buffers do not linger in memory.
    pub fn prune_expired(&self) -> Result<usize, VaultKeyError> {
        self.prune_expired_at(Instant::now())
    }

    pub fn len(&self) -> Result<usize, VaultKeyError> {
        self.sessions
            .lock()
            .map(|sessions| sessions.len())
            .map_err(|_| VaultKeyError::StoreUnavailable)
    }

    pub fn is_empty(&self) -> Result<bool, VaultKeyError> {
        self.len().map(|length| length == 0)
    }

    fn unlock_at(
        &self,
        session_hash: &str,
        account_id: &str,
        data_key: &[u8],
        absolute_lifetime: Duration,
        idle_timeout: Duration,
        now: Instant,
    ) -> Result<(), VaultKeyError> {
        validate_session_hash(session_hash)?;
        validate_account_id(account_id)?;
        if data_key.len() != KEY_LEN {
            return Err(VaultKeyError::InvalidKeyLength);
        }
        if absolute_lifetime.is_zero()
            || absolute_lifetime > MAX_UNLOCK_LIFETIME
            || idle_timeout.is_zero()
            || idle_timeout > absolute_lifetime
        {
            return Err(VaultKeyError::InvalidLifetime);
        }
        let absolute_expires_at = now
            .checked_add(absolute_lifetime)
            .ok_or(VaultKeyError::InvalidLifetime)?;
        let mut stored_key = Zeroizing::new([0u8; KEY_LEN]);
        stored_key.copy_from_slice(data_key);

        let mut sessions = self
            .sessions
            .lock()
            .map_err(|_| VaultKeyError::StoreUnavailable)?;
        sessions.retain(|_, entry| !entry_is_expired(entry, now));
        if sessions.contains_key(session_hash) {
            return Err(VaultKeyError::AlreadyUnlocked);
        }
        if sessions.len() >= MAX_UNLOCKED_SESSIONS {
            return Err(VaultKeyError::CapacityReached);
        }
        sessions.insert(
            session_hash.to_owned(),
            SessionKey {
                account_id: account_id.to_owned(),
                data_key: stored_key,
                absolute_expires_at,
                idle_timeout,
                last_used_at: now,
            },
        );
        Ok(())
    }

    fn key_for_session_at(
        &self,
        session_hash: &str,
        account_id: &str,
        now: Instant,
    ) -> Result<Zeroizing<[u8; KEY_LEN]>, VaultKeyError> {
        validate_session_hash(session_hash)?;
        validate_account_id(account_id)?;
        let mut sessions = self
            .sessions
            .lock()
            .map_err(|_| VaultKeyError::StoreUnavailable)?;
        let Some(entry) = sessions.get_mut(session_hash) else {
            return Err(VaultKeyError::Locked);
        };
        if entry_is_expired(entry, now) {
            sessions.remove(session_hash);
            return Err(VaultKeyError::Locked);
        }
        if entry.account_id != account_id {
            return Err(VaultKeyError::AccountMismatch);
        }
        entry.last_used_at = now;
        Ok(Zeroizing::new(*entry.data_key))
    }

    fn prune_expired_at(&self, now: Instant) -> Result<usize, VaultKeyError> {
        let mut sessions = self
            .sessions
            .lock()
            .map_err(|_| VaultKeyError::StoreUnavailable)?;
        let before = sessions.len();
        sessions.retain(|_, entry| !entry_is_expired(entry, now));
        Ok(before - sessions.len())
    }
}

fn validate_session_hash(session_hash: &str) -> Result<(), VaultKeyError> {
    if session_hash.len() != MAX_SESSION_HASH_LEN
        || !session_hash.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return Err(VaultKeyError::InvalidSessionBinding);
    }
    Ok(())
}

fn validate_account_id(account_id: &str) -> Result<(), VaultKeyError> {
    if account_id.is_empty() || account_id.len() > MAX_ACCOUNT_ID_BYTES {
        return Err(VaultKeyError::InvalidAccountId);
    }
    Ok(())
}

fn entry_is_expired(entry: &SessionKey, now: Instant) -> bool {
    now >= entry.absolute_expires_at
        || (now >= entry.last_used_at
            && now.duration_since(entry.last_used_at) >= entry.idle_timeout)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SESSION_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const SESSION_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const ACCOUNT_A: &str = "synthetic-account-A";
    const ACCOUNT_B: &str = "synthetic-account-B";

    #[test]
    fn keys_are_bound_to_one_account_and_session_and_can_be_locked() {
        let store = VaultKeyStore::default();
        let data_key = [0x42; KEY_LEN];
        store
            .unlock(
                SESSION_A,
                ACCOUNT_A,
                &data_key,
                Duration::from_secs(3600),
                Duration::from_secs(1800),
            )
            .unwrap();

        let recovered = store.key_for_session(SESSION_A, ACCOUNT_A).unwrap();
        assert_eq!(&recovered[..], &data_key);
        assert_eq!(
            store.key_for_session(SESSION_B, ACCOUNT_A),
            Err(VaultKeyError::Locked)
        );
        assert_eq!(
            store.key_for_session(SESSION_A, ACCOUNT_B),
            Err(VaultKeyError::AccountMismatch)
        );
        assert_eq!(
            store.unlock(
                SESSION_A,
                ACCOUNT_A,
                &[0x24; KEY_LEN],
                Duration::from_secs(3600),
                Duration::from_secs(1800)
            ),
            Err(VaultKeyError::AlreadyUnlocked)
        );

        assert!(store.lock_session(SESSION_A).unwrap());
        assert!(store.is_empty().unwrap());
    }

    #[test]
    fn idle_and_absolute_expiration_zeroize_entries() {
        let store = VaultKeyStore::default();
        let now = Instant::now();
        store
            .unlock_at(
                SESSION_A,
                ACCOUNT_A,
                &[0x42; KEY_LEN],
                Duration::from_secs(600),
                Duration::from_secs(599),
                now,
            )
            .unwrap();
        let idle_touch = now + Duration::from_secs(300);
        let _key = store
            .key_for_session_at(SESSION_A, ACCOUNT_A, idle_touch)
            .unwrap();
        assert_eq!(
            store
                .prune_expired_at(now + Duration::from_secs(601))
                .unwrap(),
            1
        );
        assert!(store.is_empty().unwrap());

        store
            .unlock_at(
                SESSION_A,
                ACCOUNT_A,
                &[0x24; KEY_LEN],
                Duration::from_secs(600),
                Duration::from_secs(60),
                now,
            )
            .unwrap();
        assert_eq!(
            store.key_for_session_at(SESSION_A, ACCOUNT_A, now + Duration::from_secs(60)),
            Err(VaultKeyError::Locked)
        );
        assert!(store.is_empty().unwrap());
    }

    #[test]
    fn keys_can_be_revoked_for_all_sessions_of_an_account() {
        let store = VaultKeyStore::default();
        for session in [SESSION_A, SESSION_B] {
            store
                .unlock(
                    session,
                    ACCOUNT_A,
                    &[0x42; KEY_LEN],
                    Duration::from_secs(3600),
                    Duration::from_secs(1800),
                )
                .unwrap();
        }
        store
            .unlock(
                "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
                ACCOUNT_B,
                &[0x24; KEY_LEN],
                Duration::from_secs(3600),
                Duration::from_secs(1800),
            )
            .unwrap();

        assert_eq!(store.lock_account(ACCOUNT_A).unwrap(), 2);
        assert_eq!(store.len().unwrap(), 1);
        assert_eq!(
            store.key_for_session(SESSION_B, ACCOUNT_A),
            Err(VaultKeyError::Locked)
        );
    }

    #[test]
    fn process_restart_starts_with_no_unlocked_keys() {
        let first_process = VaultKeyStore::default();
        first_process
            .unlock(
                SESSION_A,
                ACCOUNT_A,
                &[0x42; KEY_LEN],
                Duration::from_secs(3600),
                Duration::from_secs(1800),
            )
            .unwrap();

        let restarted_process = VaultKeyStore::default();
        assert!(
            restarted_process
                .key_for_session(SESSION_A, ACCOUNT_A)
                .is_err()
        );
        assert!(restarted_process.is_empty().unwrap());
    }

    #[test]
    fn invalid_inputs_and_lifetimes_are_rejected() {
        let store = VaultKeyStore::default();
        assert_eq!(
            store.unlock(
                "bad",
                ACCOUNT_A,
                &[0x42; KEY_LEN],
                Duration::from_secs(60),
                Duration::from_secs(30)
            ),
            Err(VaultKeyError::InvalidSessionBinding)
        );
        assert_eq!(
            store.unlock(
                SESSION_A,
                ACCOUNT_A,
                &[0x42; KEY_LEN],
                Duration::from_secs(60),
                Duration::from_secs(61)
            ),
            Err(VaultKeyError::InvalidLifetime)
        );
        assert_eq!(
            store.unlock(
                SESSION_A,
                ACCOUNT_A,
                &[0u8; 16],
                Duration::from_secs(60),
                Duration::from_secs(30)
            ),
            Err(VaultKeyError::InvalidKeyLength)
        );
    }
}
