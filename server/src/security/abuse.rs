use std::{
    collections::HashMap,
    sync::{Arc, Mutex, PoisonError},
    time::{Duration, Instant},
};

const LOGIN_IP_LIMIT: u32 = 30;
const LOGIN_USERNAME_LIMIT: u32 = 10;
const LOGIN_WINDOW: Duration = Duration::from_secs(60);
const REGISTRATION_IP_LIMIT: u32 = 5;
const REGISTRATION_WINDOW: Duration = Duration::from_secs(60 * 60);
const VAULT_UNLOCK_IP_LIMIT: u32 = 30;
const VAULT_UNLOCK_ACCOUNT_LIMIT: u32 = 10;
const VAULT_UNLOCK_WINDOW: Duration = Duration::from_secs(60);
const SHARE_WINDOW: Duration = Duration::from_secs(60 * 60);
const MAX_BUCKETS: usize = 20_000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientAddress(pub(crate) String);

#[derive(Clone, Default)]
pub struct AbuseGuard {
    inner: Arc<Mutex<LimiterState>>,
}

#[derive(Default)]
struct LimiterState {
    buckets: HashMap<String, Bucket>,
    operations: u64,
}

struct Bucket {
    count: u32,
    reset_at: Instant,
}

impl AbuseGuard {
    pub fn allow_recovery(&self, client: &ClientAddress, username: &str, operation: &str) -> bool {
        let window = Duration::from_secs(60);
        self.check_at(
            &[
                (format!("recovery:ip:{}", client.0), 20, window),
                (format!("recovery:{operation}:{username}"), 6, window),
                ("recovery:global".to_owned(), 80, window),
            ],
            Instant::now(),
            false,
        )
    }

    pub fn allow_login(&self, client: &ClientAddress, username: &str) -> bool {
        self.check(&[
            (
                format!("login:ip:{}", client.0),
                LOGIN_IP_LIMIT,
                LOGIN_WINDOW,
            ),
            (
                format!("login:user:{username}"),
                LOGIN_USERNAME_LIMIT,
                LOGIN_WINDOW,
            ),
        ])
    }

    pub fn allow_registration(&self, client: &ClientAddress) -> bool {
        self.check(&[(
            format!("register:ip:{}", client.0),
            REGISTRATION_IP_LIMIT,
            REGISTRATION_WINDOW,
        )])
    }

    pub fn allow_vault_unlock(&self, client: &ClientAddress, account_id: &str) -> bool {
        self.check(&[
            (
                format!("vault:ip:{}", client.0),
                VAULT_UNLOCK_IP_LIMIT,
                VAULT_UNLOCK_WINDOW,
            ),
            (
                format!("vault:account:{account_id}"),
                VAULT_UNLOCK_ACCOUNT_LIMIT,
                VAULT_UNLOCK_WINDOW,
            ),
        ])
    }

    pub fn allow_share_recipient_resolution(
        &self,
        client: &ClientAddress,
        account_id: &str,
    ) -> bool {
        self.check(&[
            (format!("share-resolve:ip:{}", client.0), 60, SHARE_WINDOW),
            (
                format!("share-resolve:account:{account_id}"),
                30,
                SHARE_WINDOW,
            ),
        ])
    }

    pub fn allow_share_invitation(&self, client: &ClientAddress, account_id: &str) -> bool {
        self.check(&[
            (format!("share-invite:ip:{}", client.0), 30, SHARE_WINDOW),
            (
                format!("share-invite:account:{account_id}"),
                20,
                SHARE_WINDOW,
            ),
        ])
    }

    pub fn allow_backup_export(&self, client: &ClientAddress, account_id: &str) -> bool {
        self.check(&[
            (format!("backup-export:ip:{}", client.0), 15, SHARE_WINDOW),
            (
                format!("backup-export:account:{account_id}"),
                5,
                SHARE_WINDOW,
            ),
        ])
    }

    pub fn allow_backup_import(&self, client: &ClientAddress, account_id: &str) -> bool {
        self.check(&[
            (format!("backup-import:ip:{}", client.0), 30, SHARE_WINDOW),
            (
                format!("backup-import:account:{account_id}"),
                10,
                SHARE_WINDOW,
            ),
        ])
    }

    pub fn vault_unlock_succeeded(&self, account_id: &str) {
        let mut state = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        state.buckets.remove(&format!("vault:account:{account_id}"));
    }

    pub fn login_succeeded(&self, username: &str) {
        let mut state = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        state.buckets.remove(&format!("login:user:{username}"));
    }

    fn check(&self, keys: &[(String, u32, Duration)]) -> bool {
        self.check_at(keys, Instant::now(), true)
    }

    fn check_at(
        &self,
        keys: &[(String, u32, Duration)],
        now: Instant,
        charge_denied: bool,
    ) -> bool {
        let mut state = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        state.operations = state.operations.wrapping_add(1);

        if state.operations.is_multiple_of(256) || state.buckets.len() >= MAX_BUCKETS - keys.len() {
            state.buckets.retain(|_, bucket| bucket.reset_at > now);
        }

        // A single throttled recovery peer must not exhaust the global budget.
        let denied = keys.iter().any(|(key, limit, _)| {
            state
                .buckets
                .get(key)
                .is_some_and(|bucket| bucket.reset_at > now && bucket.count >= *limit)
        });
        if denied && !charge_denied {
            return false;
        }
        let missing = keys
            .iter()
            .filter(|(key, _, _)| !state.buckets.contains_key(key))
            .count();
        if state.buckets.len().saturating_add(missing) > MAX_BUCKETS {
            return false;
        }

        for (key, _limit, window) in keys {
            let bucket = state.buckets.entry(key.clone()).or_insert_with(|| Bucket {
                count: 0,
                reset_at: now + *window,
            });
            if bucket.reset_at <= now {
                bucket.count = 0;
                bucket.reset_at = now + *window;
            }
            bucket.count = bucket.count.saturating_add(1);
        }
        !denied
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn login_limit_tracks_client_and_canonical_username_buckets() {
        let guard = AbuseGuard::default();
        let client = ClientAddress("192.0.2.10".to_owned());

        for attempt in 0..LOGIN_USERNAME_LIMIT {
            assert!(
                guard.allow_login(&client, "synthetic-user"),
                "attempt {attempt}"
            );
        }
        assert!(!guard.allow_login(&client, "synthetic-user"));
        assert!(guard.allow_login(&client, "another-user"));
        guard.login_succeeded("synthetic-user");
        assert!(guard.allow_login(&client, "synthetic-user"));
    }

    #[test]
    fn registration_limit_is_scoped_to_the_client_address() {
        let guard = AbuseGuard::default();
        let first_client = ClientAddress("192.0.2.20".to_owned());
        let second_client = ClientAddress("192.0.2.21".to_owned());

        for _ in 0..REGISTRATION_IP_LIMIT {
            assert!(guard.allow_registration(&first_client));
        }
        assert!(!guard.allow_registration(&first_client));
        assert!(guard.allow_registration(&second_client));
    }

    #[test]
    fn vault_unlock_throttling_is_bounded_by_peer_and_account() {
        let guard = AbuseGuard::default();
        let client = ClientAddress("192.0.2.30".to_owned());

        for _ in 0..VAULT_UNLOCK_ACCOUNT_LIMIT {
            assert!(guard.allow_vault_unlock(&client, "synthetic-account"));
        }
        assert!(!guard.allow_vault_unlock(&client, "synthetic-account"));
        assert!(guard.allow_vault_unlock(&client, "another-synthetic-account"));
    }

    #[test]
    fn sharing_resolution_and_invitation_limits_are_bounded_and_recover() {
        let guard = AbuseGuard::default();
        let client = ClientAddress("192.0.2.88".to_owned());
        for _ in 0..30 {
            assert!(guard.allow_share_recipient_resolution(&client, "synthetic-owner"));
        }
        assert!(!guard.allow_share_recipient_resolution(&client, "synthetic-owner"));
        assert!(guard.allow_share_recipient_resolution(&client, "another-owner"));

        for _ in 0..20 {
            assert!(guard.allow_share_invitation(&client, "synthetic-owner"));
        }
        assert!(!guard.allow_share_invitation(&client, "synthetic-owner"));
        assert!(guard.allow_share_invitation(&client, "another-owner"));
    }

    #[test]
    fn backup_export_and_import_limits_are_independent_and_bounded() {
        let guard = AbuseGuard::default();
        let client = ClientAddress("192.0.2.52".to_owned());
        for _ in 0..5 {
            assert!(guard.allow_backup_export(&client, "synthetic-backup-owner"));
        }
        assert!(!guard.allow_backup_export(&client, "synthetic-backup-owner"));
        assert!(guard.allow_backup_export(&client, "another-synthetic-owner"));

        for _ in 0..10 {
            assert!(guard.allow_backup_import(&client, "synthetic-backup-owner"));
        }
        assert!(!guard.allow_backup_import(&client, "synthetic-backup-owner"));
        assert!(guard.allow_backup_import(&client, "another-synthetic-owner"));
    }

    #[test]
    fn recovery_windows_expire_without_extending_denials() {
        let guard = AbuseGuard::default();
        let now = Instant::now();
        let keys = [("test:account".to_owned(), 1, Duration::from_secs(60))];
        assert!(guard.check_at(&keys, now, false));
        assert!(!guard.check_at(&keys, now + Duration::from_secs(59), false));
        assert!(guard.check_at(&keys, now + Duration::from_secs(60), false));
    }

    #[test]
    fn recovery_limits_peer_and_global_work_across_names() {
        let guard = AbuseGuard::default();
        for peer in 0..4 {
            let client = ClientAddress(format!("192.0.2.{peer}"));
            for i in 0..20 {
                assert!(guard.allow_recovery(&client, &format!("fixture-{peer}-{i}"), "reset"));
            }
            assert!(!guard.allow_recovery(&client, "extra-name", "reset"));
        }
        assert!(!guard.allow_recovery(&ClientAddress("192.0.2.42".into()), "fresh-name", "rotate"));
    }
}
