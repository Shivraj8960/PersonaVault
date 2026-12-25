use crate::config::Config;
use crate::security::abuse::AbuseGuard;
use crate::security::{encryption, vault_keys::VaultKeyStore};
use sqlx::SqlitePool;
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};
use tokio::sync::{RwLock, Semaphore};
use zeroize::Zeroizing;

#[derive(Clone)]
pub struct AppState {
    pub(crate) db: SqlitePool,
    pub(crate) config: Config,
    pub(crate) abuse: AbuseGuard,
    pub(crate) kdf_slots: Arc<Semaphore>,
    pub(crate) profile_image_slots: Arc<Semaphore>,
    pub(crate) profile_search_slots: Arc<Semaphore>,
    pub(crate) profile_sharing_slots: Arc<Semaphore>,
    pub(crate) backup_kdf_slots: Arc<Semaphore>,
    pub(crate) backup_work_slots: Arc<Semaphore>,
    pub(crate) csrf_secret: Arc<Zeroizing<[u8; 32]>>,
    pub(crate) vault_keys: Arc<VaultKeyStore>,
    pub(crate) vault_lifecycle: Arc<RwLock<()>>,
    vault_epoch: Arc<AtomicU64>,
}

impl AppState {
    pub fn new(db: SqlitePool, config: Config) -> Self {
        Self {
            db,
            config,
            abuse: AbuseGuard::default(),
            // At the documented 19 MiB Argon2id setting, two concurrent jobs
            // bound password-hash memory use while keeping the UI responsive.
            kdf_slots: Arc::new(Semaphore::new(2)),
            profile_image_slots: Arc::new(Semaphore::new(2)),
            profile_search_slots: Arc::new(Semaphore::new(2)),
            profile_sharing_slots: Arc::new(Semaphore::new(2)),
            // Backup KDF profile 1 uses 64 MiB and three Argon2id passes.
            // One derivation at a time bounds memory independently of login KDFs.
            backup_kdf_slots: Arc::new(Semaphore::new(1)),
            backup_work_slots: Arc::new(Semaphore::new(1)),
            csrf_secret: Arc::new(Zeroizing::new(encryption::generate_key())),
            vault_keys: Arc::new(VaultKeyStore::default()),
            vault_lifecycle: Arc::new(RwLock::new(())),
            vault_epoch: Arc::new(AtomicU64::new(0)),
        }
    }

    pub(crate) fn vault_epoch(&self) -> u64 {
        self.vault_epoch.load(Ordering::Acquire)
    }

    pub(crate) fn bump_vault_epoch(&self) {
        self.vault_epoch.fetch_add(1, Ordering::AcqRel);
    }

    pub(crate) fn prune_expired_vault_keys(
        &self,
    ) -> Result<usize, crate::security::vault_keys::VaultKeyError> {
        let removed = self.vault_keys.prune_expired()?;
        if removed > 0 {
            self.bump_vault_epoch();
        }
        Ok(removed)
    }

    pub fn start_vault_key_reaper(&self) {
        let store = Arc::downgrade(&self.vault_keys);
        let epoch = Arc::downgrade(&self.vault_epoch);
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(30));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                interval.tick().await;
                let Some(store) = store.upgrade() else {
                    break;
                };
                match store.prune_expired() {
                    Ok(removed) if removed > 0 => {
                        if let Some(epoch) = epoch.upgrade() {
                            epoch.fetch_add(1, Ordering::AcqRel);
                        }
                    }
                    Ok(_) => {}
                    Err(_) => tracing::error!("Expired vault-key cleanup failed"),
                }
            }
        });
    }
}
