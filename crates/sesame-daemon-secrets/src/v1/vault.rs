//! Vault state: which vaults are unlocked, which are open, which profiles
//! may read them, and the native work that prepares them.
//!
//! Each profile's vault is unlocked and locked on its own; there is no
//! state in which "the daemon" is locked.

use sesame_crypto::v1::{KeyContext, SecureBytes};
use sesame_layout::v1::{Layout, VaultFile};
use sesame_secrets::v1::{JitDelivery, SecretsStore, SqlCipherStore};
use sesame_types::v1::{AuthFactorId, Error, HkdfAlgorithm, Result, TrustProfileName};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use super::unlock::Admission;

mod blocking;
#[cfg(test)]
mod crud_tests;
mod teardown;
#[cfg(test)]
mod tests;

pub(crate) use blocking::BlockingTasks;

/// How long a partial multi-factor unlock waits for its remaining factors.
pub(crate) const PARTIAL_UNLOCK_TIMEOUT: Duration = Duration::from_mins(2);

/// How often expired partial unlocks are swept.
pub(crate) const PARTIAL_UNLOCK_SWEEP_INTERVAL: Duration = Duration::from_secs(30);

/// A vault's master key and the derivation (its metadata's `hkdf`) every
/// key of the vault is derived with.
pub(crate) struct MasterKey {
    pub(crate) key: SecureBytes,
    pub(crate) hkdf: HkdfAlgorithm,
}

impl MasterKey {
    /// The vault's `SQLCipher` page key for `profile`.
    ///
    /// # Errors
    ///
    /// `Error::SecureMemory` when protected memory has no room for it.
    fn vault_key(&self, profile: &TrustProfileName) -> Result<SecureBytes> {
        sesame_crypto::v1::derive_key(self.hkdf, &KeyContext::Vault(profile), self.key.as_bytes())
    }
}

/// `profile`'s existing vault database opened under `master`, on the
/// blocking pool, in `workers`' ownership: `None` when there is no
/// database yet (the first preparation after unlock creates it under the
/// same key). Nothing is created and no schema is written, so a key that
/// does not open the vault leaves its file as it was.
///
/// # Errors
///
/// The layout errors; the database's presence not determined (a looping
/// link, a directory that cannot be read); the store's refusal of the key
/// or the file; the failures `workers` retains.
pub(crate) async fn verify(
    workers: &mut BlockingTasks,
    layout: &Layout,
    profile: &TrustProfileName,
    master: &MasterKey,
) -> Result<Option<SqlCipherStore>> {
    let database = layout.vault_file(profile, VaultFile::Database)?;
    let vault_key = master.vault_key(profile)?;
    let hkdf = master.hkdf;
    workers
        .run(move || {
            let exists = database.try_exists().map_err(|source| {
                Error::Secrets(format!(
                    "the presence of the vault database {} is not determined: {source}",
                    database.display()
                ))
            })?;
            if !exists {
                return Ok(None);
            }
            SqlCipherStore::open_existing(&database, &vault_key, hkdf).map(Some)
        })
        .await
}

/// Partial unlock state for a profile awaiting additional factors.
pub(crate) struct PartialUnlock {
    /// The enrollment that admitted the first factor, with the vault
    /// directory it was read from held open: every later factor and the
    /// unlock itself are published under it and under no other.
    pub(crate) custody: Arc<Admission>,
    /// What each factor received so far contributed. Any and policy
    /// modes: each unwraps to the same master key. All mode: each is a
    /// piece, combined when every one is present.
    pub(crate) received_factors: HashMap<AuthFactorId, SecureBytes>,
    /// Which factors are still needed.
    pub(crate) remaining_required: HashSet<AuthFactorId>,
    /// How many additional factors are still needed (beyond required).
    pub(crate) remaining_additional: u32,
    /// The instant after which the partial state is discarded.
    pub(crate) deadline: tokio::time::Instant,
}

impl PartialUnlock {
    /// Whether the unlock policy is satisfied.
    pub(crate) fn is_complete(&self) -> bool {
        self.remaining_required.is_empty() && self.remaining_additional == 0
    }

    /// Whether the deadline has passed at `now`.
    pub(crate) fn is_expired(&self, now: tokio::time::Instant) -> bool {
        now >= self.deadline
    }
}

/// Runtime state for the secrets daemon.
pub(crate) struct VaultState {
    /// The native work that opens and verifies vaults. A request dropped
    /// while its work runs leaves the work here, joined before the next
    /// and before the daemon ends.
    pub(crate) preparation: BlockingTasks,
    /// Per-profile master keys, installed when a vault's auth policy is
    /// satisfied by submitted factors (`unlock::factor`). Protected memory,
    /// zeroized on drop.
    pub(crate) master_keys: HashMap<TrustProfileName, MasterKey>,
    /// Each open vault's JIT cache over its `SqlCipherStore`. An open
    /// vault grants nothing: see `active_profiles`.
    pub(crate) vaults: HashMap<TrustProfileName, JitDelivery<SqlCipherStore>>,
    /// Profiles authorized for secret access: the security boundary.
    /// `vault_for` refuses a profile not in this set.
    pub(crate) active_profiles: HashSet<TrustProfileName>,
    /// In-progress multi-factor unlocks. At most one per profile.
    pub(crate) partial_unlocks: HashMap<TrustProfileName, PartialUnlock>,
    /// How long a resolved secret stays in a vault's cache.
    pub(crate) ttl: Duration,
    /// Where vault databases, salts, and metadata are.
    pub(crate) layout: Layout,
}

impl VaultState {
    /// Every vault locked, under `layout`, caching secrets for `ttl`.
    pub(crate) fn new(layout: Layout, ttl: Duration) -> Self {
        Self {
            preparation: BlockingTasks::default(),
            master_keys: HashMap::new(),
            vaults: HashMap::new(),
            active_profiles: HashSet::new(),
            partial_unlocks: HashMap::new(),
            ttl,
            layout,
        }
    }

    /// Every profile this daemon holds anything of: a key, an open vault,
    /// a partial unlock, or an authorization.
    pub(crate) fn held(&self) -> BTreeSet<TrustProfileName> {
        self.master_keys
            .keys()
            .chain(self.vaults.keys())
            .chain(self.partial_unlocks.keys())
            .chain(self.active_profiles.iter())
            .cloned()
            .collect()
    }

    /// Each vault and whether it is locked: every profile with a vault
    /// file on disk and every profile [`held`](Self::held). The inventory
    /// comes from the vault directory and this state, never from the
    /// configuration's profiles.
    ///
    /// # Errors
    ///
    /// The layout errors; the vault directory not listed (its absence is
    /// no vault, not an error); an entry with a vault file's extension
    /// that is not a file or not named for a profile.
    pub(crate) fn inventory(&self) -> Result<BTreeMap<TrustProfileName, bool>> {
        let dir = self.layout.vaults_dir()?;
        let mut names = self.held();
        let entries = match std::fs::read_dir(&dir) {
            Ok(entries) => Some(entries),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => {
                return Err(Error::Secrets(format!(
                    "the vault directory {} is not listed: {error}",
                    dir.display()
                )));
            }
        };
        for entry in entries.into_iter().flatten() {
            let path = entry?.path();
            if !VaultFile::ALL
                .iter()
                .any(|kind| path.extension().is_some_and(|ext| ext == kind.extension()))
            {
                continue;
            }
            let name = path
                .file_stem()
                .and_then(|name| name.to_str())
                .ok_or_else(|| {
                    Error::Secrets(format!(
                        "the vault entry {} is not named for a profile",
                        path.display()
                    ))
                })?;
            let profile = TrustProfileName::try_from(name)?;
            if !std::fs::metadata(&path)?.is_file() {
                return Err(Error::Secrets(format!(
                    "the vault entry {} is not a file",
                    path.display()
                )));
            }
            names.insert(profile);
        }
        Ok(names
            .into_iter()
            .map(|profile| {
                let locked = !self.master_keys.contains_key(&profile);
                (profile, locked)
            })
            .collect())
    }

    /// `profile`'s open vault.
    ///
    /// # Errors
    ///
    /// The profile is not authorized (`active_profiles`), and the
    /// [`prepare_vault`](Self::prepare_vault) errors.
    pub(crate) async fn vault_for(
        &mut self,
        profile: &TrustProfileName,
    ) -> Result<&JitDelivery<SqlCipherStore>> {
        if !self.active_profiles.contains(profile) {
            return Err(Error::Secrets(format!(
                "profile '{profile}' is not active: its secrets are not read or written until \
                 it is activated (sesame profile activate {profile})"
            )));
        }
        self.prepare_vault(profile).await?;
        self.vaults.get(profile).ok_or_else(|| {
            Error::Secrets(format!(
                "profile '{profile}' has no open vault after its preparation"
            ))
        })
    }

    /// Open `profile`'s vault if it is not open, granting nothing: a
    /// transition publishes the authorization only after this fallible
    /// work has completed.
    ///
    /// Work a dropped request left running is joined first, and an open
    /// vault is synchronized with the statements it still runs, so a
    /// failure with no caller left to receive it is this call's.
    ///
    /// # Errors
    ///
    /// The failures the workers and the open vault retain; the vault not
    /// unlocked; the layout errors; the vault directory not created; the
    /// store's refusal of the key or the file.
    pub(crate) async fn prepare_vault(&mut self, profile: &TrustProfileName) -> Result<()> {
        self.preparation.drain().await?;
        if let Some(vault) = self.vaults.get(profile) {
            vault.store().synchronize().await?;
        }
        let master = self.master_keys.get(profile).ok_or_else(|| {
            Error::Secrets(format!(
                "profile '{profile}' is not unlocked; run: sesame unlock --profile {profile}"
            ))
        })?;
        if self.vaults.contains_key(profile) {
            return Ok(());
        }
        let database = self.layout.vault_file(profile, VaultFile::Database)?;
        let directory = self.layout.vaults_dir()?;
        let vault_key = master.vault_key(profile)?;
        let hkdf = master.hkdf;
        let opened = database.clone();
        let store = self
            .preparation
            .run(move || {
                sesame_layout::v1::file::create_private_dir(&directory).map_err(|error| {
                    Error::Secrets(format!(
                        "the vault directory {} is not created: {error}",
                        directory.display()
                    ))
                })?;
                SqlCipherStore::open(&opened, &vault_key, hkdf)
            })
            .await?;
        self.vaults
            .insert(profile.clone(), JitDelivery::new(store, self.ttl));
        tracing::info!(%profile, path = %database.display(), "vault opened");
        Ok(())
    }

    /// Authorize `profile` for secret access.
    pub(crate) fn activate_profile(&mut self, profile: &TrustProfileName) {
        self.active_profiles.insert(profile.clone());
        tracing::info!(%profile, "profile authorized for secret access");
    }

    /// Deactivate `profile`: revoke its authorization, then join the
    /// native work and close its vault. The revocation is first and holds
    /// whatever follows; deactivating an inactive profile is not an error.
    ///
    /// # Errors
    ///
    /// The failures the workers and the vault retain. The profile is
    /// inactive and its vault closed all the same.
    pub(crate) async fn deactivate_profile(&mut self, profile: &TrustProfileName) -> Result<()> {
        self.active_profiles.remove(profile);
        let workers = self.preparation.drain().await;
        let native = self.close_vault(profile).await;
        teardown::combine(workers, native)
    }

    /// Lock `profiles`: revoke every authorization and discard every
    /// partial unlock first, then join the native work, close each vault,
    /// and drop each master key. The keys stay in this state, unusable,
    /// until the vaults that derive from them are closed.
    ///
    /// # Errors
    ///
    /// The failures the workers and the vaults retain. Every profile named
    /// is locked all the same.
    pub(crate) async fn lock(&mut self, profiles: &BTreeSet<TrustProfileName>) -> Result<()> {
        for profile in profiles {
            self.active_profiles.remove(profile);
            self.partial_unlocks.remove(profile);
        }
        let mut result = self.preparation.drain().await;
        for profile in profiles {
            result = teardown::combine(result, self.close_vault(profile).await);
        }
        for profile in profiles {
            self.master_keys.remove(profile);
        }
        tracing::info!(
            vaults = profiles.len(),
            "vaults locked, key material zeroized"
        );
        result
    }

    /// Lock every vault and close the workers to further work: the
    /// daemon's end.
    ///
    /// # Errors
    ///
    /// The [`lock`](Self::lock) errors.
    pub(crate) async fn shutdown(&mut self) -> Result<()> {
        let held = self.held();
        let locked = self.lock(&held).await;
        teardown::combine(locked, self.preparation.shutdown().await)
    }

    /// Discard every partial unlock past its deadline at `now`.
    pub(crate) fn sweep_expired_partials(&mut self, now: tokio::time::Instant) {
        self.partial_unlocks.retain(|profile, partial| {
            let expired = partial.is_expired(now);
            if expired {
                tracing::info!(%profile, "expired partial unlock state removed");
            }
            !expired
        });
    }

    /// The profiles authorized for secret access: the authorization set,
    /// not the open vaults.
    pub(crate) fn active_profiles(&self) -> Vec<TrustProfileName> {
        self.active_profiles.iter().cloned().collect()
    }

    /// The per-profile IPC encryption key (ADR-SEC-006, defense-in-depth,
    /// feature `ipc-field-encryption`): AES-256-GCM per secret value on
    /// the bus, layered on top of the session's own encryption.
    ///
    /// Feature-gated because the session is already the security boundary
    /// (matching ssh-agent, 1Password, Vault, gpg-agent precedent), CLI
    /// clients lack the master key needed for per-field encryption, and
    /// the per-field key derives from the same master key that transits
    /// inside the session (not an independent trust root). Enable for
    /// research into daemon-to-daemon relay defense-in-depth.
    #[cfg(feature = "ipc-field-encryption")]
    fn ipc_encryption_key(
        &self,
        profile: &TrustProfileName,
    ) -> Result<sesame_crypto::v1::EncryptionKey> {
        let master_key = self.master_keys.get(profile).ok_or_else(|| {
            Error::Secrets(format!(
                "profile '{profile}' is not unlocked, so no IPC encryption key derives for it"
            ))
        })?;
        Ok(sesame_crypto::v1::derive_encryption_key(
            master_key.hkdf,
            &KeyContext::IpcEncryption(profile),
            master_key.key.as_bytes(),
        ))
    }

    /// `plaintext` sealed under `profile`'s IPC encryption key.
    #[cfg(feature = "ipc-field-encryption")]
    pub(crate) fn encrypt_for_ipc(
        &self,
        profile: &TrustProfileName,
        plaintext: &[u8],
    ) -> Result<Vec<u8>> {
        self.ipc_encryption_key(profile)?.seal_wire(plaintext)
    }

    /// `wire` opened with `profile`'s IPC encryption key.
    #[cfg(feature = "ipc-field-encryption")]
    pub(crate) fn decrypt_from_ipc(
        &self,
        profile: &TrustProfileName,
        wire: &[u8],
    ) -> Result<SecureBytes> {
        self.ipc_encryption_key(profile)?.open_wire(wire)
    }
}
