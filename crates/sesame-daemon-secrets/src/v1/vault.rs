//! Vault state: which vaults are unlocked, which are open, which profiles
//! may read them, and the native work that prepares them.
//!
//! Each profile's vault is unlocked and locked on its own; there is no
//! state in which "the daemon" is locked.

use dcbor::TryClone;
use sesame_crypto::v1::{KeyContext, SecureBytes};
use sesame_layout::v1::{Layout, VaultFile};
use sesame_secrets::v1::{JitDelivery, SecretsStore, SqlCipherStore};
use sesame_types::v1::{AuthFactorId, Error, HkdfAlgorithm, Result, TrustProfileName, VaultLocks};
use std::borrow::Cow;
use std::collections::{HashMap, HashSet, TryReserveError};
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
            if !database.try_exists().map_err(|error| Error::VaultIo {
                operation: "the presence of the vault database is not determined",
                cause: sesame_types::v1::PrivateCause::new(error),
            })? {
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
    /// The instant after which the partial state is discarded.
    pub(crate) deadline: tokio::time::Instant,
}

impl PartialUnlock {
    /// Whether the deadline has passed at `now`.
    pub(crate) fn is_expired(&self, now: tokio::time::Instant) -> bool {
        now >= self.deadline
    }
}

#[derive(Debug, thiserror::Error)]
#[error("vault inventory failed")]
pub(crate) enum InventoryError {
    Storage(#[from] TryReserveError),
    Layout(#[source] sesame_types::v1::PrivateCause),
    Io(#[from] std::io::Error),
    Profile(#[source] sesame_types::v1::PrivateCause),
    InvalidName,
    NotFile,
}

impl InventoryError {
    pub(crate) fn report(
        self,
    ) -> std::result::Result<sesame_types::v1::InventoryFailure, TryReserveError> {
        use sesame_types::v1::InventoryFailure;
        let failure = match self {
            Self::Storage(error) => return Err(error),
            Self::Layout(_) => InventoryFailure::Layout,
            Self::Io(_) => InventoryFailure::Io,
            Self::Profile(_) | Self::InvalidName => InventoryFailure::InvalidName,
            Self::NotFile => InventoryFailure::NotFile,
        };
        tracing::error!(
            class = failure.class(),
            errno = sesame_types::v1::PrivateCause::errno(&self),
            "vault inventory failed"
        );
        Ok(failure)
    }
}

/// Runtime state for the secrets daemon.
pub(crate) struct VaultState {
    pub(crate) owner: Arc<sesame_types::v1::exact::driver::Governance>,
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
    pub(crate) fn new(
        layout: Layout,
        ttl: Duration,
        owner: Arc<sesame_types::v1::exact::driver::Governance>,
    ) -> Self {
        Self {
            owner,
            preparation: BlockingTasks::default(),
            master_keys: HashMap::new(),
            vaults: HashMap::new(),
            active_profiles: HashSet::new(),
            partial_unlocks: HashMap::new(),
            ttl,
            layout,
        }
    }

    /// A profile can have multiple holdings; lock replies report it once.
    pub(crate) fn holdings(&self) -> impl Iterator<Item = &TrustProfileName> {
        self.master_keys
            .keys()
            .chain(self.vaults.keys())
            .chain(self.partial_unlocks.keys())
            .chain(self.active_profiles.iter())
    }

    /// Each vault and whether it is locked: every profile with a vault
    /// file on disk and every profile in [`Self::holdings`]. The inventory
    /// comes from the vault directory and this state, never from the
    /// configuration's profiles.
    ///
    /// # Errors
    ///
    /// The layout errors; the vault directory not listed (its absence is
    /// no vault, not an error); an entry with a vault file's extension
    /// that is not a file or not named for a profile; refused reply storage.
    pub(crate) fn inventory(&self) -> std::result::Result<VaultLocks, InventoryError> {
        self.inventory_with(|| 1)
    }

    fn inventory_with(
        &self,
        mut slot: impl FnMut() -> usize,
    ) -> std::result::Result<VaultLocks, InventoryError> {
        let dir = self
            .layout
            .vaults_dir()
            .map_err(|error| InventoryError::Layout(sesame_types::v1::PrivateCause::new(error)))?;
        let mut states = VaultLocks::default();
        let mut include = |profile: Cow<'_, TrustProfileName>| {
            if states.get(&*profile).is_none() {
                states.try_reserve(slot())?;
                let name = match profile {
                    Cow::Borrowed(name) => name.try_clone()?,
                    Cow::Owned(name) => name,
                };
                let locked = !self.master_keys.contains_key(&name);
                states.insert(name, locked)?;
            }
            Ok::<_, TryReserveError>(())
        };
        for profile in self.holdings() {
            include(Cow::Borrowed(profile))?;
        }
        let entries = match std::fs::read_dir(&dir) {
            Ok(entries) => Some(entries),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => return Err(error.into()),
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
                .ok_or(InventoryError::InvalidName)?;
            let profile = TrustProfileName::try_from(name).map_err(|error| match error {
                Error::GuardedAllocation(cause) => InventoryError::Storage(cause),
                other => InventoryError::Profile(sesame_types::v1::PrivateCause::new(other)),
            })?;
            if !std::fs::symlink_metadata(&path)?.is_file() {
                return Err(InventoryError::NotFile);
            }
            include(Cow::Owned(profile))?;
        }
        Ok(states)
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
                    Error::VaultIo {
                        operation: "the vault directory is not created",
                        cause: sesame_types::v1::PrivateCause::new(error),
                    }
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

    /// Lock one profile or all holdings: revoke authorization and discard
    /// partial unlocks first, then join the native work, close each vault,
    /// and drop each master key. The keys stay in this state, unusable,
    /// until the vaults that derive from them are closed.
    ///
    /// # Errors
    ///
    /// The failures the workers and the vaults retain. Every profile named
    /// is locked all the same.
    pub(crate) async fn lock(&mut self, target: Option<&TrustProfileName>) -> Result<()> {
        let keep = |name: &TrustProfileName| target.is_some_and(|selected| name != selected);
        self.active_profiles.retain(keep);
        self.partial_unlocks.retain(|name, _| keep(name));
        let mut result = self.preparation.drain().await;
        let before = self.master_keys.len();
        for (name, vault) in &self.vaults {
            if !keep(name) {
                result = teardown::combine(result, teardown::close(vault).await);
            }
        }
        self.vaults.retain(|name, _| keep(name));
        self.master_keys.retain(|name, _| keep(name));
        tracing::info!(
            keys_released = before - self.master_keys.len(),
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
        // Shutdown owes no reply and must not allocate a list before revocation.
        let result = self.lock(None).await;
        teardown::combine(result, self.preparation.shutdown().await)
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
    pub(crate) fn active_profiles(
        &self,
    ) -> std::result::Result<Vec<TrustProfileName>, TryReserveError> {
        let mut profiles = Vec::new();
        profiles.try_reserve_exact(self.active_profiles.len())?;
        for profile in &self.active_profiles {
            profiles.push(profile.try_clone()?);
        }
        profiles.sort_unstable();
        Ok(profiles)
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
