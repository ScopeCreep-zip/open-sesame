//! `sesame keyring`: the platform keyring factor. Enrollment stores a
//! random KEK in the operating system's credential store (the Secret
//! Service on Linux) and wraps the vault's master key under it; status
//! reports both halves; revocation removes both.

use crate::v1::style::Paint as _;
use anyhow::Context;
use serde::Serialize;
use sesame_auth::v1::{PlatformKeyringBackend, WrappedKey, keyring_credential};
use sesame_layout::v1::{Layout, VaultFile};
use sesame_types::v1::{
    AuthFactorId, CredentialError, CredentialPersistence, CredentialStore, TrustProfileName,
};
use std::sync::Arc;

use crate::v1::cli::ProfileSpecs;
use crate::v1::helpers::table;

/// The cause and the remediation every command and check states for a
/// session that reaches no credential store.
pub(crate) const NO_STORE: &str = "Cause: the session reaches no credential store, which the \
     platform keyring factor requires. Remediation: start a Secret Service provider in the \
     session, one of gnome-keyring, KWallet, oo7-daemon or KeePassXC.";

/// A credential store as fields, as the status and the doctor state it:
/// `store=<vendor> persistence=<how long a credential is kept>`, or
/// `store=none`. A vendor's name is a store's own and may hold spaces: it
/// is then written in double quotes, as logfmt writes such a value, so
/// the line stays one field per `key=value`.
pub(crate) fn store_fields(store: Option<(&str, CredentialPersistence)>) -> String {
    match store {
        Some((vendor, kept)) if vendor.contains(char::is_whitespace) => format!(
            "store=\"{}\" persistence={}",
            vendor.replace('\\', "\\\\").replace('"', "\\\""),
            persistence(kept)
        ),
        Some((vendor, kept)) => format!("store={vendor} persistence={}", persistence(kept)),
        None => "store=none".to_owned(),
    }
}

/// The connected platform credential store.
///
/// # Errors
///
/// When the platform has none, or it cannot be reached.
async fn require_store() -> anyhow::Result<Arc<dyn CredentialStore>> {
    sesame_daemon::v1::credential_store()
        .await
        .context(NO_STORE)
}

pub(crate) async fn cmd_keyring_enroll(
    bus: &super::Bus,
    specs: &ProfileSpecs,
) -> anyhow::Result<()> {
    let store = require_store().await?;
    let vendor = store.vendor();
    let backend = PlatformKeyringBackend::new(store);
    for spec in specs {
        let profile = &spec.vault;
        let credential = keyring_credential(profile);
        crate::v1::enrollment::enroll(
            bus,
            profile,
            &backend,
            None,
            format!("{credential} in {vendor}"),
        )
        .await?;
        println!(
            "{}",
            format!("Platform keyring enrollment created and verified for vault '{profile}'.")
                .green()
        );
        println!("  KEK: {credential} in {vendor}");
    }
    println!("Future unlocks will use the platform keyring automatically while it is unlocked.");
    Ok(())
}

pub(crate) async fn cmd_keyring_revoke(
    bus: &super::Bus,
    specs: &ProfileSpecs,
) -> anyhow::Result<()> {
    let backend = PlatformKeyringBackend::new(require_store().await?);
    for spec in specs {
        let profile = &spec.vault;
        if crate::v1::enrollment::revoke(bus, profile, &backend).await? {
            println!(
                "{}",
                format!("Platform keyring enrollment revoked for vault '{profile}'.").green()
            );
        } else {
            println!(
                "{}",
                format!("No platform keyring enrollment found for vault '{profile}'.").yellow()
            );
        }
    }
    Ok(())
}

/// What the credential store holds for a vault's KEK.
#[derive(Debug, Serialize, PartialEq, Eq)]
#[serde(tag = "state", rename_all = "kebab-case")]
enum KekState {
    /// One 32-byte KEK.
    Present,
    /// No credential carries the vault's KEK id.
    Missing,
    /// A credential carries the id but holds `len` bytes, not a KEK.
    Malformed { len: usize },
    /// The store is locked and was not unlocked.
    Locked { detail: &'static str },
    /// The user dismissed the store's prompt.
    Dismissed,
    /// `count` credentials carry the id.
    Ambiguous { count: usize },
    /// No store is reachable.
    StoreUnavailable,
    /// The store failed the query.
    Failed { detail: &'static str },
}

impl KekState {
    fn of(result: Result<Option<sesame_types::v1::SensitiveBytes>, CredentialError>) -> Self {
        match result {
            Ok(Some(kek)) if kek.len() == 32 => Self::Present,
            Ok(Some(other)) => Self::Malformed { len: other.len() },
            Ok(None) => Self::Missing,
            Err(CredentialError::Locked(_)) => Self::Locked {
                detail: "unlock the credential store",
            },
            Err(CredentialError::Dismissed) => Self::Dismissed,
            Err(CredentialError::Ambiguous { count, .. }) => Self::Ambiguous { count },
            Err(CredentialError::Unavailable(_)) => Self::StoreUnavailable,
            Err(CredentialError::Platform(_)) => Self::Failed {
                detail: "credential store query failed",
            },
            Err(CredentialError::Storage(_)) => Self::Failed {
                detail: "protected credential storage unavailable",
            },
        }
    }

    fn describe(&self) -> String {
        match self {
            Self::Present => "present".into(),
            Self::Missing => "missing".into(),
            Self::Malformed { len } => format!("malformed ({len} bytes)"),
            Self::Locked { detail } => format!("keyring locked ({detail})"),
            Self::Dismissed => "prompt dismissed".into(),
            Self::Ambiguous { count } => format!("{count} matching items"),
            Self::StoreUnavailable => "no credential store".into(),
            Self::Failed { detail } => format!("error: {detail}"),
        }
    }
}

/// One vault's platform keyring factor: its enrollment file, its metadata
/// record (`None` with `problem` when the metadata cannot be read), and its
/// KEK. It unlocks only when all three are present.
#[derive(Debug, Serialize)]
struct VaultStatus {
    profile: String,
    enrollment_file: bool,
    recorded: Option<bool>,
    kek: KekState,
    ready: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    problem: Option<String>,
}

#[derive(Serialize)]
struct StoreStatus {
    vendor: &'static str,
    persistence: &'static str,
}

#[derive(Serialize)]
struct Report {
    store: Option<StoreStatus>,
    vaults: Vec<VaultStatus>,
}

/// How long a store keeps a credential, as the status and the doctor name
/// it.
pub(crate) fn persistence(p: CredentialPersistence) -> &'static str {
    match p {
        CredentialPersistence::UntilLogout => "until-logout",
        CredentialPersistence::UntilReboot => "until-reboot",
        CredentialPersistence::UntilDelete => "until-delete",
    }
}

async fn vault_status(
    owner: &sesame_types::v1::exact::driver::Governance,
    layout: &Layout,
    store: Option<&dyn CredentialStore>,
    profile: &TrustProfileName,
) -> anyhow::Result<VaultStatus> {
    // An unreadable vault is reported in its row; the store and the other
    // vaults are still reported.
    let (recorded, problem) = match super::enrollment::load(owner, layout, profile).await {
        Ok(meta) => (Some(meta.has_factor(AuthFactorId::PlatformKeyring)), None),
        Err(e) => (None, Some(format!("vault metadata unreadable: {e}"))),
    };
    let enrollment_file = sesame_layout::v1::file::exists(&WrappedKey::path(
        layout,
        profile,
        VaultFile::KeyringEnrollment,
    )?)?;
    let kek = match store {
        Some(store) => KekState::of(store.get(&keyring_credential(profile)).await),
        None => KekState::StoreUnavailable,
    };
    let ready = enrollment_file && recorded == Some(true) && kek == KekState::Present;
    Ok(VaultStatus {
        profile: profile.to_string(),
        enrollment_file,
        recorded,
        kek,
        ready,
        problem,
    })
}

pub(crate) async fn cmd_keyring_status(
    bus: &super::Bus,
    specs: &ProfileSpecs,
    json: bool,
) -> anyhow::Result<()> {
    let store = sesame_daemon::v1::credential_store().await;
    let mut vaults = Vec::new();
    for spec in specs {
        vaults.push(vault_status(bus.owner(), bus.layout(), store.as_deref(), &spec.vault).await?);
    }
    let report = Report {
        store: store.as_deref().map(|s| StoreStatus {
            vendor: s.vendor(),
            persistence: persistence(s.persistence()),
        }),
        vaults,
    };
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }
    let fields = store_fields(store.as_deref().map(|s| (s.vendor(), s.persistence())));
    if store.is_some() {
        println!("Credential store: {fields}");
    } else {
        println!("{}", format!("Credential store: {fields}").yellow());
        println!("  {NO_STORE}");
    }
    let yes_no = |b: bool| if b { "yes" } else { "no" }.to_string();
    let mut out = table(&[
        "Profile",
        "Enrollment File",
        "Recorded",
        "Keyring KEK",
        "Ready",
    ]);
    for v in &report.vaults {
        out.add_row(vec![
            v.profile.clone(),
            yes_no(v.enrollment_file),
            v.recorded.map_or_else(|| "unreadable".into(), yes_no),
            v.kek.describe(),
            yes_no(v.ready),
        ]);
    }
    println!("{out}");
    for v in &report.vaults {
        if let Some(problem) = &v.problem {
            eprintln!("{} {}: {problem}", "WARN:".yellow().bold(), v.profile);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use sesame_types::v1::PrivateCause;

    #[test]
    fn every_store_answer_is_its_own_state() {
        let kek = |len: usize| {
            Ok(Some(
                sesame_types::v1::SensitiveBytes::try_from_slice(&vec![1; len]).unwrap(),
            ))
        };
        assert_eq!(KekState::of(kek(32)), KekState::Present);
        assert_eq!(KekState::of(kek(5)), KekState::Malformed { len: 5 });
        assert_eq!(KekState::of(Ok(None)), KekState::Missing);
        assert_eq!(
            KekState::of(Err(CredentialError::Locked(PrivateCause::new("login")))),
            KekState::Locked {
                detail: "unlock the credential store"
            }
        );
        assert_eq!(
            KekState::of(Err(CredentialError::Dismissed)),
            KekState::Dismissed
        );
        assert_eq!(
            KekState::of(Err(CredentialError::Unavailable(PrivateCause::new(
                "no bus"
            )))),
            KekState::StoreUnavailable
        );
    }

    /// A store is one field per `key=value`: a vendor name with a space
    /// is quoted, and one without is written as it is.
    #[test]
    fn a_store_is_fields_whatever_its_vendors_name_holds() {
        let kept = CredentialPersistence::UntilDelete;
        assert_eq!(
            store_fields(Some(("freedesktop Secret Service (oo7)", kept))),
            "store=\"freedesktop Secret Service (oo7)\" persistence=until-delete"
        );
        assert_eq!(
            store_fields(Some(("Keychain", kept))),
            "store=Keychain persistence=until-delete"
        );
        assert_eq!(store_fields(None), "store=none");
    }

    #[test]
    fn provider_messages_stay_out_of_every_presentation() {
        let storage = CredentialError::from(sesame_types::v1::ProtectedAllocError::Unsupported);
        assert!(
            std::error::Error::source(&storage)
                .unwrap()
                .is::<sesame_types::v1::ProtectedAllocError>()
        );
        assert_eq!(
            KekState::of(Err(storage)),
            KekState::Failed {
                detail: "protected credential storage unavailable",
            }
        );
        for error in [
            CredentialError::Locked(PrivateCause::new("private")),
            CredentialError::Platform(PrivateCause::new("private")),
            CredentialError::Unavailable(PrivateCause::new("private")),
        ] {
            let boundary = std::error::Error::source(&error).unwrap();
            assert!(boundary.is::<PrivateCause>());
            assert!(boundary.source().is_none());
            assert!(!format!("{error:?} {error}").contains("private"));
            let state = KekState::of(Err(error));
            assert!(!state.describe().contains("private"));
            assert!(!serde_json::to_string(&state).unwrap().contains("private"));
        }
    }

    #[test]
    fn states_serialize_tagged() {
        assert_eq!(
            serde_json::to_string(&KekState::Ambiguous { count: 2 }).unwrap(),
            r#"{"state":"ambiguous","count":2}"#
        );
        assert_eq!(
            serde_json::to_string(&KekState::Present).unwrap(),
            r#"{"state":"present"}"#
        );
    }

    #[tokio::test]
    async fn a_vault_is_ready_only_with_all_three_halves() {
        use std::os::unix::fs::DirBuilderExt;
        let root = sesame_platform_unix::v1::test_seams::CustodyRoot::new();
        let layout = Layout::under(root.path());
        let profile = TrustProfileName::try_from("work").unwrap();
        let meta = sesame_auth::v1::VaultMetadata::new(
            vec![(AuthFactorId::Password, "master password".into())],
            sesame_types::v1::AuthCombineMode::Any,
            &sesame_types::v1::CryptoConfig::default(),
        )
        .unwrap();
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(layout.vaults_dir().unwrap())
            .unwrap();
        let owner = sesame_types::v1::exact::driver::Governance::start();
        let publication = crate::v1::enrollment::prepare(&owner, &layout, &profile, &meta)
            .await
            .unwrap();
        crate::v1::enrollment::publish(publication).await.unwrap();
        let status = vault_status(&owner, &layout, None, &profile).await.unwrap();
        assert_eq!(owner.active(), 0);
        assert!(!status.ready);
        assert_eq!(status.recorded, Some(false));
        assert!(!status.enrollment_file);
        assert_eq!(status.kek, KekState::StoreUnavailable);
        assert!(status.problem.is_none());
    }

    #[tokio::test]
    async fn an_unreadable_vault_is_reported_not_fatal() {
        let root = sesame_platform_unix::v1::test_seams::CustodyRoot::new();
        let layout = Layout::under(root.path());
        let profile = TrustProfileName::try_from("work").unwrap();
        let owner = sesame_types::v1::exact::driver::Governance::start();
        let status = vault_status(&owner, &layout, None, &profile).await.unwrap();
        assert_eq!(owner.active(), 0);
        assert_eq!(status.recorded, None);
        assert!(!status.ready);
        assert!(
            status
                .problem
                .as_deref()
                .is_some_and(|p| p.contains("vault metadata unreadable")),
            "{status:?}"
        );
    }
}
