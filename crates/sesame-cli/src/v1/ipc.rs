//! The CLI's session with the hub, its request/reply exchange, and
//! multi-profile secret retrieval.

use sesame_types::v1::exact::Held;
use sesame_types::v1::exact::driver::Governance;
use sesame_types::v1::exact::identifier::Text;
use std::sync::Arc;
use std::time::Duration;

use crate::v1::style::Paint as _;
use anyhow::Context;
use dcbor::TryClone;
use sesame_bus::v1::carried::Refusal;
use sesame_bus::v1::dialler::{AskError, Attempts, Dialler};
use sesame_layout::v1::{AuditFile, Layout};
use sesame_types::v1::Principal;
use sesame_types::v1::secret_env::{env_var_name, is_protected_env_var};
use sesame_types::v1::{
    AuditCustody, Daemon, GuardedRecord, REPLY_TIMEOUT, Reply, Request, SecretKeys, SecretRead,
    SecretsRequest, SecurityLevel, TrustProfileName, own_text,
};

use super::cli::ProfileSpecs;
use super::helpers::format_denial_reason;

/// This run's session with the hub.
///
/// Joined the first time a command needs it, as the user: under the key the
/// hub issued the user, which only the user's own unconfined programs read,
/// so the hub admits the CLI by name and no daemon can dial as it. A run
/// has one session however many requests it asks, and leaves it once
/// ([`Self::leave`]), on every way the run ends.
pub(crate) struct Bus {
    owner: Arc<Governance>,
    layout: Layout,
    joined: Option<Dialler>,
}

impl Bus {
    /// A run that has not joined, whose files `layout` places.
    pub(crate) fn new(owner: Governance, layout: Layout) -> Self {
        Self {
            owner: Arc::new(owner),
            layout,
            joined: None,
        }
    }

    pub(crate) const fn owner(&self) -> &Arc<Governance> {
        &self.owner
    }

    /// Where this run's files are.
    pub(crate) const fn layout(&self) -> &Layout {
        &self.layout
    }

    /// This run's session, joined now if it was not.
    ///
    /// # Errors
    ///
    /// The hub's endpoint or the user's key is not readable (the profile
    /// daemon is not running, or `sesame init` has not run), or the hub
    /// does not admit the key.
    pub(crate) async fn joined(&mut self) -> anyhow::Result<&Dialler> {
        let session = match self.joined.take() {
            Some(session) => session,
            None => Dialler::join(
                &self.owner,
                &self.layout,
                Principal::User,
                Attempts::ACROSS_A_ROTATION,
            )
            .await
            .with_context(|| not_joined(&self.layout))?,
        };
        Ok(self.joined.insert(session))
    }

    /// Leave the session, if one was joined: what this run sent is written
    /// and the hub is told the session is over.
    pub(crate) async fn leave(&mut self) {
        if let Some(session) = self.joined.take() {
            session.leave().await;
        }
    }
}

/// Why no session was joined, as far as this installation's own files say:
/// the one explanation of an absent hub, for every command. An installation
/// whose audit trust is not provisioned is one the profile daemon does not
/// start for, which an upgrade can leave.
fn not_joined(layout: &Layout) -> String {
    let present = |path: Result<std::path::PathBuf, sesame_layout::v1::Error>| {
        path.ok().and_then(|path| path.try_exists().ok())
    };
    if present(layout.installation_file()) == Some(true)
        && present(layout.audit_file(AuditFile::Installation)) == Some(false)
    {
        format!(
            "cannot join the bus; the profile daemon does not start: {}",
            AuditCustody::UNPROVISIONED
        )
    } else {
        format!(
            "cannot join the bus; is the profile daemon running? (systemctl --user status {})",
            Daemon::Profile.unit()
        )
    }
}

#[test]
fn an_absent_hub_is_explained_by_the_installations_own_files() {
    let root = tempfile::tempdir().unwrap();
    let layout = Layout::under(root.path());
    layout.bootstrap().unwrap();
    let asks = "is the profile daemon running?";
    assert!(not_joined(&layout).contains(asks), "nothing is installed");
    std::fs::write(layout.installation_file().unwrap(), "").unwrap();
    let unprovisioned = not_joined(&layout);
    assert!(
        unprovisioned.ends_with(AuditCustody::UNPROVISIONED),
        "{unprovisioned}"
    );
    std::fs::write(layout.audit_file(AuditFile::Installation).unwrap(), "").unwrap();
    assert!(not_joined(&layout).contains(asks), "the trust is recorded");
}

/// Ask `request` at `security_level` and wait [`REPLY_TIMEOUT`] for its
/// reply, which is held: a secret in it stays in protected pages until the
/// reply is dropped.
///
/// # Errors
///
/// As [`rpc_within`].
pub(crate) async fn rpc(
    client: &Dialler,
    request: impl Into<Request>,
    security_level: SecurityLevel,
) -> anyhow::Result<Held<Reply>> {
    rpc_within(client, request, security_level, REPLY_TIMEOUT).await
}

/// [`rpc`], waiting `timeout` for the reply: for a request whose server
/// states a longer deadline of its own.
///
/// # Errors
///
/// `sesame_types::v1::Error::Timeout` (exit status 2) when no answer
/// arrives within `timeout`, whether or not the request was acted on;
/// `AskError::LetGo` under the request's name when its server let go of it
/// unanswered; the refusal class without the peer's diagnostic when the
/// request was refused; the session's and the wire's errors.
pub(crate) async fn rpc_within(
    client: &Dialler,
    request: impl Into<Request>,
    security_level: SecurityLevel,
    timeout: Duration,
) -> anyhow::Result<Held<Reply>> {
    let request = request.into();
    client
        .ask(&request, security_level, timeout)
        .await
        .map_err(|error| rpc_error(error, request.name(), timeout))
}

fn rpc_error(error: AskError, operation: &str, timeout: Duration) -> anyhow::Error {
    match error {
        AskError::Unanswered => sesame_types::v1::Error::Timeout {
            operation: operation.to_owned(),
            after: timeout,
        }
        .into(),
        AskError::LetGo => anyhow::Error::new(AskError::LetGo).context(operation.to_owned()),
        denied @ AskError::Refused {
            refusal: Refusal::Unauthorized,
            ..
        } => anyhow::Error::new(denied).context("access denied"),
        other => other.into(),
    }
}

#[test]
fn rpc_diagnostics_keep_the_refusal_without_rendering_peer_detail() {
    for refusal in [
        Refusal::Unauthorized,
        Refusal::ServerAbsent,
        Refusal::Failed,
    ] {
        let error = rpc_error(
            AskError::Refused {
                refusal,
                detail: "peer-marker-157\nforged line".into(),
            },
            "Status",
            REPLY_TIMEOUT,
        );
        assert!(matches!(
            error.downcast_ref::<AskError>(),
            Some(AskError::Refused { refusal: code, .. }) if *code == refusal
        ));
        let diagnostic = crate::v1::diagnostic(&error);
        assert!(diagnostic.ends_with(&refusal.to_string()));
        assert_eq!(
            diagnostic.starts_with("access denied:"),
            refusal == Refusal::Unauthorized
        );
        assert!(
            !format!("{diagnostic} {error:#} {error:?} {error:#?}").contains("peer-marker-157")
        );
    }
    let timeout = rpc_error(AskError::Unanswered, "Status", REPLY_TIMEOUT);
    assert_eq!(
        crate::v1::failure_code(&timeout),
        std::process::ExitCode::from(2)
    );
    // No time passed: the diagnostic states none.
    let let_go = rpc_error(AskError::LetGo, "Status", REPLY_TIMEOUT);
    assert_eq!(
        crate::v1::diagnostic(&let_go),
        "Status: the end that serves the request let go of it unanswered"
    );
}

/// Successful lookups in profile order. Normalization can give distinct
/// keys the same name, even within a single profile.
#[derive(Default)]
pub(crate) struct SecretEnv(Vec<(String, GuardedRecord)>);

impl SecretEnv {
    pub(crate) fn len(&self) -> usize {
        self.0.len()
    }

    pub(crate) fn entries(&self) -> impl ExactSizeIterator<Item = (&str, &[u8])> {
        self.0
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_ref()))
    }

    pub(crate) fn retain_first(
        &mut self,
        name: String,
        value: &[u8],
    ) -> Result<(), std::collections::TryReserveError> {
        if !self.0.iter().any(|(seen, _)| *seen == name) {
            self.0.try_reserve(1)?;
            self.0.push((name, GuardedRecord::try_from(value)?));
        }
        Ok(())
    }
}

/// The secrets of every profile in `specs` as environment variables. A
/// name produced by more than one profile takes the first profile's value.
///
/// # Errors
///
/// The [`rpc`] errors, a denied listing, an unexpected reply or a failed
/// reservation for a variable or its value.
pub(crate) async fn fetch_multi_profile_secrets(
    client: &Dialler,
    specs: &ProfileSpecs,
    prefix: Option<&str>,
) -> anyhow::Result<SecretEnv> {
    let mut merged = SecretEnv::default();
    for spec in specs {
        fetch_profile_secrets(client, &spec.vault, prefix, &mut merged).await?;
    }
    Ok(merged)
}

/// The secrets of `profile` as environment variables.
///
/// A key whose variable name is protected (`secret_env::is_protected_env_var`)
/// is skipped without being fetched; a key the vault denies is reported and
/// skipped. Both are printed on stderr.
async fn fetch_profile_secrets(
    client: &Dialler,
    profile: &TrustProfileName,
    prefix: Option<&str>,
    merged: &mut SecretEnv,
) -> anyhow::Result<()> {
    let request = SecretsRequest::SecretList {
        profile: profile.try_clone()?,
    };
    let listed = rpc(client, request, SecurityLevel::SecretsOnly).await?;
    let keys = match &*listed {
        Reply::SecretList(SecretKeys::Listed(keys)) => keys,
        Reply::SecretList(SecretKeys::Denied(reason)) => {
            anyhow::bail!("{}", format_denial_reason(reason, "", profile))
        }
        other => anyhow::bail!("unexpected reply to SecretList: {}", other.name()),
    };
    if keys.is_empty() {
        eprintln!(
            "{}: profile '{profile}' has no secrets",
            "warning".yellow().bold()
        );
    }

    for key in keys {
        let name = env_var_name(key.as_str(), prefix)?;
        if is_protected_env_var(&name) {
            eprintln!(
                "{}: secret '{key}' maps to protected variable '{name}', skipped",
                "warning".yellow().bold()
            );
            continue;
        }
        let request = SecretsRequest::SecretGet {
            profile: profile.try_clone()?,
            key: Text::from(own_text(key.as_str())?),
        };
        let reply = rpc(client, request, SecurityLevel::SecretsOnly).await?;
        match &*reply {
            Reply::SecretGet(SecretRead::Found { key: found, value }) => {
                anyhow::ensure!(found == key, "the reply to SecretGet names another key");
                merged.retain_first(name, value.as_bytes())?;
            }
            Reply::SecretGet(SecretRead::Denied(reason)) => eprintln!(
                "{}: {}, skipped",
                "warning".yellow().bold(),
                format_denial_reason(reason, key.as_str(), profile)
            ),
            other => anyhow::bail!("unexpected reply to SecretGet: {}", other.name()),
        }
    }
    Ok(())
}
