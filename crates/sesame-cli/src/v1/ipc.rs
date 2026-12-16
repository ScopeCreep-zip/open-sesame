//! The CLI's session with the hub, its request/reply exchange, and
//! multi-profile secret retrieval.

use std::time::Duration;

use crate::v1::style::Paint as _;
use anyhow::Context;
use sesame_bus::v1::carried::Refusal;
use sesame_bus::v1::dialler::{AskError, Attempts, Dialler};
use sesame_bus::v1::serve::Principal;
use sesame_layout::v1::Layout;
use sesame_types::v1::secret_env::{env_var_name, is_protected_env_var};
use sesame_types::v1::{
    REPLY_TIMEOUT, Reply, Request, SecretsRequest, SecurityLevel, TrustProfileName,
};
use zeroize::Zeroizing;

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
    layout: Layout,
    joined: Option<Dialler>,
}

impl Bus {
    /// A run that has not joined, whose files `layout` places.
    pub(crate) fn new(layout: &Layout) -> Self {
        Self {
            layout: layout.clone(),
            joined: None,
        }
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
            None => Dialler::join(&self.layout, Principal::User, Attempts::ACROSS_A_ROTATION)
                .await
                .context(
                    "cannot join the bus; is the profile daemon running? \
                     (systemctl --user status open-sesame-profile)",
                )?,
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

/// Ask `request` at `security_level` and wait [`REPLY_TIMEOUT`] for its
/// reply.
///
/// # Errors
///
/// As [`rpc_within`].
pub(crate) async fn rpc(
    client: &Dialler,
    request: impl Into<Request>,
    security_level: SecurityLevel,
) -> anyhow::Result<Reply> {
    rpc_within(client, request, security_level, REPLY_TIMEOUT).await
}

/// [`rpc`], waiting `timeout` for the reply: for a request whose server
/// states a longer deadline of its own.
///
/// # Errors
///
/// `sesame_types::v1::Error::Timeout` (exit status 2) when no answer
/// arrives within `timeout`, whether or not the request was acted on; an
/// error naming the refusal and its reason when the request was refused;
/// the session's and the wire's errors.
pub(crate) async fn rpc_within(
    client: &Dialler,
    request: impl Into<Request>,
    security_level: SecurityLevel,
    timeout: Duration,
) -> anyhow::Result<Reply> {
    let request = request.into();
    match client.ask(&request, security_level, timeout).await {
        Ok(reply) => Ok(reply),
        Err(AskError::Unanswered) => Err(sesame_types::v1::Error::Timeout {
            operation: request.name().to_owned(),
            after: timeout,
        }
        .into()),
        Err(AskError::Refused {
            refusal: Refusal::Unauthorized,
            detail,
        }) => anyhow::bail!("access denied: {detail}"),
        Err(error) => Err(error.into()),
    }
}

/// Environment variables built from secrets: name and value bytes, the
/// values zeroized on drop.
pub(crate) type SecretEnv = Vec<(String, Zeroizing<Vec<u8>>)>;

/// The secrets of every profile in `specs` as environment variables. A
/// name produced by more than one profile takes the first profile's value.
///
/// # Errors
///
/// The [`rpc`] errors, a denied secret listing, and an unexpected reply.
pub(crate) async fn fetch_multi_profile_secrets(
    client: &Dialler,
    specs: &ProfileSpecs,
    prefix: Option<&str>,
) -> anyhow::Result<SecretEnv> {
    let mut merged = SecretEnv::new();
    for spec in specs {
        for (name, value) in fetch_profile_secrets(client, &spec.vault, prefix).await? {
            if merged.iter().all(|(seen, _)| *seen != name) {
                merged.push((name, value));
            }
        }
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
) -> anyhow::Result<SecretEnv> {
    let keys = match rpc(
        client,
        SecretsRequest::SecretList {
            profile: profile.clone(),
        },
        SecurityLevel::SecretsOnly,
    )
    .await?
    {
        Reply::SecretList {
            denial: Some(reason),
            ..
        } => anyhow::bail!("{}", format_denial_reason(&reason, "", profile)),
        Reply::SecretList { keys, denial: None } => keys,
        other => anyhow::bail!("unexpected reply to SecretList: {other:?}"),
    };
    if keys.is_empty() {
        eprintln!(
            "{}: profile '{profile}' has no secrets",
            "warning".yellow().bold()
        );
    }

    let mut env = SecretEnv::with_capacity(keys.len());
    for key in keys {
        let name = env_var_name(&key, prefix);
        if is_protected_env_var(&name) {
            eprintln!(
                "{}: secret '{key}' maps to protected variable '{name}', skipped",
                "warning".yellow().bold()
            );
            continue;
        }
        let request = SecretsRequest::SecretGet {
            profile: profile.clone(),
            key,
        };
        match rpc(client, request, SecurityLevel::SecretsOnly).await? {
            Reply::SecretGet {
                value,
                denial: None,
                ..
            } => env.push((name, Zeroizing::new(value.as_bytes().to_vec()))),
            Reply::SecretGet {
                key,
                denial: Some(reason),
                ..
            } => eprintln!(
                "{}: {}, skipped",
                "warning".yellow().bold(),
                format_denial_reason(&reason, &key, profile)
            ),
            other => anyhow::bail!("unexpected reply to SecretGet: {other:?}"),
        }
    }
    Ok(env)
}
