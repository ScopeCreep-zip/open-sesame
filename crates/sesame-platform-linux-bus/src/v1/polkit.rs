//! polkit's decision whether a process may perform a named action.
//!
//! The subject is the process itself, by pidfd and uid (`unix-process`),
//! never a pid or a bus name: a pidfd names one process for its life, so
//! the decision cannot be about a process that took the number since.
//! Each call names one action and the details polkit shows the user as
//! the action file's `$(key)`. Interaction is the caller's to allow;
//! without it a decision that needs the user is its own outcome
//! ([`Decision::InteractionRequired`]).
//!
//! The call runs on the async runtime of the connection given to
//! [`Authority::on`], a system bus connection from
//! [`super::dbus::connect_system_bus`].

use std::collections::HashMap;
use std::os::fd::BorrowedFd;

use sesame_types::v1::AuthorizationInteraction;
use zbus::proxy::CacheProperties;
use zbus::{Fd, Variant};

/// `CheckAuthorizationFlags::AllowUserInteraction`.
const ALLOW_USER_INTERACTION: u32 = 1;

/// The `polkit.result` detail values that mean an administrator
/// authenticated.
const ADMINISTRATOR_RESULTS: [&str; 2] = ["auth_admin", "auth_admin_keep"];

/// The error replies of `org.freedesktop.PolicyKit1.Authority` this module
/// tells apart; any other reply is the `ZBus` variant.
#[derive(Debug, zbus::DBusError)]
#[zbus(prefix = "org.freedesktop.PolicyKit1.Error")]
enum PolkitReply {
    #[zbus(error)]
    ZBus(zbus::Error),
    Failed(String),
    Cancelled(String),
    NotAuthorized(String),
}

/// `org.freedesktop.PolicyKit1.Authority`.
#[zbus::proxy(
    interface = "org.freedesktop.PolicyKit1.Authority",
    default_service = "org.freedesktop.PolicyKit1",
    default_path = "/org/freedesktop/PolicyKit1/Authority"
)]
trait PolicyKitAuthority {
    /// `(is_authorized, is_challenge, details)`.
    fn check_authorization(
        &self,
        subject: &(&str, HashMap<&str, Variant<'_>>),
        action_id: &str,
        details: &HashMap<&str, &str>,
        flags: u32,
        cancellation_id: &str,
    ) -> Result<(bool, bool, HashMap<String, String>), PolkitReply>;
}

/// The process a decision is about.
#[derive(Debug, Clone, Copy)]
pub struct Subject<'fd> {
    /// A pidfd of the process, held by the caller for the call.
    pub pidfd: BorrowedFd<'fd>,
    /// The process's effective uid.
    pub uid: u32,
}

/// polkit's decision about a subject.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// Authorized; `by_administrator` when an administrator authenticated
    /// for it (`polkit.result` `auth_admin` or `auth_admin_keep`).
    Authorized { by_administrator: bool },
    /// The decision needs the user, and the call did not allow interaction.
    InteractionRequired,
    /// Not authorized.
    NotAuthorized,
}

/// Why polkit reached no decision about the subject.
#[derive(Debug, thiserror::Error)]
pub enum AuthorityError {
    /// No polkit authority is on the system bus.
    #[error(
        "no polkit authority is on the system bus (`org.freedesktop.PolicyKit1` is not provided); install and start polkit"
    )]
    Absent,
    /// The user dismissed the authentication dialog.
    #[error("the user dismissed polkit's authentication: {0}")]
    Cancelled(String),
    /// polkit answered with an error that decides nothing about the subject
    /// (`org.freedesktop.PolicyKit1.Error.Failed` or `.NotAuthorized`, the
    /// latter refusing the caller's right to ask).
    #[error("polkit reached no decision ({name}): {detail}")]
    NoDecision { name: &'static str, detail: String },
    /// The subject's uid does not fit polkit's `int32` subject field.
    #[error("uid {0} does not fit polkit's subject uid (int32)")]
    UidOutOfRange(u32),
    /// The bus call itself failed.
    #[error("polkit call failed")]
    Bus(#[source] zbus::Error),
}

/// polkit's authority on one system bus connection.
#[derive(Debug, Clone)]
pub struct Authority {
    proxy: PolicyKitAuthorityProxy<'static>,
}

impl Authority {
    /// The authority on `connection`.
    ///
    /// # Errors
    ///
    /// [`AuthorityError::Bus`] when the proxy cannot be built.
    pub async fn on(connection: &zbus::Connection) -> Result<Self, AuthorityError> {
        PolicyKitAuthorityProxy::builder(connection)
            .cache_properties(CacheProperties::No)
            .build()
            .await
            .map(|proxy| Self { proxy })
            .map_err(AuthorityError::Bus)
    }

    /// Whether `subject` may perform `action`.
    ///
    /// # Errors
    ///
    /// [`AuthorityError`]: no decision was reached.
    pub async fn check(
        &self,
        subject: Subject<'_>,
        action: &str,
        details: &[(&str, &str)],
        interaction: AuthorizationInteraction,
    ) -> Result<Decision, AuthorityError> {
        let uid =
            i32::try_from(subject.uid).map_err(|_| AuthorityError::UidOutOfRange(subject.uid))?;
        let process = HashMap::from([
            ("pidfd", Variant::from(Fd::from(subject.pidfd))),
            ("uid", Variant::from(uid)),
        ]);
        let details: HashMap<&str, &str> = details.iter().copied().collect();
        let flags = match interaction {
            AuthorizationInteraction::Allowed => ALLOW_USER_INTERACTION,
            AuthorizationInteraction::Refused => 0,
        };
        classify(
            self.proxy
                .check_authorization(&("unix-process", process), action, &details, flags, "")
                .await,
        )
    }
}

/// One decision or error from one reply.
fn classify(
    reply: Result<(bool, bool, HashMap<String, String>), PolkitReply>,
) -> Result<Decision, AuthorityError> {
    match reply {
        Ok((true, _, details)) => Ok(Decision::Authorized {
            by_administrator: details
                .get("polkit.result")
                .is_some_and(|result| ADMINISTRATOR_RESULTS.contains(&result.as_str())),
        }),
        Ok((false, true, _)) => Ok(Decision::InteractionRequired),
        Ok((false, false, _)) => Ok(Decision::NotAuthorized),
        Err(PolkitReply::Cancelled(detail)) => Err(AuthorityError::Cancelled(detail)),
        Err(PolkitReply::Failed(detail)) => Err(AuthorityError::NoDecision {
            name: "Failed",
            detail,
        }),
        Err(PolkitReply::NotAuthorized(detail)) => Err(AuthorityError::NoDecision {
            name: "NotAuthorized",
            detail,
        }),
        Err(PolkitReply::ZBus(zbus::Error::FDO(error)))
            if matches!(*error, zbus::fdo::Error::ServiceUnknown(_)) =>
        {
            Err(AuthorityError::Absent)
        }
        Err(PolkitReply::ZBus(error)) => Err(AuthorityError::Bus(error)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A decision reply: `(is_authorized, is_challenge, details)`.
    fn reply(
        authorized: bool,
        challenge: bool,
        result: Option<&str>,
    ) -> (bool, bool, HashMap<String, String>) {
        (
            authorized,
            challenge,
            result
                .map(|result| HashMap::from([("polkit.result".to_owned(), result.to_owned())]))
                .unwrap_or_default(),
        )
    }

    #[test]
    fn an_authorization_is_by_an_administrator_only_when_polkit_says_so() {
        for (result, by_administrator) in [
            (Some("auth_admin"), true),
            (Some("auth_admin_keep"), true),
            (Some("yes"), false),
            (Some("auth_self"), false),
            (None, false),
        ] {
            assert_eq!(
                classify(Ok(reply(true, false, result))).unwrap(),
                Decision::Authorized { by_administrator },
                "{result:?}"
            );
        }
    }

    #[test]
    fn a_challenge_without_interaction_and_a_refusal_are_distinct_decisions() {
        assert_eq!(
            classify(Ok(reply(false, true, None))).unwrap(),
            Decision::InteractionRequired
        );
        assert_eq!(
            classify(Ok(reply(false, false, None))).unwrap(),
            Decision::NotAuthorized
        );
    }

    #[test]
    fn polkit_absent_dismissed_and_undecided_are_each_their_own_error() {
        assert!(matches!(
            classify(Err(PolkitReply::ZBus(zbus::Error::FDO(Box::new(
                zbus::fdo::Error::ServiceUnknown("no polkit".to_owned())
            ))))),
            Err(AuthorityError::Absent)
        ));
        assert!(matches!(
            classify(Err(PolkitReply::Cancelled("dismissed".to_owned()))),
            Err(AuthorityError::Cancelled(detail)) if detail == "dismissed"
        ));
        for (reply, expected) in [
            (PolkitReply::Failed("x".to_owned()), "Failed"),
            (PolkitReply::NotAuthorized("x".to_owned()), "NotAuthorized"),
        ] {
            assert!(matches!(
                classify(Err(reply)),
                Err(AuthorityError::NoDecision { name, .. }) if name == expected
            ));
        }
        assert!(matches!(
            classify(Err(PolkitReply::ZBus(zbus::Error::InvalidReply))),
            Err(AuthorityError::Bus(zbus::Error::InvalidReply))
        ));
    }
}
