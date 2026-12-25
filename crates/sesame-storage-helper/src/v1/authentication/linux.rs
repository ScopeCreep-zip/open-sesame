//! Linux authorization: polkit's decision about the connector's process.
//!
//! Authentication (who connected) is the kernel peer credential captured
//! by the socket transport, with the connector's pidfd kept for the
//! connection's life. Authorization (may that process perform this right
//! now) is polkit's, asked on every decision:
//!
//! - the subject is the process by its pidfd and effective uid, never a
//!   pid, so the decision is about the process admitted and no other;
//! - the action is the right's name (`AuthorizationRight::name`,
//!   the same name Authorization Services knows on macOS), and the
//!   shipped action file states that the destructive right implies the
//!   administrative one;
//! - the details name the right's subject ([`super::AuthorizationAsk::detail`]):
//!   the workspace a workspace right acts on (`$(workspace)`), the
//!   installation an audit enrollment enrols (`$(installation)`);
//! - polkit interacts with the user only when the request allows it.
//!
//! There is no accept-all path and no privileged shortcut: root is asked
//! about like any other uid. polkit absent, failing or refusing the
//! question is a policy that reached no decision, refused
//! ([`AuthorizationError::PolicyUnavailable`], classed `Failed`).

use sesame_platform_linux_bus::v1::polkit::{self, AuthorityError, Decision, Subject};
use sesame_types::v1::AuthorizationInteraction;

use super::context::PlatformPrincipal;
use super::{AuthorizationError, OperationAuthorization, OperationAuthorizer};

/// polkit's authority, asked from a connection's thread.
pub trait Authority: Send + Sync {
    /// polkit's decision whether `subject` may perform `action`.
    ///
    /// # Errors
    ///
    /// [`AuthorityError`]: no decision was reached.
    fn check(
        &self,
        subject: Subject<'_>,
        action: &str,
        details: &[(&str, &str)],
        interaction: AuthorizationInteraction,
    ) -> Result<Decision, AuthorityError>;
}

/// polkit on the system bus, called on the helper's runtime.
///
/// The runtime is multi-threaded: its workers drive the bus connection
/// while a connection's thread waits in `Handle::block_on`, which on a
/// `current_thread` runtime cannot drive I/O.
pub struct SystemAuthority {
    authority: polkit::Authority,
    runtime: tokio::runtime::Handle,
}

impl SystemAuthority {
    /// polkit's authority on a connection `runtime` drives.
    #[must_use]
    pub const fn new(authority: polkit::Authority, runtime: tokio::runtime::Handle) -> Self {
        Self { authority, runtime }
    }
}

impl Authority for SystemAuthority {
    fn check(
        &self,
        subject: Subject<'_>,
        action: &str,
        details: &[(&str, &str)],
        interaction: AuthorizationInteraction,
    ) -> Result<Decision, AuthorityError> {
        self.runtime
            .block_on(self.authority.check(subject, action, details, interaction))
    }
}

/// Linux authorization: polkit's decision about the admitted process.
pub struct LinuxOperationAuthorizer<A: Authority> {
    authority: A,
}

impl<A: Authority> LinuxOperationAuthorizer<A> {
    pub const fn new(authority: A) -> Self {
        Self { authority }
    }
}

impl<A: Authority> OperationAuthorizer for LinuxOperationAuthorizer<A> {
    fn authorize(&self, request: OperationAuthorization<'_>) -> Result<(), AuthorizationError> {
        // Authorization Services material has no meaning here and is never
        // silently ignored.
        if request.evidence.proof.is_some() {
            return Err(AuthorizationError::UnsupportedEvidence);
        }
        let principal = match request.principal.platform() {
            PlatformPrincipal::Linux(principal) => principal,
            PlatformPrincipal::MacOs(_) => return Err(AuthorizationError::UnsupportedEvidence),
        };
        let Some(right) = request.asked.right() else {
            return Ok(());
        };
        let (key, value) = request.asked.detail();
        let decision = self
            .authority
            .check(
                Subject {
                    pidfd: principal.process_handle(),
                    uid: principal.effective_uid().as_raw(),
                },
                right.name(),
                &[(key, value.as_str())],
                request.evidence.interaction,
            )
            .map_err(|error| match error {
                AuthorityError::Cancelled(_) => AuthorizationError::Cancelled,
                AuthorityError::Absent
                | AuthorityError::NoDecision { .. }
                | AuthorityError::UidOutOfRange(_)
                | AuthorityError::Bus(_) => AuthorizationError::PolicyUnavailable {
                    detail: error.to_string(),
                },
            })?;
        match decision {
            Decision::Authorized { by_administrator } => {
                tracing::info!(
                    right = right.name(),
                    uid = principal.effective_uid().as_raw(),
                    by_administrator,
                    "polkit authorized"
                );
                Ok(())
            }
            Decision::InteractionRequired => Err(AuthorizationError::InteractionRequired),
            Decision::NotAuthorized => Err(AuthorizationError::Denied),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use sesame_storage_types::v1::authorization::{
        AuthorizationEvidence, AuthorizationExternalFormBytes,
    };
    use sesame_storage_types::v1::plan::AuthorizationRequirement;
    use sesame_types::v1::{AuthorizationRight, CANONICAL_WORKSPACE_MOUNT};

    use super::*;
    use crate::v1::authentication::context::AuthenticatedClient;
    use crate::v1::authentication::{AuthorizationAsk, INSTALLATION_DETAIL, WORKSPACE_DETAIL};

    /// One question the authorizer put to polkit.
    #[derive(Debug, Clone, PartialEq, Eq)]
    struct Asked {
        action: String,
        uid: u32,
        details: Vec<(String, String)>,
        interaction: AuthorizationInteraction,
    }

    /// Answers every question with one queued outcome and records it.
    struct RecordingAuthority {
        answer: fn() -> Result<Decision, AuthorityError>,
        asked: Mutex<Vec<Asked>>,
    }

    impl RecordingAuthority {
        fn answering(answer: fn() -> Result<Decision, AuthorityError>) -> Self {
            Self {
                answer,
                asked: Mutex::new(Vec::new()),
            }
        }
    }

    impl Authority for &RecordingAuthority {
        fn check(
            &self,
            subject: Subject<'_>,
            action: &str,
            details: &[(&str, &str)],
            interaction: AuthorizationInteraction,
        ) -> Result<Decision, AuthorityError> {
            self.asked.lock().unwrap().push(Asked {
                action: action.to_owned(),
                uid: subject.uid,
                details: details
                    .iter()
                    .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
                    .collect(),
                interaction,
            });
            (self.answer)()
        }
    }

    #[expect(
        clippy::unnecessary_wraps,
        reason = "an answer the recording authority gives, of the type every answer has"
    )]
    fn authorized() -> Result<Decision, AuthorityError> {
        Ok(Decision::Authorized {
            by_administrator: true,
        })
    }

    fn decide(
        authority: &RecordingAuthority,
        principal: &AuthenticatedClient,
        requirement: AuthorizationRequirement,
        evidence: &AuthorizationEvidence,
    ) -> Result<(), AuthorizationError> {
        ask(
            authority,
            principal,
            AuthorizationAsk::Workspace(requirement),
            evidence,
        )
    }

    fn ask(
        authority: &RecordingAuthority,
        principal: &AuthenticatedClient,
        asked: AuthorizationAsk,
        evidence: &AuthorizationEvidence,
    ) -> Result<(), AuthorizationError> {
        LinuxOperationAuthorizer::new(authority).authorize(OperationAuthorization {
            principal,
            asked,
            evidence,
        })
    }

    fn interactive() -> AuthorizationEvidence {
        AuthorizationEvidence {
            proof: None,
            interaction: AuthorizationInteraction::Allowed,
        }
    }

    #[test]
    fn apple_proof_is_rejected_for_every_class_without_asking() {
        let authority = RecordingAuthority::answering(authorized);
        let principal = AuthenticatedClient::unix_peer(1000, 1000, &[], 1);
        let evidence = AuthorizationEvidence {
            proof: Some(AuthorizationExternalFormBytes::new([1; 32])),
            interaction: AuthorizationInteraction::Allowed,
        };
        for requirement in [
            AuthorizationRequirement::None,
            AuthorizationRequirement::Administrative,
            AuthorizationRequirement::Destructive,
        ] {
            assert_eq!(
                decide(&authority, &principal, requirement, &evidence),
                Err(AuthorizationError::UnsupportedEvidence)
            );
        }
        assert!(authority.asked.lock().unwrap().is_empty());
    }

    #[test]
    fn apple_principal_is_rejected() {
        let authority = RecordingAuthority::answering(authorized);
        assert_eq!(
            decide(
                &authority,
                &AuthenticatedClient::test_default(),
                AuthorizationRequirement::Administrative,
                &interactive()
            ),
            Err(AuthorizationError::UnsupportedEvidence)
        );
        assert!(authority.asked.lock().unwrap().is_empty());
    }

    #[test]
    fn no_requirement_asks_nothing() {
        let authority = RecordingAuthority::answering(authorized);
        let principal = AuthenticatedClient::unix_peer(4242, 4242, &[], 1);
        assert_eq!(
            decide(
                &authority,
                &principal,
                AuthorizationRequirement::None,
                &AuthorizationEvidence::default()
            ),
            Ok(())
        );
        assert!(authority.asked.lock().unwrap().is_empty());
    }

    /// Each class asks polkit for its right's action, about the admitted
    /// uid, naming the workspace, with the interaction the request allows.
    #[test]
    fn each_class_asks_for_its_rights_action_about_the_admitted_process() {
        for (requirement, right, evidence) in [
            (
                AuthorizationRequirement::Administrative,
                AuthorizationRight::Administrative,
                interactive(),
            ),
            (
                AuthorizationRequirement::Destructive,
                AuthorizationRight::Destructive,
                AuthorizationEvidence::default(),
            ),
        ] {
            let authority = RecordingAuthority::answering(authorized);
            let principal = AuthenticatedClient::unix_peer(1000, 1000, &[27], 41);
            assert_eq!(
                decide(&authority, &principal, requirement, &evidence),
                Ok(())
            );
            assert_eq!(
                *authority.asked.lock().unwrap(),
                [Asked {
                    action: right.name().to_owned(),
                    uid: 1000,
                    details: vec![(
                        WORKSPACE_DETAIL.to_owned(),
                        CANONICAL_WORKSPACE_MOUNT.to_owned()
                    )],
                    interaction: evidence.interaction,
                }]
            );
        }
    }

    /// An audit enrollment asks polkit for its own action, about the
    /// admitted uid, naming the installation it enrols and not the
    /// workspace.
    #[test]
    fn an_audit_enrollment_asks_for_its_own_action_naming_the_installation() {
        let authority = RecordingAuthority::answering(authorized);
        let principal = AuthenticatedClient::unix_peer(1000, 1000, &[], 41);
        let installation = uuid::Uuid::from_u128(7);
        assert_eq!(
            ask(
                &authority,
                &principal,
                AuthorizationAsk::AuditEnrollment { installation },
                &interactive()
            ),
            Ok(())
        );
        assert_eq!(
            *authority.asked.lock().unwrap(),
            [Asked {
                action: AuthorizationRight::AuditEnrollment.name().to_owned(),
                uid: 1000,
                details: vec![(INSTALLATION_DETAIL.to_owned(), installation.to_string())],
                interaction: AuthorizationInteraction::Allowed,
            }]
        );
    }

    #[test]
    fn root_is_asked_about_like_any_other_uid() {
        let authority = RecordingAuthority::answering(|| Ok(Decision::NotAuthorized));
        let root = AuthenticatedClient::unix_peer(0, 0, &[0], 1);
        assert_eq!(
            decide(
                &authority,
                &root,
                AuthorizationRequirement::Administrative,
                &interactive()
            ),
            Err(AuthorizationError::Denied)
        );
        assert_eq!(authority.asked.lock().unwrap().len(), 1);
    }

    #[test]
    fn each_decision_is_its_own_outcome() {
        let principal = AuthenticatedClient::unix_peer(1000, 1000, &[], 1);
        for (answer, expected) in [
            (
                authorized as fn() -> Result<Decision, AuthorityError>,
                Ok(()),
            ),
            (
                || {
                    Ok(Decision::Authorized {
                        by_administrator: false,
                    })
                },
                Ok(()),
            ),
            (
                || Ok(Decision::InteractionRequired),
                Err(AuthorizationError::InteractionRequired),
            ),
            (
                || Ok(Decision::NotAuthorized),
                Err(AuthorizationError::Denied),
            ),
            (
                || Err(AuthorityError::Cancelled("dismissed".to_owned())),
                Err(AuthorizationError::Cancelled),
            ),
        ] {
            assert_eq!(
                decide(
                    &RecordingAuthority::answering(answer),
                    &principal,
                    AuthorizationRequirement::Administrative,
                    &interactive()
                ),
                expected
            );
        }
    }

    /// polkit absent, undecided, unreachable, or unable to name the
    /// subject: no decision, refused, never allowed.
    #[test]
    fn an_authority_that_reached_no_decision_refuses() {
        let principal = AuthenticatedClient::unix_peer(1000, 1000, &[], 1);
        for answer in [
            (|| Err(AuthorityError::Absent)) as fn() -> Result<Decision, AuthorityError>,
            || {
                Err(AuthorityError::NoDecision {
                    name: "Failed",
                    detail: "x".to_owned(),
                })
            },
            || Err(AuthorityError::UidOutOfRange(u32::MAX)),
            || Err(AuthorityError::Bus(zbus::Error::InvalidReply)),
        ] {
            assert!(matches!(
                decide(
                    &RecordingAuthority::answering(answer),
                    &principal,
                    AuthorizationRequirement::Destructive,
                    &interactive()
                ),
                Err(AuthorizationError::PolicyUnavailable { .. })
            ));
        }
    }
}
