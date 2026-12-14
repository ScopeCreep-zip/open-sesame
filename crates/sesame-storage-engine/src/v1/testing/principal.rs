//! Engine-only principal fixtures; never linked into installed admission.

use std::any::Any;
use std::sync::Arc;

use crate::v1::authentication::AuthenticatedClient;
use sesame_storage_types::v1::authorization::principal::{
    AppleCodeIdentity, GroupId, PrincipalMismatch, RecoveryIdentity, RecoveryPrincipal,
    SigningIdentifier, TeamIdentifier, UserId,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TestPrincipal {
    recovery: RecoveryPrincipal,
    gid: GroupId,
    groups: Vec<GroupId>,
    binding: u64,
}

impl TestPrincipal {
    pub(crate) fn test_default() -> Self {
        Self {
            recovery: RecoveryPrincipal::MacOs {
                code: AppleCodeIdentity::new(
                    TeamIdentifier::new("TESTTEAM01").unwrap(),
                    SigningIdentifier::new("zip.scopecreep.open-sesame.cli").unwrap(),
                ),
                effective_uid: UserId::new(501),
            },
            gid: GroupId::new(20),
            groups: Vec::new(),
            binding: 100_001,
        }
    }

    pub(crate) fn unix_peer(uid: u32, gid: u32, groups: &[u32], inode: u64) -> Self {
        assert_ne!(inode, 0);
        let mut groups: Vec<_> = groups.iter().copied().map(GroupId::new).collect();
        groups.sort_unstable();
        groups.dedup();
        Self {
            recovery: RecoveryPrincipal::Linux {
                effective_uid: UserId::new(uid),
            },
            gid: GroupId::new(gid),
            groups,
            binding: inode,
        }
    }

    pub(crate) fn with_uid(mut self, uid: u32) -> Self {
        match &mut self.recovery {
            RecoveryPrincipal::MacOs { effective_uid, .. }
            | RecoveryPrincipal::Linux { effective_uid } => {
                *effective_uid = UserId::new(uid);
            }
        }
        self
    }

    pub(crate) fn with_session(mut self, session: i32) -> Self {
        assert!(session > 0);
        self.binding = u64::try_from(session).unwrap();
        self
    }

    pub(crate) fn with_identifier(mut self, identifier: &str) -> Self {
        if let RecoveryPrincipal::MacOs { code, .. } = &mut self.recovery {
            *code = AppleCodeIdentity::new(
                code.team_identifier().clone(),
                SigningIdentifier::new(identifier).unwrap(),
            );
        }
        self
    }

    pub(crate) fn recovery_principal(&self) -> RecoveryPrincipal {
        self.recovery.clone()
    }
}

impl RecoveryIdentity for TestPrincipal {
    fn recovery_principal(&self) -> RecoveryPrincipal {
        self.recovery.clone()
    }
}

impl AuthenticatedClient for TestPrincipal {
    fn retained(&self) -> Arc<dyn AuthenticatedClient> {
        Arc::new(self.clone())
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
    fn matches_prepared_plan_owner(
        &self,
        current: &dyn AuthenticatedClient,
    ) -> Result<(), PrincipalMismatch> {
        let current = current
            .as_any()
            .downcast_ref::<Self>()
            .ok_or(PrincipalMismatch::Platform)?;
        match (&self.recovery, &current.recovery) {
            (
                RecoveryPrincipal::MacOs {
                    code,
                    effective_uid,
                },
                RecoveryPrincipal::MacOs {
                    code: other_code,
                    effective_uid: other_uid,
                },
            ) => {
                if code != other_code {
                    return Err(PrincipalMismatch::Code);
                }
                if effective_uid != other_uid {
                    return Err(PrincipalMismatch::EffectiveUid);
                }
            }
            (
                RecoveryPrincipal::Linux { effective_uid },
                RecoveryPrincipal::Linux {
                    effective_uid: other_uid,
                },
            ) => {
                if effective_uid != other_uid {
                    return Err(PrincipalMismatch::EffectiveUid);
                }
            }
            _ => return Err(PrincipalMismatch::Platform),
        }
        if self.gid != current.gid {
            return Err(PrincipalMismatch::EffectiveGid);
        }
        if self.groups != current.groups {
            return Err(PrincipalMismatch::SupplementaryGroups);
        }
        if self.binding != current.binding {
            return Err(PrincipalMismatch::PlanBinding);
        }
        Ok(())
    }
}
