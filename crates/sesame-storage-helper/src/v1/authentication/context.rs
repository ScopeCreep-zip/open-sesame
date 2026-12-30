//! Authenticated principals.
//!
//! Two projections with different lifetimes and authority:
//!
//! - [`AuthenticatedClient`]: the live principal of one admitted
//!   connection, built only by a platform transport from evidence
//!   captured before any request byte is decoded. It owns prepared
//!   plans and is never persisted.
//! - [`RecoveryPrincipal`]: the durable minimum identity recorded in
//!   operation intent. It authorizes resuming exact persisted intent
//!   across client exit, helper restart, and reboot, and deliberately
//!   excludes ephemeral bindings (audit session, pidfs process).
//!
//! Platform evidence:
//!
//! - macOS: effective UID/GID and audit session from the public
//!   `xpc_connection_get_euid`/`_egid`/`_asid` accessors; exact Team ID
//!   and signing identifier from message-scoped Security.framework
//!   validation of the generated requirement.
//! - Linux: effective UID/GID and supplementary groups captured by the
//!   kernel at `connect()` (`SO_PEERCRED`, `SO_PEERGROUPS`), the
//!   connector's pidfd (`SO_PEERPIDFD`), kept for the connection's life as
//!   the subject polkit decides about, and its pidfs identity. Linux
//!   attests no executable identity; authorization is polkit's.
//!
//! Request payloads never contribute identity. Fields are private and
//! production constructors are crate-private to the admission paths.

use std::fmt;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use sesame_storage_engine::v1::authentication::AuthenticatedClient as EngineClient;
use sesame_storage_types::v1::authorization::principal::{
    AppleCodeIdentity, GroupId, PrincipalMismatch, RecoveryIdentity, RecoveryPrincipal, UserId,
};
#[cfg(test)]
use sesame_storage_types::v1::authorization::principal::{
    RecoveryPrincipalMismatch, SigningIdentifier, TeamIdentifier,
};
use std::any::Any;
use std::sync::Arc;

// ============================================================================
// Evidence components
// ============================================================================

/// Evidence that failed validation during admission.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AdmissionEvidenceError {
    /// `au_asid_t` `AU_DEFAUDITSID` (0), `AU_ASSIGN_ASID` (-1), or any
    /// other non-positive value is not an established audit session
    /// (`bsm/audit.h`).
    #[error("audit session {0} is not an established session")]
    InvalidAuditSession(i32),
    /// pidfs never assigns inode 0 (`fs/pidfs.c`: allocation starts at 1).
    #[error("pidfs inode 0 is not a process identity")]
    InvalidPidfsInode,
}

/// Established macOS audit session (`au_asid_t`, a `pid_t`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AuditSessionId(i32);

impl AuditSessionId {
    /// Validate the value returned by `xpc_connection_get_asid`.
    ///
    /// # Errors
    ///
    /// Rejects every value that is not a positive, established session.
    pub fn from_xpc_asid(value: i32) -> Result<Self, AdmissionEvidenceError> {
        if value > 0 {
            Ok(Self(value))
        } else {
            Err(AdmissionEvidenceError::InvalidAuditSession(value))
        }
    }

    #[must_use]
    pub const fn as_raw(self) -> i32 {
        self.0
    }
}

/// pidfs process identity within the current boot: the inode number of
/// a pidfd for the connecting process. On 64-bit Linux each `struct
/// pid` receives a unique inode number per boot, so equality means the
/// same process with no PID-reuse ambiguity. Boot-local: never
/// persisted and never recovery authority.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PidfsProcessIdentity {
    boot_local_inode: u64,
}

impl PidfsProcessIdentity {
    /// # Errors
    ///
    /// Rejects inode 0.
    pub fn from_pidfs_inode(inode: u64) -> Result<Self, AdmissionEvidenceError> {
        if inode == 0 {
            Err(AdmissionEvidenceError::InvalidPidfsInode)
        } else {
            Ok(Self {
                boot_local_inode: inode,
            })
        }
    }

    #[must_use]
    pub const fn boot_local_inode(self) -> u64 {
        self.boot_local_inode
    }
}

/// What binds a prepared plan to the requester that prepared it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PlanBinding {
    /// macOS audit session at connection establishment.
    AppleAuditSession(AuditSessionId),
    /// Linux connecting process within the current boot. Reconnects by
    /// the same process remain bound; another process is not.
    LinuxProcess(PidfsProcessIdentity),
}

// ============================================================================
// Live principal
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MacOsPrincipal {
    code: AppleCodeIdentity,
    effective_uid: UserId,
    effective_gid: GroupId,
    audit_session: AuditSessionId,
}

#[derive(Debug, Clone)]
pub struct LinuxPrincipal {
    effective_uid: UserId,
    effective_gid: GroupId,
    /// Sorted, de-duplicated supplementary groups (distinct from the
    /// effective GID, which is kept separately).
    supplementary_groups: Box<[GroupId]>,
    process: PidfsProcessIdentity,
    /// The connector's pidfd, shared with the admission that verified it.
    process_handle: Arc<OwnedFd>,
}

/// Equality is of the kernel's facts. The handle is not compared: it is
/// the descriptor of the process `process` names, and two descriptors of
/// one process differ in number.
impl PartialEq for LinuxPrincipal {
    fn eq(&self, other: &Self) -> bool {
        let Self {
            effective_uid,
            effective_gid,
            supplementary_groups,
            process,
            process_handle: _,
        } = self;
        *effective_uid == other.effective_uid
            && *effective_gid == other.effective_gid
            && *supplementary_groups == other.supplementary_groups
            && *process == other.process
    }
}

impl Eq for LinuxPrincipal {}

impl LinuxPrincipal {
    /// The connector's pidfd: polkit's subject.
    #[must_use]
    pub fn process_handle(&self) -> BorrowedFd<'_> {
        self.process_handle.as_fd()
    }

    /// The connector's effective uid at `connect()`.
    #[must_use]
    pub const fn effective_uid(&self) -> UserId {
        self.effective_uid
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlatformPrincipal {
    MacOs(MacOsPrincipal),
    Linux(LinuxPrincipal),
}

/// Immutable principal of one admitted connection.
///
/// Persist only the recovery projection:
///
/// ```
/// use sesame_storage_helper::v1::authentication::context::AuthenticatedClient;
/// use sesame_storage_types::v1::authorization::principal::RecoveryPrincipal;
/// fn durable<T: sesame_types::v1::exact::Encode + sesame_types::v1::exact::Decode>() {}
/// durable::<RecoveryPrincipal>();
/// let _: fn(&AuthenticatedClient) -> RecoveryPrincipal = AuthenticatedClient::recovery_principal;
/// ```
///
/// A derived record cannot encode live authority, even under an alias:
///
/// ```compile_fail,E0277
/// use sesame_storage_helper::v1::authentication::context::AuthenticatedClient as Owner;
/// #[derive(dcbor::CBORBoundedEncodable)]
/// struct Record { #[cbor(n = 0)] owner: Owner }
/// ```
///
/// Decoding a record cannot create an admitted principal either:
///
/// ```compile_fail,E0277
/// use sesame_storage_helper::v1::authentication::context::AuthenticatedClient as Owner;
/// #[derive(dcbor::CBORBoundedDecodable)]
/// struct Record { #[cbor(n = 0)] owner: Owner }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedClient {
    platform: PlatformPrincipal,
}

// A codec implementation adds a second candidate for the inferred marker.
// Type checking sees aliases and macro expansions in every build profile.
const _: () = {
    trait LiveOnly<Marker> {
        const CHECK: () = ();
    }
    struct Encodable;
    struct Decodable;
    impl<T> LiveOnly<()> for T {}
    impl<T: sesame_types::v1::exact::Encode> LiveOnly<Encodable> for T {}
    impl<T: sesame_types::v1::exact::Decode> LiveOnly<Decodable> for T {}

    const _: () = <AuthenticatedClient as LiveOnly<_>>::CHECK;
};

impl AuthenticatedClient {
    /// Principal of a macOS connection whose every message passed the
    /// peer requirement and Security.framework validation.
    #[cfg(any(target_os = "macos", test))]
    pub(crate) const fn from_macos_admission(
        code: AppleCodeIdentity,
        effective_uid: UserId,
        group: GroupId,
        audit_session: AuditSessionId,
    ) -> Self {
        Self {
            platform: PlatformPrincipal::MacOs(MacOsPrincipal {
                code,
                effective_uid,
                effective_gid: group,
                audit_session,
            }),
        }
    }

    /// Principal of a Linux connection from connect-time kernel
    /// credentials, the connector's pidfd and its pidfs identity.
    pub(crate) fn from_linux_admission(
        effective_uid: UserId,
        group: GroupId,
        mut supplementary_groups: Vec<GroupId>,
        process: PidfsProcessIdentity,
        process_handle: Arc<OwnedFd>,
    ) -> Self {
        supplementary_groups.sort_unstable();
        supplementary_groups.dedup();
        Self {
            platform: PlatformPrincipal::Linux(LinuxPrincipal {
                effective_uid,
                effective_gid: group,
                supplementary_groups: supplementary_groups.into_boxed_slice(),
                process,
                process_handle,
            }),
        }
    }

    #[must_use]
    pub const fn platform(&self) -> &PlatformPrincipal {
        &self.platform
    }

    #[must_use]
    pub const fn effective_uid(&self) -> UserId {
        match &self.platform {
            PlatformPrincipal::MacOs(principal) => principal.effective_uid,
            PlatformPrincipal::Linux(principal) => principal.effective_uid,
        }
    }

    #[must_use]
    pub const fn effective_gid(&self) -> GroupId {
        match &self.platform {
            PlatformPrincipal::MacOs(principal) => principal.effective_gid,
            PlatformPrincipal::Linux(principal) => principal.effective_gid,
        }
    }

    /// Supplementary groups; macOS admission captures none.
    #[must_use]
    pub fn supplementary_groups(&self) -> &[GroupId] {
        match &self.platform {
            PlatformPrincipal::MacOs(_) => &[],
            PlatformPrincipal::Linux(principal) => &principal.supplementary_groups,
        }
    }

    /// Validated Apple code identity, if any.
    #[must_use]
    pub const fn apple_code(&self) -> Option<&AppleCodeIdentity> {
        match &self.platform {
            PlatformPrincipal::MacOs(principal) => Some(&principal.code),
            PlatformPrincipal::Linux(_) => None,
        }
    }

    #[must_use]
    pub const fn plan_binding(&self) -> PlanBinding {
        match &self.platform {
            PlatformPrincipal::MacOs(principal) => {
                PlanBinding::AppleAuditSession(principal.audit_session)
            }
            PlatformPrincipal::Linux(principal) => PlanBinding::LinuxProcess(principal.process),
        }
    }

    /// Exact owner equality required to reserve a prepared plan.
    ///
    /// Destructures every field so adding one fails compilation until
    /// its matching policy is chosen.
    ///
    /// # Errors
    ///
    /// Returns the first differing component.
    pub fn matches_prepared_plan_owner(&self, current: &Self) -> Result<(), PrincipalMismatch> {
        match (&self.platform, &current.platform) {
            (PlatformPrincipal::MacOs(owner), PlatformPrincipal::MacOs(current)) => {
                let MacOsPrincipal {
                    code,
                    effective_uid,
                    effective_gid,
                    audit_session,
                } = owner;
                ensure(*code == current.code, PrincipalMismatch::Code)?;
                ensure(
                    *effective_uid == current.effective_uid,
                    PrincipalMismatch::EffectiveUid,
                )?;
                ensure(
                    *effective_gid == current.effective_gid,
                    PrincipalMismatch::EffectiveGid,
                )?;
                ensure(
                    *audit_session == current.audit_session,
                    PrincipalMismatch::PlanBinding,
                )
            }
            (PlatformPrincipal::Linux(owner), PlatformPrincipal::Linux(current)) => {
                let LinuxPrincipal {
                    effective_uid,
                    effective_gid,
                    supplementary_groups,
                    process,
                    process_handle: _,
                } = owner;
                ensure(
                    *effective_uid == current.effective_uid,
                    PrincipalMismatch::EffectiveUid,
                )?;
                ensure(
                    *effective_gid == current.effective_gid,
                    PrincipalMismatch::EffectiveGid,
                )?;
                ensure(
                    *supplementary_groups == current.supplementary_groups,
                    PrincipalMismatch::SupplementaryGroups,
                )?;
                ensure(*process == current.process, PrincipalMismatch::PlanBinding)
            }
            (PlatformPrincipal::MacOs(_), PlatformPrincipal::Linux(_))
            | (PlatformPrincipal::Linux(_), PlatformPrincipal::MacOs(_)) => {
                Err(PrincipalMismatch::Platform)
            }
        }
    }

    /// The durable identity recorded in operation intent.
    #[must_use]
    pub fn recovery_principal(&self) -> RecoveryPrincipal {
        match &self.platform {
            PlatformPrincipal::MacOs(principal) => RecoveryPrincipal::MacOs {
                code: principal.code.clone(),
                effective_uid: principal.effective_uid,
            },
            PlatformPrincipal::Linux(principal) => RecoveryPrincipal::Linux {
                effective_uid: principal.effective_uid,
            },
        }
    }

    /// Complete structured identity for privileged audit records.
    #[must_use]
    pub fn audit(&self) -> AuditPrincipal<'_> {
        AuditPrincipal(self)
    }
}

const fn ensure(condition: bool, mismatch: PrincipalMismatch) -> Result<(), PrincipalMismatch> {
    if condition { Ok(()) } else { Err(mismatch) }
}

/// Lossless audit rendering of an [`AuthenticatedClient`]: every fact its
/// admission captured. A Linux principal has no executable identity to
/// render, as the module states, so its rendering names none.
pub struct AuditPrincipal<'a>(&'a AuthenticatedClient);

impl fmt::Display for AuditPrincipal<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.0.platform {
            PlatformPrincipal::MacOs(principal) => write!(
                f,
                "macos team={} signing_id={} euid={} egid={} asid={}",
                principal.code.team_identifier().as_str(),
                principal.code.signing_identifier().as_str(),
                principal.effective_uid.as_raw(),
                principal.effective_gid.as_raw(),
                principal.audit_session.0,
            ),
            PlatformPrincipal::Linux(principal) => {
                write!(
                    f,
                    "linux euid={} egid={} groups=[",
                    principal.effective_uid.as_raw(),
                    principal.effective_gid.as_raw()
                )?;
                for (index, group) in principal.supplementary_groups.iter().enumerate() {
                    if index > 0 {
                        f.write_str(",")?;
                    }
                    write!(f, "{}", group.as_raw())?;
                }
                write!(
                    f,
                    "] boot_local_pidfs_inode={}",
                    principal.process.boot_local_inode
                )
            }
        }
    }
}

impl RecoveryIdentity for AuthenticatedClient {
    fn recovery_principal(&self) -> RecoveryPrincipal {
        AuthenticatedClient::recovery_principal(self)
    }
}

impl EngineClient for AuthenticatedClient {
    fn retained(&self) -> Arc<dyn EngineClient> {
        Arc::new(self.clone())
    }

    fn matches_prepared_plan_owner(
        &self,
        current: &dyn EngineClient,
    ) -> Result<(), PrincipalMismatch> {
        let current = current
            .as_any()
            .downcast_ref::<Self>()
            .ok_or(PrincipalMismatch::Platform)?;
        AuthenticatedClient::matches_prepared_plan_owner(self, current)
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

// ============================================================================
// Test constructors
// ============================================================================

#[cfg(test)]
impl AuthenticatedClient {
    pub(crate) fn test_default() -> Self {
        Self::from_macos_admission(
            AppleCodeIdentity::new(
                TeamIdentifier::new("TESTTEAM01").unwrap(),
                SigningIdentifier::new("zip.scopecreep.open-sesame.cli").unwrap(),
            ),
            UserId::new(501),
            GroupId::new(20),
            AuditSessionId::from_xpc_asid(100_001).unwrap(),
        )
    }

    /// A Linux principal of the given facts. Its handle is a descriptor of
    /// `/dev/null`: no test of a principal reaches polkit, which the
    /// authorizer's tests replace with a recording authority.
    pub(crate) fn unix_peer(uid: u32, gid: u32, supplementary: &[u32], inode: u64) -> Self {
        Self::from_linux_admission(
            UserId::new(uid),
            GroupId::new(gid),
            supplementary.iter().copied().map(GroupId::new).collect(),
            PidfsProcessIdentity::from_pidfs_inode(inode).unwrap(),
            Arc::new(OwnedFd::from(std::fs::File::open("/dev/null").unwrap())),
        )
    }

    pub(crate) fn with_uid(mut self, uid: u32) -> Self {
        match &mut self.platform {
            PlatformPrincipal::MacOs(principal) => principal.effective_uid = UserId::new(uid),
            PlatformPrincipal::Linux(principal) => principal.effective_uid = UserId::new(uid),
        }
        self
    }

    pub(crate) fn with_gid(mut self, gid: u32) -> Self {
        match &mut self.platform {
            PlatformPrincipal::MacOs(principal) => principal.effective_gid = GroupId::new(gid),
            PlatformPrincipal::Linux(principal) => principal.effective_gid = GroupId::new(gid),
        }
        self
    }

    pub(crate) fn with_session(mut self, session: i32) -> Self {
        if let PlatformPrincipal::MacOs(principal) = &mut self.platform {
            principal.audit_session = AuditSessionId::from_xpc_asid(session).unwrap();
        }
        self
    }

    pub(crate) fn with_identifier(mut self, identifier: &str) -> Self {
        if let PlatformPrincipal::MacOs(principal) = &mut self.platform {
            principal.code = AppleCodeIdentity::new(
                principal.code.team_identifier().clone(),
                SigningIdentifier::new(identifier).unwrap(),
            );
        }
        self
    }

    pub(crate) fn with_team(mut self, team: &str) -> Self {
        if let PlatformPrincipal::MacOs(principal) = &mut self.platform {
            principal.code = AppleCodeIdentity::new(
                TeamIdentifier::new(team).unwrap(),
                principal.code.signing_identifier().clone(),
            );
        }
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identical_principals_match() {
        let client = AuthenticatedClient::test_default();
        assert_eq!(client.matches_prepared_plan_owner(&client.clone()), Ok(()));
        let linux = AuthenticatedClient::unix_peer(1000, 1000, &[4], 7);
        assert_eq!(linux.matches_prepared_plan_owner(&linux.clone()), Ok(()));
    }

    #[test]
    fn each_macos_component_mismatch_is_reported() {
        let base = AuthenticatedClient::test_default();
        let cases = [
            (
                base.clone().with_identifier("zip.scopecreep.other"),
                PrincipalMismatch::Code,
            ),
            (
                base.clone().with_team("OTHERTEAM1"),
                PrincipalMismatch::Code,
            ),
            (base.clone().with_uid(502), PrincipalMismatch::EffectiveUid),
            (base.clone().with_gid(21), PrincipalMismatch::EffectiveGid),
            (base.clone().with_session(7), PrincipalMismatch::PlanBinding),
        ];
        for (current, expected) in cases {
            assert_eq!(base.matches_prepared_plan_owner(&current), Err(expected));
        }
    }

    #[test]
    fn each_linux_component_mismatch_is_reported() {
        let base = AuthenticatedClient::unix_peer(1000, 1000, &[4, 27], 41);
        let cases = [
            (
                AuthenticatedClient::unix_peer(1001, 1000, &[4, 27], 41),
                PrincipalMismatch::EffectiveUid,
            ),
            (
                AuthenticatedClient::unix_peer(1000, 1001, &[4, 27], 41),
                PrincipalMismatch::EffectiveGid,
            ),
            (
                AuthenticatedClient::unix_peer(1000, 1000, &[4], 41),
                PrincipalMismatch::SupplementaryGroups,
            ),
            (
                AuthenticatedClient::unix_peer(1000, 1000, &[4, 27], 42),
                PrincipalMismatch::PlanBinding,
            ),
        ];
        for (current, expected) in cases {
            assert_eq!(base.matches_prepared_plan_owner(&current), Err(expected));
        }
    }

    #[test]
    fn cross_platform_owner_never_matches() {
        let mac = AuthenticatedClient::test_default();
        let linux = AuthenticatedClient::unix_peer(501, 20, &[], 1);
        assert_eq!(
            mac.matches_prepared_plan_owner(&linux),
            Err(PrincipalMismatch::Platform)
        );
        assert_eq!(
            linux.matches_prepared_plan_owner(&mac),
            Err(PrincipalMismatch::Platform)
        );
    }

    #[test]
    fn same_linux_process_reconnecting_stays_bound() {
        let first = AuthenticatedClient::unix_peer(1000, 1000, &[27, 4], 41);
        let reconnected = AuthenticatedClient::unix_peer(1000, 1000, &[4, 27, 27], 41);
        assert_eq!(first.matches_prepared_plan_owner(&reconnected), Ok(()));
    }

    #[test]
    fn macos_recovery_requires_code_and_uid_but_not_session() {
        let persisted = AuthenticatedClient::test_default().recovery_principal();
        let current = AuthenticatedClient::test_default()
            .with_session(9)
            .with_gid(80);
        assert_eq!(persisted.admits(&current), Ok(()));
        assert_eq!(
            persisted.admits(
                &AuthenticatedClient::test_default().with_identifier("zip.scopecreep.other")
            ),
            Err(RecoveryPrincipalMismatch::Code)
        );
        assert_eq!(
            persisted.admits(&AuthenticatedClient::test_default().with_uid(0)),
            Err(RecoveryPrincipalMismatch::EffectiveUid)
        );
    }

    #[test]
    fn linux_recovery_requires_uid_only() {
        let persisted = AuthenticatedClient::unix_peer(1000, 1000, &[27], 41).recovery_principal();
        assert_eq!(
            persisted.admits(&AuthenticatedClient::unix_peer(1000, 27, &[], 99)),
            Ok(())
        );
        assert_eq!(
            persisted.admits(&AuthenticatedClient::unix_peer(1001, 1000, &[27], 41)),
            Err(RecoveryPrincipalMismatch::EffectiveUid)
        );
    }

    #[test]
    fn cross_platform_recovery_is_rejected() {
        let mac = AuthenticatedClient::test_default().recovery_principal();
        let linux = AuthenticatedClient::unix_peer(501, 20, &[], 1).recovery_principal();
        assert_eq!(
            mac.admits(&AuthenticatedClient::unix_peer(501, 20, &[], 1)),
            Err(RecoveryPrincipalMismatch::Platform)
        );
        assert_eq!(
            linux.admits(&AuthenticatedClient::test_default()),
            Err(RecoveryPrincipalMismatch::Platform)
        );
    }

    #[test]
    fn recovery_principal_persists_no_ephemeral_binding() {
        // `[1, {0: 1000}]`: the uid, and neither the groups nor the process.
        sesame_types::v1::exact::test_seams::vector(
            &AuthenticatedClient::unix_peer(1000, 1000, &[27], 41).recovery_principal(),
            &[0x82, 0x01, 0xa1, 0x00, 0x19, 0x03, 0xe8],
        );
        // A macOS principal's durable fields are these two: no audit session
        // is among them.
        let RecoveryPrincipal::MacOs {
            code: _,
            effective_uid,
        } = AuthenticatedClient::test_default().recovery_principal()
        else {
            panic!("a macOS admission's durable identity is macOS's");
        };
        assert_eq!(effective_uid, UserId::new(501));
    }

    #[test]
    fn audit_sessions_must_be_established() {
        assert_eq!(
            AuditSessionId::from_xpc_asid(0),
            Err(AdmissionEvidenceError::InvalidAuditSession(0))
        );
        assert_eq!(
            AuditSessionId::from_xpc_asid(-1),
            Err(AdmissionEvidenceError::InvalidAuditSession(-1))
        );
        assert_eq!(
            AuditSessionId::from_xpc_asid(-7),
            Err(AdmissionEvidenceError::InvalidAuditSession(-7))
        );
        assert_eq!(
            AuditSessionId::from_xpc_asid(100_001).map(AuditSessionId::as_raw),
            Ok(100_001)
        );
    }

    #[test]
    fn pidfs_inode_zero_is_rejected() {
        assert_eq!(
            PidfsProcessIdentity::from_pidfs_inode(0),
            Err(AdmissionEvidenceError::InvalidPidfsInode)
        );
    }

    #[test]
    fn audit_rendering_is_lossless() {
        let linux = AuthenticatedClient::unix_peer(1000, 1000, &[27, 4], 41);
        assert_eq!(
            linux.audit().to_string(),
            "linux euid=1000 egid=1000 groups=[4,27] boot_local_pidfs_inode=41"
        );
        assert_eq!(
            AuthenticatedClient::test_default().audit().to_string(),
            "macos team=TESTTEAM01 signing_id=zip.scopecreep.open-sesame.cli euid=501 egid=20 asid=100001"
        );
    }

    #[test]
    fn identifiers_are_validated() {
        assert!(SigningIdentifier::new("").is_err());
        assert!(SigningIdentifier::new("a\0b.c").is_err());
        assert!(TeamIdentifier::new("short").is_err());
        // One rule is held at construction and at decoding, where its
        // refusals are pinned beside the type.
        assert!(SigningIdentifier::new("bad..id").is_err());
    }

    #[test]
    fn supplementary_groups_are_normalized() {
        let client = AuthenticatedClient::unix_peer(1000, 1000, &[27, 4, 27, 1000], 3);
        assert_eq!(
            client.supplementary_groups(),
            &[GroupId::new(4), GroupId::new(27), GroupId::new(1000)]
        );
    }
}
