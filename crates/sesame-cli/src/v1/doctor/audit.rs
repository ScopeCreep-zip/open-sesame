//! The audit log's checkpoint custody: who holds the checkpoints, whether
//! the system journal witnesses them, and the configured floor.

use sesame_layout::v1::{AuditFile, Layout};
use sesame_profile::v1::audit::installed::JournalWitness;
use sesame_profile::v1::audit::provisioned;
use sesame_types::v1::exact::driver::Governance;
use sesame_types::v1::{AuditCustody, AuditCustodyFloor, CustodyHolder, Level, Minimum};

use super::{Check, Status};

const ID: &str = "audit.custody";
const CATEGORY: &str = "audit";

/// The verdict on custody by `holder`, with or without a journal witness,
/// under `floor`. `holder` is `None` before `sesame init`. What each
/// custody is and leaves undetected is `AuditCustody`'s statement.
///
/// The value is `key=value` fields: `holder`, `witness`, `floor`. A
/// custody below the floor fails with the line `AuditCustody::hold`
/// returns: the profile daemon does not open the audit log there. One that
/// leaves something undetected warns. The storage helper's passes.
fn verdict(
    holder: Option<CustodyHolder>,
    witnessed: bool,
    floor: &Minimum<AuditCustodyFloor>,
) -> Check {
    const EXPECTED: &str = "Expected: holder=helper. Warn: holder=account or holder=none. \
                            Fail: custody below the [global.audit] custody floor.";
    let witness = if witnessed { "journal" } else { "none" };
    let level = floor.level();
    let Some(holder) = holder else {
        return Check::new(
            ID,
            CATEGORY,
            Status::Warn,
            format!("holder=none witness={witness} floor={level}"),
            format!("{EXPECTED} Cause: no audit log is provisioned. Remediation: `sesame init`."),
        );
    };
    let standing = AuditCustody { holder, witnessed };
    let value = format!("holder={holder} witness={witness} floor={level}");
    if let Err(below) = standing.hold(floor) {
        return Check::new(ID, CATEGORY, Status::Fail, value, below);
    }
    match standing.undetected() {
        None => Check::new(
            ID,
            CATEGORY,
            Status::Pass,
            value,
            format!("{EXPECTED} {}", standing.held()),
        ),
        Some(undetected) => Check::new(
            ID,
            CATEGORY,
            Status::Warn,
            value,
            format!(
                "{EXPECTED} Cause: {} Impact: {undetected} Remediation: {}",
                standing.held(),
                AuditCustodyFloor::Require.remedy()
            ),
        ),
    }
}

async fn probe(owner: &Governance, layout: &Layout) -> anyhow::Result<Check> {
    use super::super::audit::READ;
    use provisioned::{AuditIo as _, Steps as _};
    let host = layout.clone();
    let (config, provisioned, witnessed) = READ
        .step()
        .blocking(move || {
            Ok((
                sesame_config::v1::load_config(&host)?.global.audit.custody,
                host.audit_file(AuditFile::Installation)?.try_exists()?,
                JournalWitness::available(&host)?,
            ))
        })
        .await?;
    let holder = if provisioned {
        let directory = READ.step().directory(layout).await?;
        super::super::audit::files(owner, &directory)
            .load_trust()
            .await?
            .map(|trust| trust.custodian)
    } else {
        None
    };
    Ok(verdict(holder, witnessed, &config))
}

/// `audit.custody`.
pub(super) async fn check(owner: &Governance, layout: &Layout) -> Check {
    probe(owner, layout)
        .await
        .unwrap_or_else(|error| Check::probe_failed(ID, CATEGORY, &error))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The helper passes under every floor. The account warns where the
    /// floor accepts it and fails with the floor's own line where it does
    /// not. No provisioned log warns.
    #[test]
    fn custody_is_judged_by_its_holder_its_witness_and_the_floor() {
        use AuditCustodyFloor::{Prefer, Require, Witnessed};
        use CustodyHolder::{Account, Helper};
        let status =
            |holder, witnessed, floor| verdict(holder, witnessed, &Minimum::from(floor)).status;
        for floor in [Prefer, Witnessed, Require] {
            assert_eq!(status(Some(Helper), false, floor), Status::Pass);
            assert_eq!(status(None, true, floor), Status::Warn);
        }
        assert_eq!(status(Some(Account), true, Prefer), Status::Warn);
        assert_eq!(status(Some(Account), false, Prefer), Status::Warn);
        assert_eq!(status(Some(Account), true, Witnessed), Status::Warn);
        assert_eq!(status(Some(Account), false, Witnessed), Status::Fail);
        assert_eq!(status(Some(Account), true, Require), Status::Fail);

        let mut floor = Minimum::default();
        floor.raise(
            std::path::Path::new("/etc/pds/policy.toml"),
            &Minimum::from(Require),
        );
        let refused = verdict(Some(Account), false, &floor);
        assert_eq!(refused.value, "holder=account witness=none floor=require");
        assert_eq!(
            refused.description,
            "Policy: [global.audit] custody=require. Source: /etc/pds/policy.toml. Cause: The \
             account holds the audit checkpoints. The account is their only witness. \
             Remediation: Install the storage helper and run `sesame audit adopt-helper`."
        );
        let kept = verdict(Some(Account), true, &Minimum::from(Prefer));
        assert_eq!(
            kept.description,
            "Expected: holder=helper. Warn: holder=account or holder=none. Fail: custody below \
             the [global.audit] custody floor. Cause: The account holds the audit checkpoints. \
             The system journal witnesses each. Impact: A process of the account rewrites the \
             audit records the system journal has not yet witnessed, undetected. Remediation: \
             Install the storage helper and run `sesame audit adopt-helper`."
        );
    }

    /// The probe reads the layout's own files: nothing provisioned, then a
    /// trust recorded from the account's custody, then a floor the policy
    /// raises above it.
    #[tokio::test]
    async fn the_probe_reads_the_recorded_trust_and_the_configured_floor() {
        use sesame_platform_unix::v1::test_seams::CustodyRoot;
        use sesame_profile::v1::audit::installed::enroll_account;
        use sesame_types::v1::AuditHash;

        let root = CustodyRoot::new();
        let layout = Layout::under(root.path());
        layout.bootstrap().unwrap();
        let owner = std::sync::Arc::new(Governance::start());
        let before = check(&owner, &layout).await;
        assert_eq!(before.status, Status::Warn, "{before:?}");
        assert!(before.value.starts_with("holder=none"), "{before:?}");

        let directory = std::sync::Arc::new(provisioned::directory(&layout).unwrap());
        let files = crate::v1::audit::files(&owner, &directory);
        let enrollment = files
            .provision(
                AuditHash::Blake3,
                sesame_types::v1::InstallationUuid::from_uuid(uuid::Uuid::new_v4()),
                None,
            )
            .await
            .unwrap();
        let trust = enroll_account(&owner, &files.io, &directory, &enrollment)
            .await
            .unwrap();
        files.record_trust(&enrollment, trust).await.unwrap();
        let kept = check(&owner, &layout).await;
        assert_eq!(owner.active(), 0);
        assert_eq!(kept.status, Status::Warn, "{kept:?}");
        assert_eq!(kept.value, "holder=account witness=none floor=prefer");

        let policy = layout.system_policy_file().unwrap();
        root.publish_configuration(policy, b"[global.audit]\ncustody = \"require\"\n");
        let refused = check(&owner, &layout).await;
        assert_eq!(refused.status, Status::Fail, "{refused:?}");
        assert!(
            refused
                .description
                .contains(&format!("Source: {}.", policy.display())),
            "{refused:?}"
        );
    }
}
