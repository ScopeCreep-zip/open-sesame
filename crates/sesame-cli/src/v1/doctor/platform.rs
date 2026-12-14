//! Platform checks — kernel version and the sandbox protections it
//! enforces, the architecture, ptrace scope, the user-namespace controls,
//! session type, input group membership.

use anyhow::Context;
use sesame_layout::v1::Layout;

use super::probe;
use super::{Check, Status};

const CATEGORY: &str = "platform";

/// The running kernel's release (`uname(2)`).
pub(super) fn kernel_release() -> anyhow::Result<String> {
    rustix::system::uname()
        .release()
        .to_str()
        .map(str::to_owned)
        .context("kernel release is not UTF-8")
}

/// The verdict on a kernel that does not enforce `gaps`, under the floor
/// `require` (`[global.sandbox] require`): failing below the floor (the
/// daemons refuse to start), a warning naming each protection the kernel
/// lacks (the daemons run without them), passing when it lacks none.
#[cfg(target_os = "linux")]
fn landlock_verdict(
    gaps: &[sesame_types::v1::SandboxProtection],
    require: &[sesame_types::v1::SandboxProtection],
) -> (Status, String) {
    use sesame_types::v1::SandboxProtection;
    let below = sesame_types::v1::below_floor(require, gaps);
    if !below.is_empty() {
        let floor = require
            .iter()
            .map(|p| p.name())
            .collect::<Vec<_>>()
            .join(", ");
        return (
            Status::Fail,
            format!(
                "below the configured sandbox floor ([global.sandbox] require = {floor}); \
                 the daemons refuse to start: {}",
                SandboxProtection::describe(&below)
            ),
        );
    }
    match gaps.first() {
        None => (
            Status::Pass,
            "the kernel enforces every sandbox protection".to_owned(),
        ),
        Some(SandboxProtection::Filesystem) => (
            Status::Warn,
            format!(
                "the kernel has no Landlock: the daemons run confined by seccomp alone, \
                 without {}; [global.sandbox] require makes a protection a floor",
                SandboxProtection::describe(gaps)
            ),
        ),
        Some(_) => (
            Status::Warn,
            format!(
                "the daemons run without what this kernel lacks: {}; \
                 [global.sandbox] require makes a protection a floor",
                SandboxProtection::describe(gaps)
            ),
        ),
    }
}

/// The kernel release and the daemons' sandbox on it
/// (`sesame_platform_linux::v1::sandbox::kernel_gaps`, asked of the kernel,
/// not inferred from the release) under the configured floor: the value is
/// the release and the Landlock enforcement every sandboxed daemon reports
/// (`landlock_verdict` judges every gap). `memfd_secret` is the memory
/// category's check.
fn kernel_check(layout: &Layout) -> anyhow::Result<Check> {
    let release = kernel_release()?;
    #[cfg(target_os = "linux")]
    let (status, value, description) = {
        let config =
            sesame_config::v1::load_config(layout).context("cannot read the sandbox floor")?;
        let gaps = sesame_platform_linux::v1::sandbox::kernel_gaps();
        let (status, description) = landlock_verdict(&gaps, &config.global.sandbox.require);
        let enforcement = sesame_platform_linux::v1::sandbox::landlock_enforcement(&gaps);
        (
            status,
            format!("{release}, Landlock {enforcement}"),
            description,
        )
    };
    #[cfg(not(target_os = "linux"))]
    let (status, value, description) = {
        let _ = layout;
        (
            Status::Warn,
            release,
            "this platform has no Landlock; the daemons run without it".to_owned(),
        )
    };
    Ok(Check::new(
        "platform.kernel",
        CATEGORY,
        status,
        value,
        description,
    ))
}

fn ptrace_check(layout: &Layout) -> anyhow::Result<Check> {
    // Scope 3 alone refuses an attach whatever the daemon's user
    // namespace. Under any other, and without Yama, the kernel's own
    // check decides for each daemon (not dumpable, in the initial user
    // namespace), which sandbox.<daemon>.process reports: the scope is a
    // condition of the host, and no value of it is a finding by itself.
    let below = "an attach to a daemon is refused by the kernel's own check where the daemon is \
                 not dumpable and runs in the initial user namespace; sandbox.<daemon>.process \
                 reports each daemon";
    let (value, description) =
        match probe::proc_file(layout, "sys/kernel/yama/ptrace_scope")?.as_deref() {
            None => ("Yama LSM not enabled", below),
            Some(raw) => match raw.trim() {
                "0" => ("0 (a process attaches to others of its user)", below),
                "1" => (
                    "1 (a process attaches to its descendants, or with CAP_SYS_PTRACE)",
                    below,
                ),
                "2" => ("2 (a process attaches with CAP_SYS_PTRACE)", below),
                "3" => (
                    "3 (no attach)",
                    "no process attaches to another, whatever a daemon's user namespace",
                ),
                other => anyhow::bail!("unknown ptrace_scope value '{other}'"),
            },
        };
    Ok(Check::new(
        "platform.ptrace_scope",
        CATEGORY,
        Status::Pass,
        value,
        description,
    ))
}

/// The verdict on the host's user-namespace controls. `max` is
/// `user.max_user_namespaces`, `None` on a kernel without user namespaces.
/// `apparmor` is `kernel.apparmor_restrict_unprivileged_userns`, `None` on a
/// kernel without the control. Set, it moves the new namespace of an
/// unconfined unprivileged process into the `unprivileged_userns`
/// `AppArmor` profile, and refuses the namespace where that profile is not loaded. A
/// per-user service manager is such a process.
#[cfg(target_os = "linux")]
fn user_namespaces_verdict(max: Option<u64>, apparmor: Option<bool>) -> (Status, String, String) {
    let value = format!(
        "max_user_namespaces={} apparmor_restrict_unprivileged_userns={}",
        max.map_or_else(|| "absent".to_owned(), |max| max.to_string()),
        apparmor.map_or("absent", |restricted| if restricted { "1" } else { "0" }),
    );
    // No state of these controls is a finding: the shipped units ask a
    // user's service manager for no namespace, and the system's needs no
    // user namespace to build one. What a unit that does ask gets is each
    // daemon's own report.
    let granted = match (max, apparmor) {
        (None, _) => "the kernel has no user namespaces",
        (Some(0), _) => "the kernel grants no user namespace",
        (Some(_), Some(true)) => {
            "AppArmor moves an unprivileged process's new user namespace into its \
             unprivileged_userns profile, which denies every capability"
        }
        (Some(_), Some(false) | None) => {
            "the kernel grants an unprivileged process a user namespace"
        }
    };
    (
        Status::Pass,
        value,
        format!(
            "{granted}; a unit of a user's service manager that states a mount or network \
             namespace setting runs in a user namespace that user owns, where any process of \
             the user attaches to it, and without the setting where none is granted; \
             sandbox.<daemon>.process reports each daemon"
        ),
    )
}

/// `platform.user_namespaces`: the host's user-namespace controls, read from
/// the process filesystem.
#[cfg(target_os = "linux")]
fn user_namespaces_check(layout: &Layout) -> anyhow::Result<Check> {
    let max = probe::proc_file(layout, "sys/user/max_user_namespaces")?
        .map(|raw| {
            raw.trim()
                .parse::<u64>()
                .with_context(|| format!("max_user_namespaces '{}' is not a count", raw.trim()))
        })
        .transpose()?;
    let apparmor = probe::proc_file(layout, "sys/kernel/apparmor_restrict_unprivileged_userns")?
        .map(|raw| match raw.trim() {
            "0" => Ok(false),
            "1" => Ok(true),
            other => Err(anyhow::anyhow!(
                "unknown apparmor_restrict_unprivileged_userns value '{other}'"
            )),
        })
        .transpose()?;
    let (status, value, description) = user_namespaces_verdict(max, apparmor);
    Ok(Check::new(
        "platform.user_namespaces",
        CATEGORY,
        status,
        value,
        description,
    ))
}

fn session_check(layout: &Layout) -> Check {
    let session = layout
        .session_type()
        .map(|s| s.to_string_lossy().into_owned());
    Check::new(
        "platform.wayland",
        CATEGORY,
        if session.as_deref() == Some("wayland") {
            Status::Pass
        } else {
            Status::Warn
        },
        session.unwrap_or_else(|| "$XDG_SESSION_TYPE not set".into()),
        "Wayland required for overlay, clipboard, and input capture",
    )
}

/// The GID of group `name` in a group(5) database; `None` when the
/// database has no such group.
fn group_gid(database: &str, name: &str) -> anyhow::Result<Option<u32>> {
    for line in database
        .lines()
        .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
    {
        let mut fields = line.split(':');
        if fields.next() != Some(name) {
            continue;
        }
        let gid = fields
            .nth(1)
            .ok_or_else(|| anyhow::anyhow!("group entry '{line}' has no GID"))?;
        return gid
            .parse()
            .map(Some)
            .with_context(|| format!("group {name} GID '{gid}'"));
    }
    Ok(None)
}

fn input_group_check(layout: &Layout) -> anyhow::Result<Check> {
    let path = layout
        .group_database()
        .ok_or_else(|| anyhow::anyhow!("this platform has no group database"))?;
    let database = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read {}", path.display()))?;
    let Some(gid) = group_gid(&database, "input")? else {
        return Ok(Check::new(
            "platform.input_group",
            CATEGORY,
            Status::Warn,
            "no input group",
            "the system defines no input group; keyboard capture needs evdev access",
        ));
    };
    let member = rustix::process::getgroups()
        .context("failed to read the process groups")?
        .iter()
        .chain(std::iter::once(&rustix::process::getgid()))
        .any(|g| g.as_raw() == gid);
    Ok(if member {
        Check::new("platform.input_group", CATEGORY, Status::Pass, "member", "")
    } else {
        Check::new(
            "platform.input_group",
            CATEGORY,
            Status::Warn,
            "not member",
            "sudo usermod -aG input $USER, then log in again (required for keyboard capture)",
        )
    })
}

/// The verdict on the platform credential store, `store` being its vendor
/// and how long it keeps a credential, `None` when the session reaches
/// none. The platform keyring factor needs one; the password and SSH agent
/// factors do not, so a session without one warns.
fn credential_store_verdict(
    store: Option<(&str, sesame_types::v1::CredentialPersistence)>,
) -> Check {
    const ID: &str = "platform.credential_store";
    match store {
        Some((vendor, kept)) => Check::new(
            ID,
            CATEGORY,
            Status::Pass,
            format!(
                "{vendor} (credentials last {})",
                crate::v1::keyring::persistence(kept)
            ),
            "the store `sesame keyring enroll` keeps a vault's key-encryption key in",
        ),
        None => Check::new(
            ID,
            CATEGORY,
            Status::Warn,
            "none reachable",
            format!(
                "{}; the platform keyring factor is unavailable, the password and SSH agent \
                 factors are not affected",
                crate::v1::keyring::NO_STORE
            ),
        ),
    }
}

/// `platform.credential_store`: the credential store this session reaches,
/// connected as `sesame keyring` and the launcher connect to it. Nothing
/// in it is read.
async fn credential_store_check() -> Check {
    let store = sesame_daemon::v1::credential_store().await;
    credential_store_verdict(
        store
            .as_deref()
            .map(|store| (store.vendor(), store.persistence())),
    )
}

/// The architecture: whose system call table the daemons' seccomp filters
/// are built from (one table per architecture; another does not build).
fn architecture_check() -> Check {
    Check::new(
        "platform.architecture",
        CATEGORY,
        Status::Pass,
        std::env::consts::ARCH,
        "the system call table the daemons' seccomp filters are built from",
    )
}

pub async fn checks(layout: &Layout) -> Vec<Check> {
    vec![
        kernel_check(layout)
            .unwrap_or_else(|e| Check::probe_failed("platform.kernel", CATEGORY, &e)),
        architecture_check(),
        ptrace_check(layout)
            .unwrap_or_else(|e| Check::probe_failed("platform.ptrace_scope", CATEGORY, &e)),
        #[cfg(target_os = "linux")]
        user_namespaces_check(layout)
            .unwrap_or_else(|e| Check::probe_failed("platform.user_namespaces", CATEGORY, &e)),
        session_check(layout),
        input_group_check(layout)
            .unwrap_or_else(|e| Check::probe_failed("platform.input_group", CATEGORY, &e)),
        credential_store_check().await,
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    fn the_kernel_check_reports_this_kernels_coverage_and_enforcement() {
        use sesame_platform_linux::v1::sandbox::{kernel_gaps, landlock_enforcement};
        let root = tempfile::tempdir().unwrap();
        let check = kernel_check(&Layout::under(root.path())).unwrap();
        let gaps = kernel_gaps();
        assert_eq!(
            check.value,
            format!(
                "{}, Landlock {}",
                kernel_release().unwrap(),
                landlock_enforcement(&gaps)
            )
        );
        assert_eq!(
            (check.status, check.description),
            landlock_verdict(&gaps, &[])
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_kernel_below_the_floor_fails_and_one_without_a_floor_warns() {
        use sesame_types::v1::SandboxProtection::{Filesystem, PathnameSockets, Scopes, Udp};
        let (status, description) = landlock_verdict(&[PathnameSockets, Udp], &[PathnameSockets]);
        assert_eq!(status, Status::Fail);
        assert!(description.contains("pathname-sockets"), "{description}");
        assert!(description.contains("refuse to start"), "{description}");
        assert!(
            !description.contains("udp ("),
            "only the unmet floor: {description}"
        );

        let (status, description) = landlock_verdict(&[PathnameSockets, Udp], &[Scopes]);
        assert_eq!(status, Status::Warn);
        assert!(description.contains("pathname-sockets"), "{description}");
        assert!(description.contains("udp"), "{description}");

        assert_eq!(
            landlock_verdict(&sesame_types::v1::SandboxProtection::ALL, &[]).0,
            Status::Warn,
            "no Landlock and no floor: the daemons run, and it is reported"
        );
        assert_eq!(
            landlock_verdict(&sesame_types::v1::SandboxProtection::ALL, &[Filesystem]).0,
            Status::Fail
        );
        assert_eq!(landlock_verdict(&[], &[Filesystem, Udp]).0, Status::Pass);
    }

    /// The controls are reported with their values and what each means;
    /// no state of them is a finding, and each names the daemons' own
    /// report.
    #[cfg(target_os = "linux")]
    #[test]
    fn user_namespace_controls_are_reported_with_their_values() {
        for (max, apparmor, value, said) in [
            (
                Some(0),
                None,
                "max_user_namespaces=0 apparmor_restrict_unprivileged_userns=absent",
                "grants no user namespace",
            ),
            (
                None,
                None,
                "max_user_namespaces=absent apparmor_restrict_unprivileged_userns=absent",
                "has no user namespaces",
            ),
            (
                Some(63_419),
                Some(true),
                "max_user_namespaces=63419 apparmor_restrict_unprivileged_userns=1",
                "unprivileged_userns",
            ),
            (
                Some(1),
                Some(false),
                "max_user_namespaces=1 apparmor_restrict_unprivileged_userns=0",
                "grants an unprivileged process a user namespace",
            ),
        ] {
            let (status, reported, description) = user_namespaces_verdict(max, apparmor);
            assert_eq!(status, Status::Pass, "{value}");
            assert_eq!(reported, value);
            assert!(description.contains(said), "{said}: {description}");
            assert!(
                description.contains("sandbox.<daemon>.process"),
                "{description}"
            );
        }
    }

    /// The controls are read from the process filesystem the layout names;
    /// a value that is not one the kernel writes fails the probe.
    #[cfg(target_os = "linux")]
    #[test]
    fn user_namespace_controls_are_read_from_the_process_filesystem() {
        let root = tempfile::tempdir().unwrap();
        let layout = Layout::under(root.path());
        let sys = layout.proc_root().unwrap().join("sys");
        std::fs::create_dir_all(sys.join("user")).unwrap();
        std::fs::create_dir_all(sys.join("kernel")).unwrap();
        std::fs::write(sys.join("user/max_user_namespaces"), "0\n").unwrap();
        let check = user_namespaces_check(&layout).unwrap();
        assert_eq!(
            (check.status, check.value.as_str()),
            (
                Status::Pass,
                "max_user_namespaces=0 apparmor_restrict_unprivileged_userns=absent"
            )
        );
        std::fs::write(
            sys.join("kernel/apparmor_restrict_unprivileged_userns"),
            "2\n",
        )
        .unwrap();
        assert!(user_namespaces_check(&layout).is_err());
    }

    /// A reachable store passes naming its vendor and how long it keeps a
    /// credential; none warns, naming what must run and which factor is
    /// lost.
    #[test]
    fn a_session_without_a_credential_store_warns_and_one_with_it_names_it() {
        use sesame_types::v1::CredentialPersistence;
        let held =
            credential_store_verdict(Some(("Secret Service", CredentialPersistence::UntilDelete)));
        assert_eq!(
            (held.id.as_str(), held.status, held.value.as_str()),
            (
                "platform.credential_store",
                Status::Pass,
                "Secret Service (credentials last until-delete)"
            )
        );
        let none = credential_store_verdict(None);
        assert_eq!(
            (none.status, none.value.as_str()),
            (Status::Warn, "none reachable")
        );
        assert!(
            none.description.contains("Secret Service"),
            "{}",
            none.description
        );
        assert!(
            none.description.contains("platform keyring factor"),
            "{}",
            none.description
        );
    }

    #[test]
    fn group_lookup_matches_whole_names() {
        let db = "root:x:0:\ninputx:x:7:\ninput:x:104:user\n";
        assert_eq!(group_gid(db, "input").unwrap(), Some(104));
        assert_eq!(group_gid(db, "video").unwrap(), None);
        assert!(group_gid("input:x:\n", "input").is_err());
    }
}
