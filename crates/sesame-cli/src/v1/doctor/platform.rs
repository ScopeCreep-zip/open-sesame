//! Platform checks — kernel version and the sandbox protections it
//! enforces, the architecture, ptrace scope, the user-namespace controls,
//! session type, input group membership.

use anyhow::Context;
use sesame_layout::v1::Layout;

use super::probe;
use super::{Check, Status};

const CATEGORY: &str = "platform";

/// The running kernel's release, from `uname(2)`.
pub(super) fn kernel_release() -> anyhow::Result<String> {
    rustix::system::uname()
        .release()
        .to_str()
        .map(str::to_owned)
        .context("Failed to read kernel release as UTF-8")
}

/// The verdict on a kernel that does not enforce `gaps`, under `require`,
/// the floor of `[global.sandbox] require`. Below the floor it fails with
/// the line `Floor::hold` returns. Otherwise a kernel that lacks a
/// protection warns with what each requires, and one that lacks none
/// passes.
#[cfg(target_os = "linux")]
fn landlock_verdict(
    gaps: &[sesame_types::v1::SandboxProtection],
    require: &sesame_types::v1::Floor<sesame_types::v1::SandboxProtection>,
) -> (Status, String) {
    use sesame_types::v1::describe;
    let measured = sesame_platform_linux::v1::sandbox::running_kernel();
    if let Err(below) = require.hold(gaps, &measured) {
        return (Status::Fail, below);
    }
    if gaps.is_empty() {
        return (Status::Pass, String::new());
    }
    (Status::Warn, format!("{measured} {}", describe(gaps)))
}

/// The kernel release and the daemons' sandbox on it, under the configured
/// floor. `sesame_platform_linux::v1::sandbox::kernel_gaps` asks the kernel
/// for each protection and infers none from the release. The value is the
/// release and the Landlock enforcement every sandboxed daemon reports, and
/// `landlock_verdict` judges every gap. `memfd_secret` is the memory
/// category's check.
fn kernel_check(layout: &Layout) -> anyhow::Result<Check> {
    let release = kernel_release()?;
    #[cfg(target_os = "linux")]
    let (status, value, description) = {
        let config =
            sesame_config::v1::load_config(layout).context("Failed to load configuration")?;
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
            "The kernel sandbox is implemented on Linux, with Landlock and seccomp.".to_owned(),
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
    // The scope is a setting of the host, reported as a condition. Each
    // value is stated with what it does. Whether a daemon is untraceable
    // is that daemon's own report.
    let (value, does) = match probe::proc_file(layout, "sys/kernel/yama/ptrace_scope")?.as_deref() {
        None => (
            "ptrace_scope=absent",
            "Yama is off. The kernel's own check decides each attach.",
        ),
        Some(raw) => match raw.trim() {
            "0" => (
                "ptrace_scope=0",
                "Scope 0 lets a process attach a debugger to any process of its user.",
            ),
            "1" => (
                "ptrace_scope=1",
                "Scope 1 limits attaching to a process's own descendants.",
            ),
            "2" => (
                "ptrace_scope=2",
                "Scope 2 limits attaching to processes that hold CAP_SYS_PTRACE.",
            ),
            "3" => ("ptrace_scope=3", "Scope 3 blocks every attach."),
            other => anyhow::bail!("Unknown ptrace_scope value '{other}'"),
        },
    };
    Ok(Check::new(
        "platform.ptrace_scope",
        CATEGORY,
        Status::Info,
        value,
        format!("{does} sandbox.<daemon>.process states untraceable for each daemon."),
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
    // Every state of these controls is a condition and none a verdict: the
    // shipped units ask a user's service manager for no namespace, and the
    // system's needs no user namespace to build one. What a unit that does
    // ask gets is each daemon's own report.
    let granted = match (max, apparmor) {
        (None, _) => "The kernel is built without user namespaces.",
        (Some(0), _) => "max_user_namespaces=0 blocks every new user namespace.",
        (Some(_), Some(true)) => {
            "AppArmor places the new user namespace of an unprivileged process in its \
             unprivileged_userns profile, which holds zero capabilities."
        }
        (Some(_), Some(false) | None) => {
            "The kernel grants an unprivileged process a user namespace."
        }
    };
    (
        Status::Info,
        value,
        format!(
            "{granted} A user unit that states a mount or network namespace setting runs in a \
             user namespace of its user. sandbox.<daemon>.process states the namespace of each \
             daemon."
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
                .with_context(|| format!("Failed to parse max_user_namespaces '{}'", raw.trim()))
        })
        .transpose()?;
    let apparmor = probe::proc_file(layout, "sys/kernel/apparmor_restrict_unprivileged_userns")?
        .map(|raw| match raw.trim() {
            "0" => Ok(false),
            "1" => Ok(true),
            other => Err(anyhow::anyhow!(
                "Unknown apparmor_restrict_unprivileged_userns value '{other}'"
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

/// `platform.wayland`: the session type, as a setting of the session. A
/// headless host and a desktop are both deployments, so every value is a
/// condition and none a verdict. The description states which daemons
/// require which value.
fn session_check(layout: &Layout) -> Check {
    let session = layout
        .session_type()
        .map_or_else(|| "unset".to_owned(), |s| s.to_string_lossy().into_owned());
    Check::new(
        "platform.wayland",
        CATEGORY,
        Status::Info,
        format!("XDG_SESSION_TYPE={session}"),
        "The window manager, clipboard and input daemons require XDG_SESSION_TYPE=wayland. \
         The profile, secrets, launcher and snippets daemons run in any session.",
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
            .ok_or_else(|| anyhow::anyhow!("Group entry '{line}' lacks a GID"))?;
        return gid
            .parse()
            .map(Some)
            .with_context(|| format!("Failed to parse GID '{gid}' of group {name}"));
    }
    Ok(None)
}

/// `platform.input_group`: whether this account is in the `input` group,
/// as a setting of the host. Only the input daemon reads `/dev/input`, and
/// a host that runs no desktop daemons needs no membership, so every value
/// is a condition and none a verdict. The description states what requires
/// it and the change.
fn input_group_check(layout: &Layout) -> anyhow::Result<Check> {
    const ID: &str = "platform.input_group";
    const REQUIRES: &str = "The input daemon requires the input group to read /dev/input.";
    let path = layout
        .group_database()
        .ok_or_else(|| anyhow::anyhow!("Group database unsupported on this platform"))?;
    let database = std::fs::read_to_string(path)
        .with_context(|| format!("Failed to read {}", path.display()))?;
    let Some(gid) = group_gid(&database, "input")? else {
        return Ok(Check::new(
            ID,
            CATEGORY,
            Status::Info,
            "input_group=absent",
            format!(
                "{REQUIRES} Run `sudo groupadd --system input`, then `sudo usermod -aG input \
                 $USER`, then log in again."
            ),
        ));
    };
    let member = rustix::process::getgroups()
        .context("Failed to read process groups")?
        .iter()
        .chain(std::iter::once(&rustix::process::getgid()))
        .any(|g| g.as_raw() == gid);
    Ok(if member {
        Check::new(ID, CATEGORY, Status::Info, "input_group=member", REQUIRES)
    } else {
        Check::new(
            ID,
            CATEGORY,
            Status::Info,
            "input_group=not-member",
            format!("{REQUIRES} Run `sudo usermod -aG input $USER`, then log in again."),
        )
    })
}

/// The platform credential store, `store` being its vendor and how long it
/// keeps a credential, `None` when the session reaches none. The platform
/// keyring factor requires one. The password and SSH agent factors work
/// without one, so a session with none is a condition and no verdict: a
/// server without a Secret Service is a deployment.
fn credential_store_verdict(
    store: Option<(&str, sesame_types::v1::CredentialPersistence)>,
) -> Check {
    const ID: &str = "platform.credential_store";
    let value = crate::v1::keyring::store_fields(store);
    match store {
        Some(_) => Check::new(
            ID,
            CATEGORY,
            Status::Pass,
            value,
            "`sesame keyring enroll` keeps a vault's key-encryption key in this store.",
        ),
        None => Check::new(
            ID,
            CATEGORY,
            Status::Info,
            value,
            format!(
                "{} The password and SSH agent factors work without one.",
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

/// What a host shows of the storage helper: one of five, each told apart.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[derive(Debug)]
pub(crate) enum StorageHelper {
    /// No helper is installed on this host.
    NotInstalled,
    /// One is installed and this host's kernel lacks what it serves a
    /// connection with: the members it does not run without. Its units
    /// are conditioned on the kernel, so nothing is bound.
    Unserved(Vec<sesame_types::v1::PeerAttestation>),
    /// One is installed, the kernel has what it needs, and its socket is
    /// not bound: its socket unit is not started. A package that enables
    /// the unit and starts none, and one that leaves both to the
    /// administrator, install it so.
    NotStarted,
    /// One is installed, the kernel has what it needs, its socket is
    /// bound, and it does not serve, with why.
    NotServing(String),
    /// The helper answered this build's negotiation.
    Serving(sesame_storage_protocol::v1::HelperHello),
}

/// The storage helper's condition on this host, under `floor`, the floor
/// of `[global.sandbox] require_helper`.
///
/// The value is `key=value` fields led by `state`: `serving`,
/// `not-installed`, `unsupported` where the kernel lacks an interface the
/// helper requires, `not-started` where its socket is not bound, or
/// `failed`.
///
/// A helper that serves with every protection on passes. A host with a
/// protection off is a condition and no verdict, each being a deployment:
/// the description states what is off, what it does when on, and the
/// change. The check fails where the floor names a protection that is
/// off, with the floor's own line, and where the helper's socket is bound
/// and the helper does not serve.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) fn storage_helper_verdict(
    observed: &StorageHelper,
    floor: &sesame_types::v1::Floor<sesame_types::v1::HelperProtection>,
) -> Check {
    use sesame_types::v1::{Condition, HelperProtection, describe, names};
    const ID: &str = "platform.storage_helper";
    // The measured cause of each state, stated before what is off.
    let measured = match observed {
        StorageHelper::Serving(hello) => {
            format!("Storage helper {} is serving.", hello.helper_version)
        }
        StorageHelper::NotInstalled => "The storage helper is not installed.".to_owned(),
        StorageHelper::Unserved(_) => measured_kernel(),
        StorageHelper::NotStarted => {
            "The storage helper is installed and its socket is not bound.".to_owned()
        }
        StorageHelper::NotServing(_) => String::new(),
    };
    let (value, unenforced, description) = match observed {
        StorageHelper::Serving(hello) => {
            let capabilities = hello
                .capabilities
                .iter()
                .map(|capability| format!("{capability:?}"))
                .collect::<Vec<_>>()
                .join(",");
            (
                format!(
                    "state=serving version={} capabilities={capabilities} unenforced={}",
                    hello.helper_version,
                    names(&hello.unenforced)
                ),
                hello.unenforced.clone(),
                describe(&hello.unenforced),
            )
        }
        StorageHelper::NotInstalled => (
            "state=not-installed".to_owned(),
            HelperProtection::ALL.to_vec(),
            describe(&[HelperProtection::Serving]),
        ),
        StorageHelper::Unserved(absent) => (
            format!("state=unsupported lacks={}", names(absent)),
            HelperProtection::ALL.to_vec(),
            describe(absent),
        ),
        StorageHelper::NotStarted => (
            "state=not-started".to_owned(),
            HelperProtection::ALL.to_vec(),
            format!(
                "{} is off. When on: {}.{}",
                HelperProtection::Serving.name(),
                HelperProtection::Serving.enforces(),
                start_helper_action()
            ),
        ),
        StorageHelper::NotServing(why) => {
            return Check::new(
                ID,
                CATEGORY,
                Status::Fail,
                "state=failed",
                format!(
                    "The storage helper is installed and failed to serve: {why}. When \
                     serving: {}.{}",
                    HelperProtection::Serving.enforces(),
                    failed_helper_action()
                ),
            );
        }
    };
    match floor.hold(&unenforced, &measured) {
        Err(below) => Check::new(ID, CATEGORY, Status::Fail, value, below),
        Ok(()) if description.is_empty() => {
            Check::new(ID, CATEGORY, Status::Pass, value, description)
        }
        Ok(()) => Check::new(
            ID,
            CATEGORY,
            Status::Info,
            value,
            format!("{measured} {description}"),
        ),
    }
}

/// The commands that show why an installed helper failed to serve, led by
/// a space: its socket and service units' state, and the service's
/// journal. Empty where the platform's service manager is not systemd.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn failed_helper_action() -> String {
    #[cfg(target_os = "linux")]
    {
        use sesame_types::v1::{LINUX_HELPER_SERVICE_UNIT, LINUX_HELPER_SOCKET_UNIT};
        format!(
            " Run `systemctl status {LINUX_HELPER_SOCKET_UNIT} {LINUX_HELPER_SERVICE_UNIT}` \
             and `journalctl -u {LINUX_HELPER_SERVICE_UNIT}` for the cause."
        )
    }
    #[cfg(not(target_os = "linux"))]
    {
        String::new()
    }
}

/// The command that binds an installed helper's socket now and at every
/// boot, led by a space. Empty where the platform's service manager is not
/// systemd.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn start_helper_action() -> String {
    #[cfg(target_os = "linux")]
    {
        format!(
            " Run `sudo systemctl enable --now {}`.",
            sesame_types::v1::LINUX_HELPER_SOCKET_UNIT
        )
    }
    #[cfg(not(target_os = "linux"))]
    {
        String::new()
    }
}

/// The release of the running kernel, as a sentence: the measured cause of
/// a helper its kernel does not run.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn measured_kernel() -> String {
    #[cfg(target_os = "linux")]
    {
        sesame_platform_linux::v1::sandbox::running_kernel()
    }
    #[cfg(not(target_os = "linux"))]
    {
        String::new()
    }
}

/// What this host shows of the storage helper: whether one is installed,
/// whether the kernel has what it serves with, and its hello over its own
/// connection. The helper's executable and socket are where `layout`
/// places them. `sesame_platform_linux::v1::peer::credentials::absent` asks
/// the kernel for each interface and infers none from its release.
#[cfg(target_os = "linux")]
fn observed_storage_helper(layout: &Layout) -> StorageHelper {
    use sesame_profile::v1::audit::remote::helper_installed;
    use sesame_types::v1::PeerAttestation;
    let Some(executable) = layout.storage_helper_executable() else {
        return StorageHelper::NotInstalled;
    };
    match executable.try_exists() {
        Ok(true) => {}
        Ok(false) => return StorageHelper::NotInstalled,
        Err(error) => {
            return StorageHelper::NotServing(format!("{}: {error}", executable.display()));
        }
    }
    let lacking: Vec<PeerAttestation> = sesame_platform_linux::v1::peer::credentials::absent()
        .into_iter()
        .filter(|member| member.required())
        .collect();
    if !lacking.is_empty() {
        return StorageHelper::Unserved(lacking);
    }
    match helper_installed(layout) {
        Ok(true) => match crate::v1::storage::observer(layout).hello() {
            Ok(hello) => StorageHelper::Serving(hello.clone()),
            Err(error) => StorageHelper::NotServing(error.to_string()),
        },
        Ok(false) => StorageHelper::NotStarted,
        Err(error) => StorageHelper::NotServing(error.to_string()),
    }
}

/// What this host shows of the storage helper: whether one is installed,
/// and its hello over its own connection.
#[cfg(target_os = "macos")]
fn observed_storage_helper(layout: &Layout) -> StorageHelper {
    use sesame_profile::v1::audit::remote::helper_installed;
    match helper_installed(layout) {
        Ok(false) => StorageHelper::NotInstalled,
        Ok(true) => match crate::v1::storage::observer(layout).hello() {
            Ok(hello) => StorageHelper::Serving(hello.clone()),
            Err(error) => StorageHelper::NotServing(error.to_string()),
        },
        Err(error) => StorageHelper::NotServing(error.to_string()),
    }
}

/// `platform.storage_helper`: the helper as this host shows it, under the
/// configured floor.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) fn storage_helper_check(layout: &Layout) -> Check {
    match sesame_config::v1::load_config(layout) {
        Ok(config) => storage_helper_verdict(
            &observed_storage_helper(layout),
            &config.global.sandbox.require_helper,
        ),
        Err(error) => Check::probe_failed(
            "platform.storage_helper",
            CATEGORY,
            &anyhow::Error::new(error),
        ),
    }
}

/// The architecture, whose system call table the daemons' seccomp filters
/// are built from. Each architecture has its own table, and a filter built
/// from another's does not build.
fn architecture_check() -> Check {
    Check::new(
        "platform.architecture",
        CATEGORY,
        Status::Info,
        std::env::consts::ARCH,
        "The daemons' seccomp filters are built from this architecture's system call table.",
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
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        storage_helper_check(layout),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A helper of version 1.2.3 that serves with `unenforced` off.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn serving(unenforced: &[sesame_types::v1::HelperProtection]) -> StorageHelper {
        use sesame_storage_protocol::v1::{HelperCapability, HelperHello, PROTOCOL_VERSION};
        StorageHelper::Serving(HelperHello {
            protocol_version: PROTOCOL_VERSION,
            helper_version: "1.2.3".into(),
            capabilities: vec![HelperCapability::AuditCustody, HelperCapability::Service],
            unenforced: unenforced.to_vec(),
        })
    }

    /// An installed helper on a kernel that lacks two interfaces it
    /// requires.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn unsupported() -> StorageHelper {
        use sesame_types::v1::PeerAttestation;
        StorageHelper::Unserved(vec![
            PeerAttestation::Pidfs,
            PeerAttestation::PidfdInformation,
        ])
    }

    /// What the doctor states for `descriptor-refusal` off.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    const REFUSAL: &str = "descriptor-refusal is off. Requires Linux 6.16. When on: The kernel \
                           blocks file descriptors sent to the helper's socket. Run Linux 6.16 \
                           or later.";

    /// Each state of the helper is reported as fields. A helper that
    /// serves with every protection on passes. A state with a protection
    /// off is a condition, with what is off and the change. Only a helper
    /// whose socket is bound and that does not serve fails without a
    /// floor.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn the_storage_helper_is_reported_by_state() {
        use sesame_types::v1::Floor;
        use sesame_types::v1::HelperProtection::{DescriptorRefusal, ListenerOptions};
        let none = Floor::default();
        let reported = |observed: &StorageHelper| {
            let check = storage_helper_verdict(observed, &none);
            (check.status, check.value, check.description)
        };
        assert_eq!(
            reported(&serving(&[])),
            (
                Status::Pass,
                "state=serving version=1.2.3 capabilities=AuditCustody,Service unenforced=none"
                    .to_owned(),
                String::new()
            )
        );
        let (status, value, description) =
            reported(&serving(&[ListenerOptions, DescriptorRefusal]));
        assert_eq!(status, Status::Info);
        assert!(
            value.ends_with("unenforced=listener-options,descriptor-refusal"),
            "{value}"
        );
        assert_eq!(
            description,
            format!(
                "Storage helper 1.2.3 is serving. listener-options is off. Requires systemd \
                 258. When on: The service manager sets the peer identity options on the \
                 helper's socket. Run systemd 258 or later. {REFUSAL}"
            )
        );
        assert_eq!(
            reported(&StorageHelper::NotInstalled),
            (
                Status::Info,
                "state=not-installed".to_owned(),
                "The storage helper is not installed. serving is off. When on: The storage \
                 helper holds the audit checkpoints and runs the daemons as system services. \
                 Install the storage helper on a kernel with peer-pidfd, pidfs and \
                 pidfd-information."
                    .to_owned()
            )
        );
        let (status, value, description) = reported(&unsupported());
        assert_eq!(
            (status, value.as_str()),
            (
                Status::Info,
                "state=unsupported lacks=pidfs,pidfd-information"
            )
        );
        assert_eq!(
            description,
            format!(
                "{} pidfs is off. Requires Linux 6.9. When on: The kernel gives each pidfd an \
                 inode that names one process. Run Linux 6.9 or later. pidfd-information is \
                 off. Requires Linux 6.13. When on: The kernel reports the credentials of a \
                 pidfd's process. Run Linux 6.13 or later.",
                measured_kernel()
            )
        );
        // Installed with its socket not started: a condition with the
        // command that starts it, as a package that starts no unit leaves
        // it.
        let (status, value, description) = reported(&StorageHelper::NotStarted);
        assert_eq!(
            (status, value.as_str()),
            (Status::Info, "state=not-started")
        );
        #[cfg(target_os = "linux")]
        assert_eq!(
            description,
            format!(
                "The storage helper is installed and its socket is not bound. serving is off. \
                 When on: The storage helper holds the audit checkpoints and runs the daemons \
                 as system services. Run `sudo systemctl enable --now {}`.",
                sesame_types::v1::LINUX_HELPER_SOCKET_UNIT
            )
        );
        let (status, value, description) = reported(&StorageHelper::NotServing(
            "admission timed out after 30s".into(),
        ));
        assert_eq!((status, value.as_str()), (Status::Fail, "state=failed"));
        let cause = "The storage helper is installed and failed to serve: admission timed out \
                     after 30s. When serving: The storage helper holds the audit checkpoints \
                     and runs the daemons as system services.";
        #[cfg(target_os = "linux")]
        assert_eq!(
            description,
            format!(
                "{cause} Run `systemctl status {socket} {service}` and `journalctl -u \
                 {service}` for the cause.",
                socket = sesame_types::v1::LINUX_HELPER_SOCKET_UNIT,
                service = sesame_types::v1::LINUX_HELPER_SERVICE_UNIT
            )
        );
        #[cfg(not(target_os = "linux"))]
        assert_eq!(description, cause);
    }

    /// The session type is a setting of the session: reported as a field
    /// and as a condition, with which daemons require which value.
    #[test]
    fn the_session_type_is_reported_as_a_field_and_is_no_verdict() {
        let root = tempfile::tempdir().unwrap();
        let check = session_check(&Layout::under(root.path()));
        assert_eq!(check.status, Status::Info);
        assert!(
            check.value.starts_with("XDG_SESSION_TYPE="),
            "{}",
            check.value
        );
        assert!(
            check
                .description
                .contains("require XDG_SESSION_TYPE=wayland"),
            "{}",
            check.description
        );
    }

    /// The floor decides: met by a helper that gives what it names, unmet
    /// by one that does not and by a host with none serving, each with the
    /// floor's own line.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn the_storage_helper_check_fails_where_the_floor_names_a_protection_that_is_off() {
        use sesame_types::v1::HelperProtection::{DescriptorRefusal, ListenerOptions, Serving};
        use sesame_types::v1::{Floor, HelperProtection};
        let unsupported = unsupported();
        let floor = |protections: &[HelperProtection]| Floor::from(protections);
        let held = |observed: &StorageHelper, protections: &[HelperProtection]| {
            storage_helper_verdict(observed, &floor(protections))
        };
        assert_eq!(
            held(
                &serving(&[]),
                &[Serving, ListenerOptions, DescriptorRefusal]
            )
            .status,
            Status::Pass
        );
        // The floor is met. What it does not name and is off is a
        // condition.
        assert_eq!(
            held(&serving(&[DescriptorRefusal]), &[Serving]).status,
            Status::Info
        );
        let below = held(&serving(&[DescriptorRefusal]), &[DescriptorRefusal]);
        assert_eq!(below.status, Status::Fail);
        assert_eq!(
            below.description,
            format!(
                "Policy [global.sandbox] require_helper names descriptor-refusal. Source: \
                 default. Storage helper 1.2.3 is serving. {REFUSAL}"
            )
        );
        for (helperless, measured) in [
            (
                &StorageHelper::NotInstalled,
                "The storage helper is not installed.".to_owned(),
            ),
            (&unsupported, measured_kernel()),
            (
                &StorageHelper::NotStarted,
                "The storage helper is installed and its socket is not bound.".to_owned(),
            ),
        ] {
            let check = held(helperless, &[Serving]);
            assert_eq!(check.status, Status::Fail, "{}", check.value);
            assert!(
                check.description.starts_with(&format!(
                    "Policy [global.sandbox] require_helper names serving. Source: default. \
                     {measured} serving is off. When on: The storage helper holds the audit \
                     checkpoints and runs the daemons as system services."
                )),
                "{}",
                check.description
            );
        }
    }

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
            landlock_verdict(&gaps, &sesame_types::v1::Floor::default())
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_kernel_below_the_floor_fails_and_one_without_a_floor_warns() {
        use sesame_types::v1::SandboxProtection::{Filesystem, PathnameSockets, Scopes, Udp};
        use sesame_types::v1::{Condition, Floor, SandboxProtection};
        let floor = |protections: &[SandboxProtection]| Floor::from(protections);
        let (status, description) =
            landlock_verdict(&[PathnameSockets, Udp], &floor(&[PathnameSockets]));
        assert_eq!(status, Status::Fail);
        let kernel = measured_kernel();
        let sockets = "pathname-sockets is off. Requires Linux 7.1. When on: Landlock limits \
                       the daemon to the Unix sockets its rules grant. Run Linux 7.1 or later, \
                       or run the daemon as a system service with InaccessiblePaths=%t/bus.";
        assert_eq!(
            description,
            format!(
                "Policy [global.sandbox] require names pathname-sockets. Source: default. \
                 {kernel} {sockets}"
            )
        );

        let (status, description) = landlock_verdict(&[PathnameSockets, Udp], &floor(&[Scopes]));
        assert_eq!(status, Status::Warn);
        assert_eq!(
            description,
            format!(
                "{kernel} {sockets} udp is off. Requires Linux 7.2. When on: Landlock blocks \
                 UDP bind, connect and send. Run Linux 7.2 or later."
            )
        );

        assert_eq!(
            landlock_verdict(SandboxProtection::ALL, &Floor::default()).0,
            Status::Warn,
            "no Landlock and no floor"
        );
        assert_eq!(
            landlock_verdict(&[], &Floor::default()),
            (Status::Pass, String::new())
        );
        assert_eq!(
            landlock_verdict(SandboxProtection::ALL, &floor(&[Filesystem])).0,
            Status::Fail
        );
        assert_eq!(
            landlock_verdict(&[], &floor(&[Filesystem, Udp])).0,
            Status::Pass
        );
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
                "max_user_namespaces=0 blocks every new user namespace.",
            ),
            (
                None,
                None,
                "max_user_namespaces=absent apparmor_restrict_unprivileged_userns=absent",
                "The kernel is built without user namespaces.",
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
                "The kernel grants an unprivileged process a user namespace.",
            ),
        ] {
            let (status, reported, description) = user_namespaces_verdict(max, apparmor);
            assert_eq!(status, Status::Info, "{value}");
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
                Status::Info,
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

    /// A reachable store passes with its vendor and how long it keeps a
    /// credential. None is a condition, with what the factor requires, the
    /// change that gives it, and the factors that work without one.
    #[test]
    fn a_session_without_a_credential_store_is_a_condition_and_one_with_it_names_it() {
        use sesame_types::v1::CredentialPersistence;
        let held =
            credential_store_verdict(Some(("Secret Service", CredentialPersistence::UntilDelete)));
        assert_eq!(
            (held.id.as_str(), held.status, held.value.as_str()),
            (
                "platform.credential_store",
                Status::Pass,
                "store=Secret Service persistence=until-delete"
            )
        );
        let none = credential_store_verdict(None);
        assert_eq!(
            (none.status, none.value.as_str()),
            (Status::Info, "store=none")
        );
        assert_eq!(
            none.description,
            "The platform keyring factor requires a credential store. Start a Secret Service \
             provider in the session: gnome-keyring, KWallet, oo7-daemon or KeePassXC. The \
             password and SSH agent factors work without one."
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
