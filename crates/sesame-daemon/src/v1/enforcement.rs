//! What a daemon's process runs under beside its confinement
//! ([`ProcessEnforcement`]): the I/O its bus sessions run on, the user
//! namespace it runs in, the home directory custody's user policy is
//! bounded at, and the namespace, process and helper protections that are
//! not in effect. Read once, by [`crate::v1::confine`], after the process is
//! hardened and before the sandbox applies: a confined daemon is granted
//! neither its uid map nor the account database.

use sesame_layout::v1::Layout;
use sesame_types::v1::exact::NativePath;
use sesame_types::v1::{
    HelperProtections, ProcessEnforcement, ProcessProtections, UnitProtections, UserNamespace,
};

/// This process's enforcement, fixed by [`fix`].
static PROCESS: std::sync::OnceLock<ProcessEnforcement> = std::sync::OnceLock::new();

/// The helper protections that are not in effect for this process, stated
/// by [`state_helper`].
static HELPER: std::sync::OnceLock<HelperProtections> = std::sync::OnceLock::new();

/// State the helper protections that are not in effect for this process,
/// as `crate::v1::service::enter` learned them at its start. The first
/// statement stands.
pub(crate) fn state_helper(unenforced: HelperProtections) {
    HELPER.get_or_init(|| unenforced);
}

/// Read this process's enforcement and keep it for the process's life. The
/// first call reads; a later one returns what the first kept.
///
/// # Errors
///
/// The helper protections are not stated: [`crate::v1::startup`] has not
/// run. The platform's process filesystem is not known, or the uid map is
/// read and is not in its documented form. A namespace the process is
/// refused is no error: it is reported unread.
pub(crate) fn fix(layout: &Layout) -> anyhow::Result<&'static ProcessEnforcement> {
    use anyhow::Context;
    if let Some(fixed) = PROCESS.get() {
        return Ok(fixed);
    }
    let helper_unenforced = HELPER
        .get()
        .copied()
        .context("Helper protections unset. startup runs before confine.")?;
    let custody_home = custody_home();
    let user_namespace = user_namespace(layout)?;
    let read = ProcessEnforcement {
        transport_io: sesame_bus::v1::io::transport_io(),
        user_namespace,
        unit_unenforced: unit_unenforced(layout, custody_home.as_deref()),
        process_unenforced: process_unenforced(layout, user_namespace),
        helper_unenforced,
        custody_home,
    };
    Ok(PROCESS.get_or_init(|| read))
}

/// The process protections that are not in effect in this process
/// (`sesame_platform_linux::v1::security::untraceable`). A platform with no
/// read of them reports each not in effect.
fn process_unenforced(layout: &Layout, namespace: UserNamespace) -> ProcessProtections {
    #[cfg(target_os = "linux")]
    {
        let initial = match namespace {
            UserNamespace::Initial => Some(true),
            UserNamespace::Private { .. } => Some(false),
            UserNamespace::Unread | UserNamespace::Unsupported => None,
        };
        let scope = layout
            .proc_root()
            .map(|proc| proc.join("sys/kernel/yama/ptrace_scope"))
            .and_then(|path| std::fs::read_to_string(path).ok());
        if sesame_platform_linux::v1::security::untraceable(initial, scope.as_deref()) {
            ProcessProtections::EMPTY
        } else {
            ProcessProtections::ALL
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (layout, namespace);
        ProcessProtections::ALL
    }
}

/// This process's enforcement, as [`crate::v1::confine`] fixed it.
///
/// # Panics
///
/// Before [`crate::v1::confine`] has run: a daemon announces itself only
/// once confined.
#[must_use]
pub fn process_enforcement() -> &'static ProcessEnforcement {
    PROCESS
        .get()
        .expect("confine fixes the process enforcement before the daemon announces itself")
}

/// The inode the kernel gives the initial user namespace,
/// `USER_NS_INIT_INO` of `include/uapi/linux/nsfs.h`.
#[cfg(target_os = "linux")]
const USER_NS_INIT_INO: u64 = 0xEFFF_FFFD;

/// The user namespace this process runs in: the initial one by the inode
/// of `/proc/self/ns/user`, any other with the uids its uid map maps.
///
/// Where the link is refused, the uid map decides: any map but the
/// initial namespace's is [`UserNamespace::Private`]. The initial
/// namespace's map, or a map that is refused too, is
/// [`UserNamespace::Unread`], logged with the refusal.
///
/// # Errors
///
/// The uid map is read and is not in its documented form.
fn user_namespace(layout: &Layout) -> anyhow::Result<UserNamespace> {
    #[cfg(target_os = "linux")]
    {
        use anyhow::Context;
        use std::os::unix::fs::MetadataExt;
        let process = layout
            .proc_root()
            .context("Process filesystem unsupported on this platform")?
            .join("self");
        let namespace = process.join("ns/user");
        let link = std::fs::metadata(&namespace).map(|metadata| metadata.ino());
        if matches!(link, Ok(USER_NS_INIT_INO)) {
            return Ok(UserNamespace::Initial);
        }
        let path = process.join("uid_map");
        let map = match std::fs::read_to_string(&path) {
            Ok(map) => map,
            Err(error) => {
                tracing::warn!(
                    path = %path.display(),
                    %error,
                    "Failed to read uid map, user namespace reported unread"
                );
                return Ok(UserNamespace::Unread);
            }
        };
        let mapped = mapped_uids(&map)
            .with_context(|| format!("Failed to parse {}: {map:?}", path.display()))?;
        match link {
            Err(error) if is_initial_map(&map) => {
                tracing::warn!(
                    path = %namespace.display(),
                    %error,
                    "Failed to read user namespace link, uid map is the initial namespace's, \
                     user namespace reported unread"
                );
                Ok(UserNamespace::Unread)
            }
            Err(error) => {
                tracing::info!(
                    path = %namespace.display(),
                    %error,
                    mapped,
                    "Failed to read user namespace link, uid map shows a private namespace"
                );
                Ok(UserNamespace::Private { mapped })
            }
            Ok(_) => Ok(UserNamespace::Private { mapped }),
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = layout;
        Ok(UserNamespace::Unsupported)
    }
}

/// The uids a uid map maps: the sum of the counts of its lines, each line
/// `inside outside count`. `None` for a line that is not three numbers.
#[cfg(any(target_os = "linux", test))]
fn mapped_uids(uid_map: &str) -> Option<u64> {
    let mut mapped = 0_u64;
    for line in uid_map.lines() {
        let mut fields = line.split_whitespace().map(str::parse::<u64>);
        let (Some(Ok(_inside)), Some(Ok(_outside)), Some(Ok(count)), None) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            return None;
        };
        mapped = mapped.checked_add(count)?;
    }
    Some(mapped)
}

/// Whether a uid map is the initial user namespace's: its one line maps
/// every uid to itself (`0 0 4294967295`, `kernel/user.c` `init_user_ns`).
#[cfg(any(target_os = "linux", test))]
fn is_initial_map(uid_map: &str) -> bool {
    let mut lines = uid_map.lines();
    let (Some(line), None) = (lines.next(), lines.next()) else {
        return false;
    };
    let fields: Vec<&str> = line.split_whitespace().collect();
    fields == ["0", "0", "4294967295"]
}

/// The root of the file system hierarchy (hier(7)).
#[cfg(target_os = "linux")]
const ROOT: &str = "/";

/// The namespace protections that are not in effect in this process
/// (`sesame_platform_linux::v1::unit`), whatever its unit states. `home` is
/// the account's home directory.
fn unit_unenforced(layout: &Layout, home: Option<&std::path::Path>) -> UnitProtections {
    #[cfg(target_os = "linux")]
    {
        use sesame_platform_linux::v1::unit::{Places, unenforced};
        let session_bus = layout.session_bus_socket().ok();
        let interfaces = layout.proc_root().map(|proc| proc.join("self/net/dev"));
        unenforced(
            UnitProtections::ALL,
            &Places {
                root: std::path::Path::new(ROOT),
                home,
                session_bus: session_bus.as_deref(),
                interfaces: interfaces.as_deref(),
            },
        )
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (layout, home);
        UnitProtections::ALL
    }
}

/// The home directory custody's user policy is bounded at, in its exact
/// spelling. A home no system call accepts, an empty one or one holding a
/// NUL, bounds nothing: it is logged and custody is reported unbounded.
fn custody_home() -> Option<NativePath> {
    #[cfg(unix)]
    {
        let home = sesame_platform_unix::v1::custody::user_home()?;
        let spelled = NativePath::new(home);
        if spelled.is_err() {
            tracing::warn!("The account's home directory is no path, custody is unbounded");
        }
        spelled.ok()
    }
    #[cfg(not(unix))]
    {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A uid map maps the sum of its lines' counts: one for the namespace
    /// a per-user service manager makes, every uid for an identity map. A
    /// line that is not three numbers is refused.
    #[test]
    fn a_uid_map_maps_the_sum_of_its_counts() {
        assert_eq!(mapped_uids("      1000       1000          1\n"), Some(1));
        assert_eq!(
            mapped_uids("         0          0 4294967295\n"),
            Some(u64::from(u32::MAX))
        );
        assert_eq!(
            mapped_uids("         0     100000      65536\n         1       1000          1\n"),
            Some(65_537)
        );
        assert_eq!(mapped_uids(""), Some(0));
        assert_eq!(mapped_uids("0 0\n"), None);
        assert_eq!(mapped_uids("0 0 1 1\n"), None);
        assert_eq!(mapped_uids("a 0 1\n"), None);
    }

    /// This process's namespace is read: initial by its inode, or a map of
    /// at least one uid.
    #[cfg(target_os = "linux")]
    #[test]
    fn this_processs_user_namespace_is_read() {
        let layout = Layout::from_process();
        match user_namespace(&layout).unwrap() {
            UserNamespace::Initial => {}
            UserNamespace::Private { mapped } => assert!(mapped >= 1, "{mapped}"),
            UserNamespace::Unread => panic!("this process reads its own namespace here"),
            UserNamespace::Unsupported => panic!("Linux has user namespaces"),
        }
    }

    /// A process filesystem that holds no `self/ns/user`, as a link the
    /// process is refused, with the uid map given, or none.
    #[cfg(target_os = "linux")]
    fn without_the_namespace_link(uid_map: Option<&str>) -> anyhow::Result<UserNamespace> {
        let root = tempfile::tempdir().unwrap();
        let layout = Layout::under(root.path());
        let process = layout.proc_root().unwrap().join("self");
        std::fs::create_dir_all(&process).unwrap();
        if let Some(uid_map) = uid_map {
            std::fs::write(process.join("uid_map"), uid_map).unwrap();
        }
        user_namespace(&layout)
    }

    /// Without the link, a uid map that is not the initial namespace's is
    /// a private namespace's, with the uids it maps.
    #[cfg(target_os = "linux")]
    #[test]
    fn without_the_link_a_map_of_one_uid_is_a_private_namespace() {
        assert_eq!(
            without_the_namespace_link(Some("      1000       1000          1\n")).unwrap(),
            UserNamespace::Private { mapped: 1 }
        );
    }

    /// Without the link, the initial namespace's own map decides nothing,
    /// and neither does a map that is not read: each is reported unread,
    /// and reading the enforcement does not fail.
    #[cfg(target_os = "linux")]
    #[test]
    fn without_the_link_the_initial_map_or_no_map_is_reported_unread() {
        assert_eq!(
            without_the_namespace_link(Some("         0          0 4294967295\n")).unwrap(),
            UserNamespace::Unread
        );
        assert_eq!(
            without_the_namespace_link(None).unwrap(),
            UserNamespace::Unread
        );
    }

    /// Without the link a malformed map is still an error.
    #[cfg(target_os = "linux")]
    #[test]
    fn without_the_link_a_malformed_map_is_an_error() {
        assert!(without_the_namespace_link(Some("0 0\n")).is_err());
    }

    /// The namespace protections are read at the places the layout names:
    /// the session bus in the runtime directory, the interfaces in the
    /// process file system, the home the account names. The root is the
    /// host's own and is not judged here.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_namespace_protections_are_read_at_the_layouts_places() {
        use sesame_types::v1::UnitProtection::{Home, Network, SessionBus};
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().unwrap();
        let layout = Layout::under(root.path());
        let beside_the_root = UnitProtections::of(&[Home, SessionBus, Network]);
        let without_the_root = |home: Option<&std::path::Path>| {
            unit_unenforced(&layout, home)
                .intersection(beside_the_root)
                .members()
                .collect::<Vec<_>>()
        };
        // No home named, no bus at its path, no interface list.
        assert_eq!(without_the_root(None), [Home, Network]);

        let runtime = layout.session_runtime_dir().unwrap().to_path_buf();
        std::fs::create_dir_all(&runtime).unwrap();
        let bus = runtime.join("bus");
        std::fs::write(&bus, b"").unwrap();
        std::fs::set_permissions(&bus, std::fs::Permissions::from_mode(0o666)).unwrap();
        let net = layout.proc_root().unwrap().join("self/net");
        std::fs::create_dir_all(&net).unwrap();
        let headings = "Inter-|   Receive\n face |bytes\n";
        std::fs::write(net.join("dev"), format!("{headings}    lo: 0\n")).unwrap();
        // A writable home, a reachable bus, the loopback alone.
        assert_eq!(without_the_root(Some(root.path())), [Home, SessionBus]);
    }

    /// A process in a namespace that is not the initial one, or not read,
    /// is traceable under any Yama scope but the one that refuses every
    /// attach.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_process_outside_the_initial_namespace_is_traceable_unless_yama_refuses_every_attach() {
        let root = tempfile::tempdir().unwrap();
        let layout = Layout::under(root.path());
        let yama = layout.proc_root().unwrap().join("sys/kernel/yama");
        std::fs::create_dir_all(&yama).unwrap();
        for namespace in [UserNamespace::Private { mapped: 1 }, UserNamespace::Unread] {
            assert_eq!(
                process_unenforced(&layout, namespace),
                ProcessProtections::ALL,
                "no Yama"
            );
            std::fs::write(yama.join("ptrace_scope"), "1\n").unwrap();
            assert_eq!(
                process_unenforced(&layout, namespace),
                ProcessProtections::ALL,
                "scope 1"
            );
            std::fs::write(yama.join("ptrace_scope"), "3\n").unwrap();
            assert!(process_unenforced(&layout, namespace).is_empty(), "scope 3");
            std::fs::remove_file(yama.join("ptrace_scope")).unwrap();
        }
    }

    #[test]
    fn only_the_map_of_every_uid_to_itself_is_the_initial_namespaces() {
        assert!(is_initial_map("         0          0 4294967295\n"));
        assert!(!is_initial_map("      1000       1000          1\n"));
        assert!(!is_initial_map("0 0 4294967295\n1 1 1\n"));
        assert!(!is_initial_map("0 100000 4294967295\n"));
        assert!(!is_initial_map(""));
    }
}
