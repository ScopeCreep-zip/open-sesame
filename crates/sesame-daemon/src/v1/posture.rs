//! What a daemon's process runs under beside its confinement
//! ([`ProcessPosture`]): the I/O its bus sessions run on, the user
//! namespace it runs in, and the home directory custody's user policy is
//! bounded at. Read once, by [`crate::v1::confine`], before the sandbox
//! applies: a confined daemon is granted neither its uid map nor the
//! account database.

use sesame_layout::v1::Layout;
use sesame_types::v1::{ProcessPosture, UserNamespace};

/// This process's posture, fixed by [`fix`].
static PROCESS: std::sync::OnceLock<ProcessPosture> = std::sync::OnceLock::new();

/// Read this process's posture and keep it for the process's life. The
/// first call reads; a later one returns what the first kept.
///
/// # Errors
///
/// The platform's process filesystem is not known, or the uid map is read
/// and is not in its documented form. A namespace the process is refused
/// is no error: it is reported unread.
pub(crate) fn fix(layout: &Layout) -> anyhow::Result<&'static ProcessPosture> {
    if let Some(fixed) = PROCESS.get() {
        return Ok(fixed);
    }
    let read = ProcessPosture {
        transport_io: sesame_bus::v1::io::transport_io(),
        user_namespace: user_namespace(layout)?,
        custody_home: custody_home(),
    };
    Ok(PROCESS.get_or_init(|| read))
}

/// This process's posture, as [`crate::v1::confine`] fixed it.
///
/// # Panics
///
/// Before [`crate::v1::confine`] has run: a daemon announces itself only
/// once confined.
#[must_use]
pub fn process_posture() -> &'static ProcessPosture {
    PROCESS
        .get()
        .expect("confine fixes the process posture before the daemon announces itself")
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
            .context("this platform has no process filesystem")?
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
                    "the uid map is not read: the process posture reports the user namespace unread"
                );
                return Ok(UserNamespace::Unread);
            }
        };
        let mapped = mapped_uids(&map)
            .with_context(|| format!("{} is malformed: {map:?}", path.display()))?;
        match link {
            Err(error) if is_initial_map(&map) => {
                tracing::warn!(
                    path = %namespace.display(),
                    %error,
                    "the user namespace link is not read and the uid map is the initial \
                     namespace's: the process posture reports the user namespace unread"
                );
                Ok(UserNamespace::Unread)
            }
            Err(error) => {
                tracing::info!(
                    path = %namespace.display(),
                    %error,
                    mapped,
                    "the user namespace link is not read: the uid map is a private namespace's"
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

/// The home directory custody's user policy is bounded at.
fn custody_home() -> Option<std::path::PathBuf> {
    #[cfg(unix)]
    {
        sesame_platform_unix::v1::custody::user_home().map(std::path::Path::to_path_buf)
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
    /// and reading the posture does not fail.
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

    #[test]
    fn only_the_map_of_every_uid_to_itself_is_the_initial_namespaces() {
        assert!(is_initial_map("         0          0 4294967295\n"));
        assert!(!is_initial_map("      1000       1000          1\n"));
        assert!(!is_initial_map("0 0 4294967295\n1 1 1\n"));
        assert!(!is_initial_map("0 100000 4294967295\n"));
        assert!(!is_initial_map(""));
    }
}
