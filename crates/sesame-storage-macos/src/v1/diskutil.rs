//! Typed, bounded `diskutil` invocation and plist output parsing.
//!
//! All invocations use the absolute path `/usr/sbin/diskutil` with
//! `-plist` output. Human-readable output is never parsed. Every
//! invocation is single-shot and bounded by a deadline: a command that
//! does not exit in time is killed and reported as
//! [`DiskUtilError::Timeout`]. Convergence belongs to the caller.
//!
//! Identity fields are parsed as [`uuid::Uuid`] at this boundary. A
//! missing identity is `None`; a malformed identity rejects the document.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use serde::Deserialize;
use uuid::Uuid;

/// Absolute path to `diskutil`.
pub const DISKUTIL: &str = "/usr/sbin/diskutil";

/// Deadline for a query (`info`, `apfs list`, `list`).
pub const QUERY_TIMEOUT: Duration = Duration::from_secs(30);

/// Deadline for a mutation (`addVolume`, `mount`, `unmount`, ...).
pub const MUTATION_TIMEOUT: Duration = Duration::from_mins(2);

/// Bytes of stderr retained in an error.
const MAX_STDERR_BYTES: usize = 4096;

/// Bytes of stdout accepted from a query.
const MAX_STDOUT_BYTES: u64 = 16 * 1024 * 1024;

/// Error from a `diskutil` invocation.
#[derive(thiserror::Error)]
pub enum DiskUtilError {
    #[error("diskutil could not be executed")]
    Exec(#[source] std::io::Error),
    #[error("diskutil {subcommand} did not exit within {}ms", .timeout.as_millis())]
    Timeout {
        subcommand: &'static str,
        timeout: Duration,
    },
    #[error("diskutil {subcommand} failed (exit {})", .status.map_or_else(|| "signal".to_owned(), |code| code.to_string()))]
    NonZero {
        subcommand: &'static str,
        /// `None` when terminated by a signal.
        status: Option<i32>,
        /// Bounded, control-character-free stderr.
        stderr: String,
    },
    #[error("diskutil output exceeds {MAX_STDOUT_BYTES} bytes")]
    OutputTooLarge,
    #[error("failed to parse diskutil plist output")]
    Parse(#[from] plist::Error),
    #[error("argument is not UTF-8")]
    NonUtf8Argument,
}

impl std::fmt::Debug for DiskUtilError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(self, f)
    }
}

/// Everything a bounded run produced.
struct Completed {
    status: Option<i32>,
    success: bool,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

fn sanitize_stderr(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    let mut out: String = text
        .chars()
        .take(MAX_STDERR_BYTES)
        .map(|c| {
            if c.is_control() && c != '\n' {
                '\u{FFFD}'
            } else {
                c
            }
        })
        .collect();
    if text.chars().nth(MAX_STDERR_BYTES).is_some() {
        out.push('…');
    }
    out.trim_end().to_owned()
}

fn drain(
    mut reader: impl Read + Send + 'static,
    limit: u64,
) -> mpsc::Receiver<std::io::Result<Vec<u8>>> {
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        let mut buffer = Vec::new();
        let result = (&mut reader)
            .take(limit.saturating_add(1))
            .read_to_end(&mut buffer)
            .map(|_| buffer);
        let _ = sender.send(result);
    });
    receiver
}

/// Run `diskutil` with `args`, killing it if it outlives `timeout`.
fn run_bounded(
    subcommand: &'static str,
    args: &[&str],
    timeout: Duration,
) -> Result<Completed, DiskUtilError> {
    let mut child: Child = Command::new(DISKUTIL)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(DiskUtilError::Exec)?;
    let stdout = child
        .stdout
        .take()
        .map(|pipe| drain(pipe, MAX_STDOUT_BYTES));
    let stderr = child
        .stderr
        .take()
        .map(|pipe| drain(pipe, u64::try_from(MAX_STDERR_BYTES).unwrap_or(u64::MAX)));

    // Retain child ownership until it is reaped so deadline handling never
    // waits for process exit before it can request termination.
    let started = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {}
            Err(source) => {
                child.kill().map_err(DiskUtilError::Exec)?;
                child.wait().map_err(DiskUtilError::Exec)?;
                return Err(DiskUtilError::Exec(source));
            }
        }
        let remaining = timeout.saturating_sub(started.elapsed());
        if remaining.is_zero() {
            child.kill().map_err(DiskUtilError::Exec)?;
            child.wait().map_err(DiskUtilError::Exec)?;
            return Err(DiskUtilError::Timeout {
                subcommand,
                timeout,
            });
        }
        std::thread::sleep(remaining.min(Duration::from_millis(10)));
    };
    let collect = |receiver: Option<mpsc::Receiver<std::io::Result<Vec<u8>>>>| -> Result<Vec<u8>, DiskUtilError> {
        match receiver {
            None => Ok(Vec::new()),
            Some(receiver) => receiver
                .recv()
                .map_err(|_| DiskUtilError::Exec(std::io::Error::other("output reader vanished")))?
                .map_err(DiskUtilError::Exec),
        }
    };
    let stdout = collect(stdout)?;
    check_output(&stdout)?;
    Ok(Completed {
        status: status.code(),
        success: status.success(),
        stdout,
        stderr: collect(stderr)?,
    })
}

fn require_success(subcommand: &'static str, completed: &Completed) -> Result<(), DiskUtilError> {
    if completed.success {
        Ok(())
    } else {
        Err(DiskUtilError::NonZero {
            subcommand,
            status: completed.status,
            stderr: sanitize_stderr(&completed.stderr),
        })
    }
}

fn check_output(bytes: &[u8]) -> Result<(), DiskUtilError> {
    if u64::try_from(bytes.len()).map_err(|_| DiskUtilError::OutputTooLarge)? > MAX_STDOUT_BYTES {
        return Err(DiskUtilError::OutputTooLarge);
    }
    Ok(())
}

// Only the three Apple response schemas can be selected by a query.
// The internal message codec has no role in interpreting these plists.
trait PlistOutput: Sized {
    fn parse_output(bytes: &[u8]) -> Result<Self, DiskUtilError>;

    fn read_query(subcommand: &'static str, args: &[&str]) -> Result<Self, DiskUtilError> {
        let completed = run_bounded(subcommand, args, QUERY_TIMEOUT)?;
        require_success(subcommand, &completed)?;
        Self::parse_output(&completed.stdout)
    }
}

macro_rules! plist_outputs {
    ($($output:ty),+ $(,)?) => {$(
        impl PlistOutput for $output {
            fn parse_output(bytes: &[u8]) -> Result<Self, DiskUtilError> {
                check_output(bytes)?;
                plist::from_reader_xml(std::io::Cursor::new(bytes)).map_err(DiskUtilError::Parse)
            }
        }
    )+};
}

plist_outputs!(DiskUtilInfo, DiskUtilApfsList, DiskUtilList);

/// Run a mutation for its exit status only.
///
/// # Errors
///
/// Execution failure, timeout, or non-zero exit with bounded stderr.
pub fn mutate(subcommand: &'static str, args: &[&str]) -> Result<(), DiskUtilError> {
    let completed = run_bounded(subcommand, args, MUTATION_TIMEOUT)?;
    require_success(subcommand, &completed)
}

/// Convert a path argument, rejecting non-UTF-8.
///
/// # Errors
///
/// [`DiskUtilError::NonUtf8Argument`].
pub fn path_argument(path: &Path) -> Result<&str, DiskUtilError> {
    path.to_str().ok_or(DiskUtilError::NonUtf8Argument)
}

// ============================================================================
// Identity parsing
// ============================================================================

/// A UUID as `diskutil` prints it, parsed strictly. An absent key
/// deserializes as `None` through `Option`; a present but malformed
/// value is a parse error, never silently dropped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DiskUuid(pub Uuid);

impl<'de> Deserialize<'de> for DiskUuid {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Uuid::parse_str(&text)
            .map(Self)
            .map_err(|_| serde::de::Error::custom("invalid disk UUID"))
    }
}

// ============================================================================
// diskutil info -plist
// ============================================================================

/// Parsed output of `diskutil info -plist <volume>`.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct DiskUtilInfo {
    /// Parent whole disk device identifier (e.g. "disk3").
    #[serde(default)]
    pub parent_whole_disk: String,
    /// Whether global permissions (ownership) are enabled on this volume.
    #[serde(default)]
    pub global_permissions_enabled: bool,
    /// Current mount point, if mounted.
    pub mount_point: Option<PathBuf>,
    /// Volume UUID.
    #[serde(rename = "VolumeUUID")]
    pub volume_uuid: Option<DiskUuid>,
    /// Volume name.
    #[serde(rename = "VolumeName")]
    pub volume_name: Option<String>,
    /// Whether `FileVault` is enabled on this specific volume.
    #[serde(rename = "FileVault", default)]
    pub file_vault: bool,
    /// Whether the volume is locked (encrypted and not unlocked).
    #[serde(default)]
    pub locked: bool,
    /// Device identifier (e.g. "disk3s7").
    #[serde(default)]
    pub device_identifier: String,
    /// APFS container reference (e.g. "disk3").
    #[serde(rename = "APFSContainerReference", default)]
    pub apfs_container_reference: String,
    /// APFS container UUID.
    #[serde(rename = "APFSContainerUUID")]
    pub apfs_container_uuid: Option<DiskUuid>,
}

impl DiskUtilInfo {
    /// Query info for a volume by device identifier or UUID.
    ///
    /// # Errors
    ///
    /// Execution failure, timeout, non-zero exit, or malformed output.
    pub fn for_volume(volume: &str) -> Result<Self, DiskUtilError> {
        Self::read_query("info", &["info", "-plist", volume])
    }

    /// Query info for the volume mounted at `path`.
    ///
    /// # Errors
    ///
    /// As [`Self::for_volume`]; `diskutil` exits non-zero when nothing is
    /// mounted at `path`.
    pub fn for_path(path: &Path) -> Result<Self, DiskUtilError> {
        Self::for_volume(path_argument(path)?)
    }

    /// Parse from bytes (fixtures and tests).
    ///
    /// # Errors
    ///
    /// Malformed plist.
    pub fn parse(bytes: &[u8]) -> Result<Self, DiskUtilError> {
        Self::parse_output(bytes)
    }

    /// Whether this volume is currently mounted.
    #[must_use]
    pub fn is_mounted(&self) -> bool {
        self.mount_point
            .as_ref()
            .is_some_and(|mp| !mp.as_os_str().is_empty())
    }
}

// ============================================================================
// diskutil apfs list -plist
// ============================================================================

/// Parsed output of `diskutil apfs list -plist`.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct DiskUtilApfsList {
    #[serde(default)]
    pub containers: Vec<ApfsContainer>,
}

impl DiskUtilApfsList {
    /// Query the full APFS container and volume listing.
    ///
    /// # Errors
    ///
    /// Execution failure, timeout, non-zero exit, or malformed output.
    pub fn query() -> Result<Self, DiskUtilError> {
        Self::read_query("apfs list", &["apfs", "list", "-plist"])
    }

    /// Parse a listing from bytes (fixtures and tests).
    ///
    /// # Errors
    ///
    /// Malformed plist.
    pub fn parse(bytes: &[u8]) -> Result<Self, DiskUtilError> {
        Self::parse_output(bytes)
    }

    /// Every `(container, volume)` pair in listing order.
    pub fn volumes(&self) -> impl Iterator<Item = (&ApfsContainer, &ApfsVolume)> {
        self.containers.iter().flat_map(|container| {
            container
                .volumes
                .iter()
                .map(move |volume| (container, volume))
        })
    }
}

/// An APFS container from `diskutil apfs list`.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct ApfsContainer {
    /// Container reference (e.g. "disk3").
    #[serde(default)]
    pub container_reference: String,
    /// Container UUID; `None` when `diskutil` omitted it.
    #[serde(rename = "ContainerUUID")]
    pub container_uuid: Option<DiskUuid>,
    /// Volumes within this container.
    #[serde(default)]
    pub volumes: Vec<ApfsVolume>,
}

/// An APFS volume from `diskutil apfs list`.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct ApfsVolume {
    /// Volume name.
    pub name: Option<String>,
    /// Volume UUID; `None` when `diskutil` omitted it.
    #[serde(rename = "APFSVolumeUUID")]
    pub volume_uuid: Option<DiskUuid>,
    /// Device identifier (e.g. "disk3s7").
    #[serde(default)]
    pub device_identifier: String,
    /// Whether `FileVault` encryption is enabled.
    #[serde(rename = "FileVault", default)]
    pub file_vault: Option<bool>,
    /// Whether the volume is locked (encrypted, credential unavailable).
    #[serde(default)]
    pub locked: Option<bool>,
    /// Volume roles (e.g. `["Data"]`, `["System"]`).
    #[serde(default)]
    pub roles: Vec<String>,
}

// ============================================================================
// diskutil list -plist
// ============================================================================

/// Parsed output of `diskutil list -plist`.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct DiskUtilList {
    pub all_disks_and_partitions: Vec<DiskInfo>,
}

impl DiskUtilList {
    /// Query the full disk listing.
    ///
    /// # Errors
    ///
    /// Execution failure, timeout, non-zero exit, or malformed output.
    pub fn query() -> Result<Self, DiskUtilError> {
        Self::read_query("list", &["list", "-plist"])
    }
}

/// A disk from `diskutil list`.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct DiskInfo {
    /// Whether this is an OS-internal disk.
    #[serde(rename = "OSInternal", default)]
    pub os_internal: bool,
    /// Device identifier.
    #[serde(default)]
    pub device_identifier: String,
    /// Size in bytes.
    #[serde(rename = "Size", default)]
    pub size_bytes: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(super) const CONTAINER: &str = "c621463f-3a0e-4b83-b07c-3e3f1a12b7d9";
    pub(super) const SYSTEM: &str = "11111111-2222-3333-4444-555555555555";
    pub(super) const WORKSPACE: &str = "a1b2c3d4-e5f6-7890-abcd-ef1234567890";

    fn uuid(text: &str) -> DiskUuid {
        DiskUuid(Uuid::parse_str(text).unwrap())
    }

    #[test]
    fn parse_apfs_list_with_typed_identity() {
        let plist_xml = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Containers</key>
    <array>
        <dict>
            <key>ContainerReference</key>
            <string>disk3</string>
            <key>ContainerUUID</key>
            <string>{CONTAINER}</string>
            <key>Volumes</key>
            <array>
                <dict>
                    <key>Name</key>
                    <string>Macintosh HD</string>
                    <key>APFSVolumeUUID</key>
                    <string>{SYSTEM}</string>
                    <key>DeviceIdentifier</key>
                    <string>disk3s1</string>
                    <key>FileVault</key>
                    <false/>
                    <key>Roles</key>
                    <array><string>System</string></array>
                </dict>
                <dict>
                    <key>Name</key>
                    <string>Workspace</string>
                    <key>APFSVolumeUUID</key>
                    <string>{WORKSPACE}</string>
                    <key>DeviceIdentifier</key>
                    <string>disk3s7</string>
                    <key>FileVault</key>
                    <true/>
                    <key>Locked</key>
                    <true/>
                    <key>Roles</key>
                    <array/>
                </dict>
            </array>
        </dict>
    </array>
</dict>
</plist>"#
        );
        let parsed = DiskUtilApfsList::parse(plist_xml.as_bytes()).unwrap();
        assert_eq!(parsed.containers.len(), 1);
        let container = &parsed.containers[0];
        assert_eq!(container.container_reference, "disk3");
        assert_eq!(container.container_uuid, Some(uuid(CONTAINER)));
        assert_eq!(parsed.volumes().count(), 2);
        let system = &container.volumes[0];
        assert_eq!(system.volume_uuid, Some(uuid(SYSTEM)));
        assert_eq!(system.roles, vec!["System"]);
        assert_eq!(system.locked, None);
        let workspace = &container.volumes[1];
        assert_eq!(workspace.volume_uuid, Some(uuid(WORKSPACE)));
        assert_eq!(workspace.file_vault, Some(true));
        assert_eq!(workspace.locked, Some(true));
    }

    #[test]
    fn oversized_plists_are_refused_before_parsing() {
        let bytes = vec![0; usize::try_from(MAX_STDOUT_BYTES).unwrap() + 1];
        assert!(matches!(
            DiskUtilInfo::parse(&bytes),
            Err(DiskUtilError::OutputTooLarge)
        ));
        assert!(matches!(
            DiskUtilApfsList::parse(&bytes),
            Err(DiskUtilError::OutputTooLarge)
        ));
        assert!(matches!(
            DiskUtilList::parse_output(&bytes),
            Err(DiskUtilError::OutputTooLarge)
        ));
    }

    #[test]
    fn disk_listing_admits_an_exact_fit_xml_document() {
        let mut bytes = br#"<plist version="1.0"><dict><key>AllDisksAndPartitions</key><array/></dict></plist>"#.to_vec();
        bytes.resize(usize::try_from(MAX_STDOUT_BYTES).unwrap(), b' ');
        let disks = DiskUtilList::parse_output(&bytes).unwrap();
        assert_eq!(disks.all_disks_and_partitions.len(), 0);
    }

    #[test]
    fn malformed_uuid_is_a_parse_error_not_a_default() {
        let plist_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>Containers</key><array><dict>
<key>ContainerUUID</key><string>not-a-uuid</string>
<key>Volumes</key><array/></dict></array></dict></plist>"#;
        assert!(matches!(
            DiskUtilApfsList::parse(plist_xml.as_bytes()),
            Err(DiskUtilError::Parse(_))
        ));
    }

    #[test]
    fn missing_uuid_is_none() {
        let plist_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>Containers</key><array><dict>
<key>ContainerReference</key><string>disk3</string>
<key>Volumes</key><array><dict><key>Name</key><string>Workspace</string></dict></array>
</dict></array></dict></plist>"#;
        let parsed = DiskUtilApfsList::parse(plist_xml.as_bytes()).unwrap();
        assert_eq!(parsed.containers[0].container_uuid, None);
        assert_eq!(parsed.containers[0].volumes[0].volume_uuid, None);
    }

    #[test]
    fn parse_info_fixture() {
        let plist_xml = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>ParentWholeDisk</key>
    <string>disk3</string>
    <key>GlobalPermissionsEnabled</key>
    <true/>
    <key>MountPoint</key>
    <string>/workspace</string>
    <key>VolumeUUID</key>
    <string>{WORKSPACE}</string>
    <key>VolumeName</key>
    <string>Workspace</string>
    <key>FileVault</key>
    <true/>
    <key>Locked</key>
    <false/>
    <key>DeviceIdentifier</key>
    <string>disk3s7</string>
    <key>APFSContainerReference</key>
    <string>disk3</string>
    <key>APFSContainerUUID</key>
    <string>{CONTAINER}</string>
</dict>
</plist>"#
        );
        let parsed = DiskUtilInfo::parse(plist_xml.as_bytes()).unwrap();
        assert!(parsed.global_permissions_enabled);
        assert_eq!(parsed.mount_point.as_deref(), Some(Path::new("/workspace")));
        assert_eq!(parsed.volume_uuid, Some(uuid(WORKSPACE)));
        assert_eq!(parsed.apfs_container_uuid, Some(uuid(CONTAINER)));
        assert!(parsed.file_vault);
        assert!(!parsed.locked);
        assert!(parsed.is_mounted());
    }

    #[test]
    fn parse_info_unmounted() {
        let plist_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>ParentWholeDisk</key><string>disk3</string>
<key>DeviceIdentifier</key><string>disk3s7</string>
</dict></plist>"#;
        let parsed = DiskUtilInfo::parse(plist_xml).unwrap();
        assert!(!parsed.is_mounted());
        assert!(parsed.volume_uuid.is_none());
        assert!(parsed.apfs_container_uuid.is_none());
    }

    #[test]
    fn failed_commands_keep_stderr_out_of_the_diagnostic() {
        for (status, label) in [(None, "signal"), (Some(1), "1")] {
            let completed = Completed {
                status,
                success: false,
                stdout: Vec::new(),
                stderr: b"private-marker".to_vec(),
            };
            let error = require_success("info", &completed).unwrap_err();
            assert_eq!(format!("{error:?}"), error.to_string());
            assert_eq!(
                error.to_string(),
                format!("diskutil info failed (exit {label})")
            );
            assert!(
                matches!(error, DiskUtilError::NonZero { stderr, .. } if stderr == "private-marker")
            );
        }
    }

    #[test]
    fn stderr_is_bounded_and_control_free() {
        let noisy = format!("bad\x1b[31m{}", "x".repeat(MAX_STDERR_BYTES * 2));
        let sanitized = sanitize_stderr(noisy.as_bytes());
        assert!(sanitized.starts_with("bad\u{FFFD}[31m"));
        assert!(sanitized.ends_with('…'));
        assert!(sanitized.chars().count() <= MAX_STDERR_BYTES + 1);
    }

    #[test]
    fn non_utf8_path_is_rejected_before_execution() {
        use std::os::unix::ffi::OsStrExt;
        let path = Path::new(std::ffi::OsStr::from_bytes(b"/work\xffspace"));
        assert!(matches!(
            DiskUtilInfo::for_path(path),
            Err(DiskUtilError::NonUtf8Argument)
        ));
    }
}
