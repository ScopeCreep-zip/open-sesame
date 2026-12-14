//! `LaunchDaemon` definitions and `launchctl` lifecycle.
//!
//! Two system daemons exist, both installed by the package and both
//! identified by generated product identity:
//!
//! - the workspace helper: a Mach-service listener launchd starts on
//!   demand (`MachServices`);
//! - the boot mounter: runs once at load (`RunAtLoad`), mounts the
//!   enrolled volume, and exits. It takes no arguments and reads only
//!   the root-owned enrollment.
//!
//! This module renders plist content and drives `launchctl`; it has no
//! file I/O. Callers write plists under descriptor-relative custody of
//! `MACOS_LAUNCH_DAEMONS_DIR`.

use std::process::{Command, Stdio};

/// Absolute path to `launchctl`.
pub const LAUNCHCTL: &str = "/bin/launchctl";

/// launchd domain for system daemons.
pub const SYSTEM_DOMAIN: &str = "system";

fn xml_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// A `LaunchDaemon` plist for the on-demand helper Mach service.
#[must_use]
pub fn helper_plist(label: &str, program: &str, mach_service: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{label}</string>
    <key>Program</key>
    <string>{program}</string>
    <key>ProgramArguments</key>
    <array>
        <string>{program}</string>
        <string>serve</string>
    </array>
    <key>MachServices</key>
    <dict>
        <key>{mach_service}</key>
        <true/>
    </dict>
    <key>RunAtLoad</key>
    <false/>
    <key>ProcessType</key>
    <string>Adaptive</string>
</dict>
</plist>
"#,
        label = xml_escape(label),
        program = xml_escape(program),
        mach_service = xml_escape(mach_service),
    )
}

/// A `LaunchDaemon` plist for the boot mounter.
#[must_use]
pub fn mounter_plist(label: &str, program: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{label}</string>
    <key>Program</key>
    <string>{program}</string>
    <key>ProgramArguments</key>
    <array>
        <string>{program}</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <false/>
    <key>ProcessType</key>
    <string>Background</string>
</dict>
</plist>
"#,
        label = xml_escape(label),
        program = xml_escape(program),
    )
}

/// Whether a system service is registered with launchd.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceRegistration {
    Loaded,
    Absent,
}

/// Failure of a `launchctl` invocation.
#[derive(Debug, thiserror::Error)]
pub enum LaunchctlError {
    #[error("launchctl execution failed: {0}")]
    Exec(#[source] std::io::Error),
    #[error("launchctl {subcommand} exited with status {status}: {stderr}")]
    NonZero {
        subcommand: &'static str,
        status: i32,
        stderr: String,
    },
}

fn launchctl(subcommand: &'static str, args: &[&str]) -> Result<(), LaunchctlError> {
    let output = Command::new(LAUNCHCTL)
        .arg(subcommand)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .map_err(LaunchctlError::Exec)?;
    if output.status.success() {
        Ok(())
    } else {
        Err(LaunchctlError::NonZero {
            subcommand,
            status: output.status.code().unwrap_or(-1),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        })
    }
}

/// `launchctl print system/<label>`: exit 0 means registered.
///
/// # Errors
///
/// Execution failure only; a non-zero exit is `Absent`.
pub fn registration(label: &str) -> Result<ServiceRegistration, LaunchctlError> {
    let status = Command::new(LAUNCHCTL)
        .args(["print", &format!("{SYSTEM_DOMAIN}/{label}")])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(LaunchctlError::Exec)?;
    Ok(if status.success() {
        ServiceRegistration::Loaded
    } else {
        ServiceRegistration::Absent
    })
}

/// `launchctl bootstrap system <plist>`.
///
/// # Errors
///
/// Execution failure or non-zero exit.
pub fn bootstrap(plist_path: &str) -> Result<(), LaunchctlError> {
    launchctl("bootstrap", &[SYSTEM_DOMAIN, plist_path])
}

/// `launchctl bootout system/<label>`.
///
/// # Errors
///
/// Execution failure or non-zero exit.
pub fn bootout(label: &str) -> Result<(), LaunchctlError> {
    launchctl("bootout", &[&format!("{SYSTEM_DOMAIN}/{label}")])
}

/// `launchctl kickstart -k system/<label>`: run the mounter now.
///
/// # Errors
///
/// Execution failure or non-zero exit.
pub fn kickstart(label: &str) -> Result<(), LaunchctlError> {
    launchctl("kickstart", &["-k", &format!("{SYSTEM_DOMAIN}/{label}")])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn helper_plist_registers_mach_service_and_serve_argument() {
        let plist = helper_plist(
            "io.example.helper",
            "/Library/PrivilegedHelperTools/io.example.helper",
            "io.example.helper",
        );
        assert!(plist.contains("<key>MachServices</key>"));
        assert!(plist.contains("<key>io.example.helper</key>"));
        assert!(plist.contains("<string>serve</string>"));
        assert!(plist.contains("<key>RunAtLoad</key>\n    <false/>"));
    }

    #[test]
    fn mounter_plist_runs_at_load_without_arguments() {
        let plist = mounter_plist(
            "io.example.mounter",
            "/Library/PrivilegedHelperTools/io.example.mounter",
        );
        assert!(plist.contains("<key>RunAtLoad</key>\n    <true/>"));
        assert!(!plist.contains("MachServices"));
        let arguments = plist.split("<key>ProgramArguments</key>").nth(1).unwrap();
        assert_eq!(
            arguments.matches("<string>").count(),
            2,
            "program plus its argv[0] only"
        );
    }

    #[test]
    fn plist_values_are_xml_escaped() {
        let plist = mounter_plist("a<b", "/x&y");
        assert!(plist.contains("a&lt;b"));
        assert!(plist.contains("/x&amp;y"));
        assert!(!plist.contains("a<b"));
    }

    #[test]
    fn parsed_plists_round_trip_through_the_plist_crate() {
        let value: plist::Value = plist::from_reader_xml(std::io::Cursor::new(
            helper_plist("l", "/p", "m").as_bytes(),
        ))
        .unwrap();
        let dict = value.as_dictionary().unwrap();
        assert_eq!(
            dict.get("Label").and_then(plist::Value::as_string),
            Some("l")
        );
        assert!(
            dict.get("MachServices")
                .and_then(plist::Value::as_dictionary)
                .unwrap()
                .contains_key("m")
        );
    }
}
