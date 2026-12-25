//! Linux packaging artifacts rendered from generated product identity.
//!
//! Unit names, the socket path, the state and runtime directories and the
//! polkit action ids all derive from `OPEN_SESAME_DOMAIN`, so they cannot
//! be static files in the repository. `sesame-storage-helper
//! render-linux-units <dir>` writes them at build time and packaging
//! installs the result:
//!
//! | file | installed at |
//! |---|---|
//! | `<domain>.workspace-helper.socket` | `/usr/lib/systemd/system/` |
//! | `<domain>.workspace-helper.service` | `/usr/lib/systemd/system/` |
//! | `<domain>.conf` (tmpfiles) | `/usr/lib/tmpfiles.d/` |
//! | `<domain>.policy` (polkit actions) | `/usr/share/polkit-1/actions/` |
//! | `90-<domain>.preset` | `/usr/lib/systemd/system-preset/` |
//! | `product-identity.json` | `/usr/share/open-sesame/` |
//!
//! The preset enables the socket where a package applies the preset
//! policy (`systemctl preset`); the service starts on the first
//! connection.
//!
//! Socket contract, in the settings of `systemd.socket(5)`: one
//! `SOCK_SEQPACKET` listener, `Accept=no`, `PassPIDFD=yes`,
//! `AcceptFileDescriptors=no`, `PassCredentials=no`, `PassSecurity=no`,
//! node `0666` root:root under a root-owned `0755` runtime directory.
//! systemd 258 introduced `PassPIDFD=` and `AcceptFileDescriptors=`. An
//! older service manager ignores both settings, and the helper sets each
//! option on the listener it is handed. Both units state
//! `ConditionKernelVersion=` for the first kernel with every option the
//! helper requires. On an older kernel the socket is not bound, and every
//! client finds no helper.
//! Reachability is not authorization: the helper authenticates every
//! connection from kernel credentials and asks polkit, about the
//! connector's process, for the right each operation requires.

use std::path::{Path, PathBuf};

use sesame_types::v1::{
    AuthorizationRight, IDENTITY_MANIFEST_JSON, LINUX_HELPER_FD_NAME, LINUX_HELPER_INSTALL_PATH,
    LINUX_HELPER_RUNTIME_DIR, LINUX_HELPER_SERVICE_UNIT, LINUX_HELPER_SOCKET_PATH,
    LINUX_HELPER_SOCKET_UNIT, LINUX_HELPER_STATE_DIR, PRODUCT_DOMAIN, PeerAttestation,
};

use super::authentication::{DAEMON_DETAIL, INSTALLATION_DETAIL, WORKSPACE_DETAIL};

/// One rendered artifact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Artifact {
    /// File name inside the render directory.
    pub name: String,
    pub contents: String,
}

/// The condition both units state: the kernel release with every member
/// of [`PeerAttestation`] the helper does not serve without.
fn kernel_condition() -> String {
    format!(
        "ConditionKernelVersion=>={}",
        PeerAttestation::minimum_release()
    )
}

/// The socket unit.
#[must_use]
pub fn socket_unit() -> String {
    let kernel = kernel_condition();
    format!(
        "[Unit]\n\
         Description=Open Sesame workspace helper socket\n\
         Documentation=https://github.com/ScopeCreep-zip/open-sesame\n\
         {kernel}\n\
         \n\
         [Socket]\n\
         ListenSequentialPacket={LINUX_HELPER_SOCKET_PATH}\n\
         FileDescriptorName={LINUX_HELPER_FD_NAME}\n\
         SocketUser=root\n\
         SocketGroup=root\n\
         SocketMode=0666\n\
         DirectoryMode=0755\n\
         RemoveOnStop=yes\n\
         Accept=no\n\
         PassPIDFD=yes\n\
         AcceptFileDescriptors=no\n\
         PassCredentials=no\n\
         PassSecurity=no\n\
         \n\
         [Install]\n\
         WantedBy=sockets.target\n"
    )
}

/// The service unit. Hardened to the helper's actual needs. The backend
/// creates `/workspace` with `mkdirat` on a descriptor for `/`, so the
/// root directory itself must stay writable: `ProtectSystem=full`
/// (read-only `/usr`, `/boot`, `/efi`, `/etc`) rather than `strict`
/// (read-only `/`). `/workspace` is listed with `-` because it does not
/// exist before the first apply. The capability bounding set limits
/// what the service can do with that write access to directory
/// creation and ownership changes. The system bus, on which the helper
/// asks polkit, is an `AF_UNIX` socket.
#[must_use]
pub fn service_unit() -> String {
    let kernel = kernel_condition();
    format!(
        "[Unit]\n\
         Description=Open Sesame workspace helper\n\
         Documentation=https://github.com/ScopeCreep-zip/open-sesame\n\
         Requires={LINUX_HELPER_SOCKET_UNIT}\n\
         After={LINUX_HELPER_SOCKET_UNIT}\n\
         {kernel}\n\
         \n\
         [Service]\n\
         Type=simple\n\
         ExecStart={LINUX_HELPER_INSTALL_PATH}\n\
         Restart=on-failure\n\
         RestartSec=2\n\
         TimeoutStopSec=30\n\
         User=root\n\
         Group=root\n\
         \n\
         NoNewPrivileges=yes\n\
         ProtectSystem=full\n\
         ProtectHome=yes\n\
         ReadWritePaths={LINUX_HELPER_STATE_DIR}\n\
         ReadWritePaths=-/workspace\n\
         ProtectKernelTunables=yes\n\
         ProtectKernelModules=yes\n\
         ProtectKernelLogs=yes\n\
         ProtectControlGroups=yes\n\
         ProtectClock=yes\n\
         ProtectHostname=yes\n\
         PrivateNetwork=yes\n\
         PrivateTmp=yes\n\
         PrivateDevices=yes\n\
         RestrictAddressFamilies=AF_UNIX\n\
         RestrictNamespaces=yes\n\
         RestrictRealtime=yes\n\
         RestrictSUIDSGID=yes\n\
         LockPersonality=yes\n\
         MemoryDenyWriteExecute=yes\n\
         SystemCallArchitectures=native\n\
         SystemCallFilter=@system-service\n\
         SystemCallFilter=~@privileged @resources\n\
         SystemCallFilter=chown fchown fchownat\n\
         CapabilityBoundingSet=CAP_CHOWN CAP_FOWNER CAP_DAC_OVERRIDE CAP_DAC_READ_SEARCH\n\
         AmbientCapabilities=\n\
         UMask=0077\n\
         LimitNOFILE=1024\n\
         LimitCORE=0\n\
         Environment=RUST_LOG=warn\n"
    )
}

/// tmpfiles.d configuration creating the runtime and state directories
/// with the custody modes the helper verifies.
#[must_use]
pub fn tmpfiles() -> String {
    format!(
        "# Open Sesame workspace helper directories (custody-verified by the helper)\n\
         d {LINUX_HELPER_RUNTIME_DIR} 0755 root root -\n\
         d {LINUX_HELPER_STATE_DIR} 0700 root root -\n"
    )
}

/// The polkit action file: one action per right, named as the right is
/// named on macOS. The administrative right needs an administrator, kept
/// for the active session. The destructive right needs one every time
/// and implies the administrative. The audit enrollment right is granted
/// by default and implies nothing: an enrollment acts on the history of
/// the uid that asks, which custody stores under that uid and bounds per
/// account. The helper asks polkit for it on every enrollment, so a
/// host's rule restricts or refuses it. The service right is granted by
/// default and implies nothing on the same ground: a service is one of the
/// product's own daemons under the uid that asks, one per daemon and uid,
/// and polkit is asked on every run.
#[must_use]
pub fn polkit_actions() -> String {
    let actions: String = AuthorizationRight::ALL
        .into_iter()
        .map(polkit_action)
        .collect();
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!DOCTYPE policyconfig PUBLIC \"-//freedesktop//DTD PolicyKit Policy Configuration 1.0//EN\"\n\
         \x20       \"https://www.freedesktop.org/standards/PolicyKit/1/policyconfig.dtd\">\n\
         <policyconfig>\n\
         \x20 <vendor>Open Sesame</vendor>\n\
         \x20 <vendor_url>https://github.com/ScopeCreep-zip/open-sesame</vendor_url>\n\
         {actions}\
         </policyconfig>\n"
    )
}

/// The action of `right`: its description, its message naming the detail
/// the authorizer sends, its default for a subject of any session, of an
/// inactive one and of an active one, and the right it implies.
fn polkit_action(right: AuthorizationRight) -> String {
    const ADMINISTRATOR: &str = "auth_admin";
    const GRANTED: [&str; 3] = ["yes"; 3];
    let (description, message, [any, inactive, active], implied) = match right {
        AuthorizationRight::Administrative => (
            "Configure the managed workspace storage",
            format!(
                "Authentication is required to create or repair the workspace storage at \
                 $({WORKSPACE_DETAIL})."
            ),
            [ADMINISTRATOR, ADMINISTRATOR, "auth_admin_keep"],
            None,
        ),
        AuthorizationRight::Destructive => (
            "Destroy the managed workspace storage",
            format!(
                "Authentication is required to destroy the workspace storage at \
                 $({WORKSPACE_DETAIL}) and everything in it."
            ),
            [ADMINISTRATOR; 3],
            Some(AuthorizationRight::Administrative),
        ),
        AuthorizationRight::AuditEnrollment => (
            "Enroll an audit history in the storage helper's custody",
            format!(
                "Authentication is required to hold the audit history of installation \
                 $({INSTALLATION_DETAIL}) in the storage helper's custody."
            ),
            GRANTED,
            None,
        ),
        AuthorizationRight::ServiceRun => (
            "Run an Open Sesame daemon of your account as a service of the system",
            format!(
                "Authentication is required to run $({DAEMON_DETAIL}) as a service of the \
                 system under your account."
            ),
            GRANTED,
            None,
        ),
    };
    let implied = implied.map_or_else(String::new, |implied| {
        format!(
            "\x20   <annotate key=\"org.freedesktop.policykit.imply\">{}</annotate>\n",
            implied.name()
        )
    });
    format!(
        "\n\
         \x20 <action id=\"{id}\">\n\
         \x20   <description>{description}</description>\n\
         \x20   <message>{message}</message>\n\
         \x20   <defaults>\n\
         \x20     <allow_any>{any}</allow_any>\n\
         \x20     <allow_inactive>{inactive}</allow_inactive>\n\
         \x20     <allow_active>{active}</allow_active>\n\
         \x20   </defaults>\n\
         {implied}\
         \x20 </action>\n",
        id = right.name()
    )
}

/// The systemd preset: the socket enabled, the socket-activated service
/// left to it.
#[must_use]
pub fn system_preset() -> String {
    format!("enable {LINUX_HELPER_SOCKET_UNIT}\n")
}

/// Every artifact, with its render-directory file name.
#[must_use]
pub fn artifacts() -> Vec<Artifact> {
    vec![
        Artifact {
            name: format!("90-{PRODUCT_DOMAIN}.preset"),
            contents: system_preset(),
        },
        Artifact {
            name: LINUX_HELPER_SOCKET_UNIT.to_owned(),
            contents: socket_unit(),
        },
        Artifact {
            name: LINUX_HELPER_SERVICE_UNIT.to_owned(),
            contents: service_unit(),
        },
        Artifact {
            name: format!("{PRODUCT_DOMAIN}.conf"),
            contents: tmpfiles(),
        },
        Artifact {
            name: format!("{PRODUCT_DOMAIN}.policy"),
            contents: polkit_actions(),
        },
        Artifact {
            name: "product-identity.json".to_owned(),
            contents: IDENTITY_MANIFEST_JSON.to_owned(),
        },
    ]
}

/// Render every artifact into `directory` (created owner-only if absent),
/// each published whole and readable by all, as packaging installs it
/// (`sesame_layout::v1::file::write`). Build tooling only; not
/// custody-verified.
///
/// # Errors
///
/// The failed publication, naming the artifact.
pub fn render(directory: &Path) -> Result<Vec<PathBuf>, std::io::Error> {
    use sesame_layout::v1::file::{Mode, write};
    let mut written = Vec::new();
    for artifact in artifacts() {
        let path = directory.join(&artifact.name);
        write(&path, artifact.contents.as_bytes(), Mode::PublicRead)?;
        written.push(path);
    }
    Ok(written)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn socket_unit_states_the_kernel_contract() {
        let unit = socket_unit();
        for required in [
            &format!("ListenSequentialPacket={LINUX_HELPER_SOCKET_PATH}"),
            &format!("FileDescriptorName={LINUX_HELPER_FD_NAME}"),
            "SocketMode=0666",
            "Accept=no",
            "PassPIDFD=yes",
            "AcceptFileDescriptors=no",
            "PassCredentials=no",
            "PassSecurity=no",
        ] {
            assert!(unit.contains(required), "{required}");
        }
        assert!(!unit.contains("ListenStream"));
    }

    /// Neither unit runs on a kernel without the socket options the
    /// helper holds: the socket is not bound there, so no client waits on
    /// a service that cannot start.
    #[test]
    fn both_units_are_conditioned_on_the_kernel_the_helper_needs() {
        let condition = kernel_condition();
        assert_eq!(condition, "ConditionKernelVersion=>=6.13");
        for unit in [socket_unit(), service_unit()] {
            let stated: Vec<&str> = unit
                .lines()
                .take_while(|line| !line.starts_with("[S"))
                .filter(|line| line.starts_with("Condition"))
                .collect();
            assert_eq!(stated, [condition.as_str()]);
        }
    }

    #[test]
    fn service_unit_binds_to_socket_and_restricts_families() {
        let unit = service_unit();
        assert!(unit.contains(&format!("Requires={LINUX_HELPER_SOCKET_UNIT}")));
        assert!(unit.contains("RestrictAddressFamilies=AF_UNIX"));
        assert!(unit.contains(&format!("ExecStart={LINUX_HELPER_INSTALL_PATH}")));
        assert!(!unit.contains("pkexec"));
        assert!(unit.contains("ProtectSystem=full"));
        assert!(unit.contains("ReadWritePaths=-/workspace"));
        assert!(
            !unit.contains("ReadWritePaths=/\n"),
            "root must not be re-granted; full already leaves it writable"
        );
        assert!(!unit.contains("ProtectSystem=strict"));
        assert!(unit.contains(
            "CapabilityBoundingSet=CAP_CHOWN CAP_FOWNER CAP_DAC_OVERRIDE CAP_DAC_READ_SEARCH"
        ));
    }

    /// One action per right, under the right's own name; the destructive
    /// right needs an administrator every time and implies the
    /// administrative one; both messages name the workspace detail the
    /// authorizer sends.
    #[test]
    fn the_polkit_actions_are_the_rights_with_their_defaults() {
        let actions = polkit_actions();
        let administrative = AuthorizationRight::Administrative.name();
        let destructive = AuthorizationRight::Destructive.name();
        let action = |id: &str| {
            let start = actions
                .find(&format!("<action id=\"{id}\">"))
                .unwrap_or_else(|| panic!("no action {id}"));
            let end = start + actions[start..].find("</action>").unwrap();
            actions[start..end].to_owned()
        };
        let admin = action(administrative);
        assert!(admin.contains("<allow_active>auth_admin_keep</allow_active>"));
        assert!(admin.contains("<allow_any>auth_admin</allow_any>"));
        assert!(!admin.contains("imply"));
        let destroy = action(destructive);
        assert!(destroy.contains("<allow_active>auth_admin</allow_active>"));
        assert!(!destroy.contains("auth_admin_keep"));
        assert!(destroy.contains(&format!(
            "<annotate key=\"org.freedesktop.policykit.imply\">{administrative}</annotate>"
        )));
        for message in [&admin, &destroy] {
            assert!(message.contains(&format!("$({WORKSPACE_DETAIL})")));
        }
        // The rights whose effect stays with the uid that asks, each with
        // the one detail its message names.
        let own = [
            (AuthorizationRight::AuditEnrollment, INSTALLATION_DETAIL),
            (AuthorizationRight::ServiceRun, DAEMON_DETAIL),
        ];
        for (right, detail) in own {
            let granted = action(right.name());
            for class in ["allow_any", "allow_inactive", "allow_active"] {
                assert!(
                    granted.contains(&format!("<{class}>yes</{class}>")),
                    "{right:?} {class}"
                );
                for workspace in [&admin, &destroy] {
                    assert!(!workspace.contains(&format!("<{class}>yes</{class}>")));
                }
            }
            assert!(!granted.contains("auth_admin"), "{right:?}");
            assert!(!granted.contains("imply"), "{right:?}");
            assert_eq!(
                granted.matches("$(").count(),
                1,
                "{right:?} names one detail"
            );
            assert!(granted.contains(&format!("$({detail})")), "{right:?}");
        }
        assert_eq!(
            actions.matches("<action id=").count(),
            AuthorizationRight::ALL.len(),
            "one action per right"
        );
        assert_eq!(
            actions.matches("<allow_any>yes</allow_any>").count(),
            own.len(),
            "no workspace right is granted by default"
        );
    }

    #[test]
    fn artifact_names_derive_from_the_domain() {
        let names: Vec<_> = artifacts()
            .into_iter()
            .map(|artifact| artifact.name)
            .collect();
        assert_eq!(
            names
                .iter()
                .filter(|name| name.starts_with(PRODUCT_DOMAIN))
                .count(),
            4
        );
        assert!(names.contains(&format!("{PRODUCT_DOMAIN}.policy")));
        assert!(names.contains(&format!("90-{PRODUCT_DOMAIN}.preset")));
    }

    /// The preset enables the socket and nothing else: the service is
    /// started by the socket.
    #[test]
    fn the_preset_enables_the_socket_alone() {
        assert_eq!(
            system_preset(),
            format!("enable {LINUX_HELPER_SOCKET_UNIT}\n")
        );
        assert!(!system_preset().contains(LINUX_HELPER_SERVICE_UNIT));
    }

    #[test]
    fn render_writes_every_artifact_readable_by_all() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        let directory = temp.path().join("helper");
        let written = render(&directory).unwrap();
        let expected = artifacts();
        assert_eq!(written.len(), expected.len());
        for (path, artifact) in written.into_iter().zip(expected) {
            assert_eq!(path, directory.join(artifact.name));
            assert_ne!(artifact.contents, "");
            assert_eq!(std::fs::read_to_string(&path).unwrap(), artifact.contents);
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o644, "{}", path.display());
        }
    }
}
