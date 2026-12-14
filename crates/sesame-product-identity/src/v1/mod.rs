//! Product identity: the rules that validate the two build inputs
//! (`OPEN_SESAME_TEAM_ID`, `OPEN_SESAME_DOMAIN`), the derivation of every
//! identifier and location from the domain, and the fixed names beside
//! them.
//!
//! `sesame-types`' build script links this crate to generate its literal
//! constants, and `sesame-types` links it for the same rules at run
//! time: one definition serves both. The crate depends on `std` alone.

use std::fmt;
use std::fmt::Write;

/// Length of an Apple Developer Team ID.
pub const TEAM_ID_LENGTH: usize = 10;

/// Maximum length of one reverse-DNS label.
pub const MAX_LABEL_LENGTH: usize = 63;

/// Maximum length of any complete derived identifier.
pub const MAX_IDENTIFIER_LENGTH: usize = 255;

/// Maximum length of a launchd label or Mach service name. launchd
/// rejects names of 128 characters or more (Sparkle
/// `Autoupdate/SPUMessageTypes.m` `MAX_SERVICE_NAME_LENGTH 127u`).
pub const MAX_LAUNCHD_NAME_LENGTH: usize = 127;

/// Minimum number of labels in a product domain.
pub const MIN_DOMAIN_LABELS: usize = 2;

/// Team ID used only by explicitly marked development identity.
pub const DEVELOPMENT_TEAM_ID: &str = "0000000000";

/// Domain used only by explicitly marked development identity.
pub const DEVELOPMENT_DOMAIN: &str = "zip.scopecreep.open-sesame";

/// Suffixes appended to the product domain for every derived identifier.
pub const CLI_SUFFIX: &str = "cli";
pub const HELPER_SUFFIX: &str = "workspace-helper";
pub const MOUNTER_SUFFIX: &str = "workspace-mounter";
pub const PACKAGE_SUFFIX: &str = "pkg";
pub const RIGHT_ADMIN_SUFFIX: &str = "workspace.admin";
pub const RIGHT_DESTROY_SUFFIX: &str = "workspace.destroy";
pub const RIGHT_AUDIT_ENROLL_SUFFIX: &str = "audit.enroll";
pub const RIGHT_SERVICE_RUN_SUFFIX: &str = "service.run";

/// Linux helper socket filename inside the derived runtime directory.
pub const LINUX_HELPER_SOCKET_FILENAME: &str = "workspace-helper.sock";

/// Parent of the derived Linux runtime directory.
pub const LINUX_RUNTIME_ROOT: &str = "/run/";

/// Parent of the derived Linux helper state directory.
pub const LINUX_STATE_ROOT: &str = "/var/lib/";

/// Parent of the derived macOS helper state directory.
pub const MACOS_STATE_ROOT: &str = "/Library/Application Support/";

/// Directory launchd scans for system daemons.
pub const MACOS_LAUNCH_DAEMONS_DIR: &str = "/Library/LaunchDaemons";

/// The real directory behind `/etc` on macOS, where `synthetic.conf`
/// and `fstab` live. `/etc` itself is a symbolic link into `/private`,
/// and descriptor-relative custody never follows links, so every
/// consumer opens this path and never `/etc`.
pub const MACOS_SYSTEM_CONFIGURATION_DIR: &str = "/private/etc";

/// Directory for root-owned privileged executables installed by the
/// package (the same location `SMJobBless` uses, so existing endpoint
/// security policy already treats it as privileged).
pub const MACOS_PRIVILEGED_HELPER_TOOLS_DIR: &str = "/Library/PrivilegedHelperTools";

/// Maximum byte length of an `AF_UNIX` filesystem socket path:
/// `sockaddr_un.sun_path` is 108 bytes including the terminating NUL.
pub const MAX_UNIX_SOCKET_PATH_LENGTH: usize = 107;

/// Maximum length of a systemd file descriptor name
/// (`FileDescriptorName=`).
pub const MAX_FD_NAME_LENGTH: usize = 255;

/// Maximum length of a systemd unit name including its suffix
/// (`UNIT_NAME_MAX`).
pub const MAX_UNIT_NAME_LENGTH: usize = 255;

/// Maximum length of one path component (`NAME_MAX`).
pub const MAX_PATH_COMPONENT_LENGTH: usize = 255;

const _: () = assert!(HELPER_SUFFIX.len() <= MAX_FD_NAME_LENGTH);

/// A rejected identity input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdentityError {
    Empty {
        field: &'static str,
    },
    NulByte {
        field: &'static str,
    },
    NonAscii {
        field: &'static str,
    },
    TeamIdLength {
        actual: usize,
    },
    TeamIdCharacter {
        index: usize,
    },
    TooLong {
        field: &'static str,
        actual: usize,
        max: usize,
    },
    TooFewLabels {
        field: &'static str,
        actual: usize,
        min: usize,
    },
    EmptyLabel {
        field: &'static str,
        index: usize,
    },
    LabelTooLong {
        field: &'static str,
        index: usize,
        actual: usize,
    },
    LabelCharacter {
        field: &'static str,
        index: usize,
    },
    LabelHyphenBoundary {
        field: &'static str,
        index: usize,
    },
    PartialProductionIdentity {
        present: &'static str,
        missing: &'static str,
    },
    DevelopmentValueInProduction {
        field: &'static str,
    },
    ProductionIdentityRequired,
}

impl fmt::Display for IdentityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty { field } => write!(f, "{field} is empty"),
            Self::NulByte { field } => write!(f, "{field} contains a NUL byte"),
            Self::NonAscii { field } => write!(f, "{field} contains non-ASCII characters"),
            Self::TeamIdLength { actual } => write!(
                f,
                "team identifier must be {TEAM_ID_LENGTH} characters, found {actual}"
            ),
            Self::TeamIdCharacter { index } => write!(
                f,
                "team identifier character {index} is not an uppercase letter or digit"
            ),
            Self::TooLong { field, actual, max } => {
                write!(f, "{field} is {actual} bytes; maximum is {max}")
            }
            Self::TooFewLabels { field, actual, min } => {
                write!(f, "{field} has {actual} labels; minimum is {min}")
            }
            Self::EmptyLabel { field, index } => {
                write!(f, "{field} label {index} is empty")
            }
            Self::LabelTooLong {
                field,
                index,
                actual,
            } => write!(
                f,
                "{field} label {index} is {actual} bytes; maximum is {MAX_LABEL_LENGTH}"
            ),
            Self::LabelCharacter { field, index } => write!(
                f,
                "{field} label {index} contains a character outside [A-Za-z0-9-]"
            ),
            Self::LabelHyphenBoundary { field, index } => {
                write!(f, "{field} label {index} begins or ends with a hyphen")
            }
            Self::PartialProductionIdentity { present, missing } => write!(
                f,
                "{present} is set but {missing} is not; production identity \
                 requires both"
            ),
            Self::DevelopmentValueInProduction { field } => {
                write!(
                    f,
                    "{field} uses the development value in production identity"
                )
            }
            Self::ProductionIdentityRequired => write!(
                f,
                "production identity is required but OPEN_SESAME_TEAM_ID and \
                 OPEN_SESAME_DOMAIN are not both set"
            ),
        }
    }
}

impl std::error::Error for IdentityError {}

fn validate_common(field: &'static str, value: &str) -> Result<(), IdentityError> {
    if value.is_empty() {
        return Err(IdentityError::Empty { field });
    }
    if value.bytes().any(|byte| byte == 0) {
        return Err(IdentityError::NulByte { field });
    }
    if !value.is_ascii() {
        return Err(IdentityError::NonAscii { field });
    }
    Ok(())
}

/// Validate an Apple Developer Team ID: exactly ten uppercase ASCII
/// letters or digits.
///
/// # Errors
///
/// Returns the first violated rule.
pub fn validate_team_id(value: &str) -> Result<(), IdentityError> {
    validate_common("team identifier", value)?;
    if value.len() != TEAM_ID_LENGTH {
        return Err(IdentityError::TeamIdLength {
            actual: value.len(),
        });
    }
    if let Some(index) = value
        .bytes()
        .position(|byte| !(byte.is_ascii_uppercase() || byte.is_ascii_digit()))
    {
        return Err(IdentityError::TeamIdCharacter { index });
    }
    Ok(())
}

/// Validate a reverse-DNS identifier.
///
/// Rules: ASCII, no NUL, no empty labels (which also rejects leading,
/// trailing, and consecutive dots), labels drawn from `[A-Za-z0-9-]`,
/// no label beginning or ending with a hyphen, label and total length
/// limits, and a minimum label count.
///
/// # Errors
///
/// Returns the first violated rule.
pub fn validate_reverse_dns(
    field: &'static str,
    value: &str,
    min_labels: usize,
) -> Result<(), IdentityError> {
    validate_common(field, value)?;
    if value.len() > MAX_IDENTIFIER_LENGTH {
        return Err(IdentityError::TooLong {
            field,
            actual: value.len(),
            max: MAX_IDENTIFIER_LENGTH,
        });
    }
    let mut count = 0_usize;
    for (index, label) in value.split('.').enumerate() {
        count += 1;
        if label.is_empty() {
            return Err(IdentityError::EmptyLabel { field, index });
        }
        if label.len() > MAX_LABEL_LENGTH {
            return Err(IdentityError::LabelTooLong {
                field,
                index,
                actual: label.len(),
            });
        }
        if !label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            return Err(IdentityError::LabelCharacter { field, index });
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(IdentityError::LabelHyphenBoundary { field, index });
        }
    }
    if count < min_labels {
        return Err(IdentityError::TooFewLabels {
            field,
            actual: count,
            min: min_labels,
        });
    }
    Ok(())
}

/// Validate a product domain.
///
/// # Errors
///
/// Returns the first violated rule.
pub fn validate_domain(value: &str) -> Result<(), IdentityError> {
    validate_reverse_dns("product domain", value, MIN_DOMAIN_LABELS)
}

/// Resolved identity inputs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityInputs {
    pub team_id: String,
    pub domain: String,
    pub development: bool,
}

/// Every identifier derived from one product domain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DerivedIdentity {
    pub team_id: String,
    pub domain: String,
    pub development: bool,
    pub cli_signing_id: String,
    pub helper_signing_id: String,
    pub mounter_signing_id: String,
    pub helper_mach_service: String,
    pub helper_launchd_label: String,
    pub mounter_launchd_label: String,
    pub package_identifier: String,
    pub auth_right_workspace_admin: String,
    pub auth_right_workspace_destroy: String,
    pub auth_right_audit_enroll: String,
    pub auth_right_service_run: String,
    pub macos_helper_state_dir: String,
    pub macos_helper_install_path: String,
    pub macos_mounter_install_path: String,
    pub macos_helper_launchd_plist: String,
    pub macos_mounter_launchd_plist: String,
    pub linux_helper_state_dir: String,
    pub linux_helper_runtime_dir: String,
    pub linux_helper_socket_path: String,
    pub linux_helper_service_unit: String,
    pub linux_helper_socket_unit: String,
    pub linux_helper_fd_name: String,
}

/// Resolve build inputs into validated identity inputs.
///
/// `team_id` and `domain` are the values of `OPEN_SESAME_TEAM_ID` and
/// `OPEN_SESAME_DOMAIN`. `require_production` reflects
/// `OPEN_SESAME_REQUIRE_PRODUCTION_IDENTITY=1`, set by release and
/// packaging builds.
///
/// # Errors
///
/// Rejects partial production identity, development values supplied
/// as production identity, missing identity when production is
/// required, and every syntactic rule of the individual validators.
pub fn resolve_inputs(
    team_id: Option<&str>,
    domain: Option<&str>,
    require_production: bool,
) -> Result<IdentityInputs, IdentityError> {
    match (team_id, domain) {
        (Some(team_id), Some(domain)) => {
            validate_team_id(team_id)?;
            validate_domain(domain)?;
            if team_id == DEVELOPMENT_TEAM_ID {
                return Err(IdentityError::DevelopmentValueInProduction {
                    field: "OPEN_SESAME_TEAM_ID",
                });
            }
            if domain == DEVELOPMENT_DOMAIN && require_production {
                return Err(IdentityError::DevelopmentValueInProduction {
                    field: "OPEN_SESAME_DOMAIN",
                });
            }
            Ok(IdentityInputs {
                team_id: team_id.to_owned(),
                domain: domain.to_owned(),
                development: false,
            })
        }
        (Some(_), None) => Err(IdentityError::PartialProductionIdentity {
            present: "OPEN_SESAME_TEAM_ID",
            missing: "OPEN_SESAME_DOMAIN",
        }),
        (None, Some(_)) => Err(IdentityError::PartialProductionIdentity {
            present: "OPEN_SESAME_DOMAIN",
            missing: "OPEN_SESAME_TEAM_ID",
        }),
        (None, None) if require_production => Err(IdentityError::ProductionIdentityRequired),
        (None, None) => Ok(IdentityInputs {
            team_id: DEVELOPMENT_TEAM_ID.to_owned(),
            domain: DEVELOPMENT_DOMAIN.to_owned(),
            development: true,
        }),
    }
}

fn derive_one(domain: &str, suffix: &str) -> Result<String, IdentityError> {
    let value = format!("{domain}.{suffix}");
    validate_reverse_dns("derived identifier", &value, MIN_DOMAIN_LABELS + 1)?;
    Ok(value)
}

fn validate_launchd_name(name: &str) -> Result<(), IdentityError> {
    if name.len() > MAX_LAUNCHD_NAME_LENGTH {
        return Err(IdentityError::TooLong {
            field: "launchd label or Mach service name",
            actual: name.len(),
            max: MAX_LAUNCHD_NAME_LENGTH,
        });
    }
    Ok(())
}

/// Derive every product identifier from validated inputs.
///
/// # Errors
///
/// Returns an error if any derived identifier violates the
/// reverse-DNS rules (for example by exceeding the length limit).
pub fn derive(inputs: &IdentityInputs) -> Result<DerivedIdentity, IdentityError> {
    validate_team_id(&inputs.team_id)?;
    validate_domain(&inputs.domain)?;
    let helper = derive_one(&inputs.domain, HELPER_SUFFIX)?;
    let mounter = derive_one(&inputs.domain, MOUNTER_SUFFIX)?;
    for launchd_name in [&helper, &mounter] {
        validate_launchd_name(launchd_name)?;
    }
    // Machine-global names use the complete validated domain, so two
    // distinct domains never claim the same directory, socket, or unit.
    // The domain alphabet `[A-Za-z0-9.-]` is valid in path components
    // and systemd unit names; it is used verbatim (no punctuation
    // rewriting, which would reintroduce collisions).
    let domain = inputs.domain.as_str();
    if domain.len() > MAX_PATH_COMPONENT_LENGTH {
        return Err(IdentityError::TooLong {
            field: "path component",
            actual: domain.len(),
            max: MAX_PATH_COMPONENT_LENGTH,
        });
    }
    let linux_runtime_dir = format!("{LINUX_RUNTIME_ROOT}{domain}");
    let linux_socket_path = format!("{linux_runtime_dir}/{LINUX_HELPER_SOCKET_FILENAME}");
    if linux_socket_path.len() > MAX_UNIX_SOCKET_PATH_LENGTH {
        return Err(IdentityError::TooLong {
            field: "Linux helper socket path",
            actual: linux_socket_path.len(),
            max: MAX_UNIX_SOCKET_PATH_LENGTH,
        });
    }
    let service_unit = format!("{domain}.{HELPER_SUFFIX}.service");
    let socket_unit = format!("{domain}.{HELPER_SUFFIX}.socket");
    for unit in [&service_unit, &socket_unit] {
        if unit.len() > MAX_UNIT_NAME_LENGTH {
            return Err(IdentityError::TooLong {
                field: "systemd unit name",
                actual: unit.len(),
                max: MAX_UNIT_NAME_LENGTH,
            });
        }
    }
    Ok(DerivedIdentity {
        team_id: inputs.team_id.clone(),
        domain: inputs.domain.clone(),
        development: inputs.development,
        cli_signing_id: derive_one(&inputs.domain, CLI_SUFFIX)?,
        helper_signing_id: helper.clone(),
        mounter_signing_id: mounter.clone(),
        helper_mach_service: helper.clone(),
        macos_helper_install_path: format!("{MACOS_PRIVILEGED_HELPER_TOOLS_DIR}/{helper}"),
        macos_mounter_install_path: format!("{MACOS_PRIVILEGED_HELPER_TOOLS_DIR}/{mounter}"),
        macos_helper_launchd_plist: format!("{MACOS_LAUNCH_DAEMONS_DIR}/{helper}.plist"),
        macos_mounter_launchd_plist: format!("{MACOS_LAUNCH_DAEMONS_DIR}/{mounter}.plist"),
        helper_launchd_label: helper,
        mounter_launchd_label: mounter,
        package_identifier: derive_one(&inputs.domain, PACKAGE_SUFFIX)?,
        auth_right_workspace_admin: derive_one(&inputs.domain, RIGHT_ADMIN_SUFFIX)?,
        auth_right_workspace_destroy: derive_one(&inputs.domain, RIGHT_DESTROY_SUFFIX)?,
        auth_right_audit_enroll: derive_one(&inputs.domain, RIGHT_AUDIT_ENROLL_SUFFIX)?,
        auth_right_service_run: derive_one(&inputs.domain, RIGHT_SERVICE_RUN_SUFFIX)?,
        macos_helper_state_dir: format!("{MACOS_STATE_ROOT}{domain}"),
        linux_helper_state_dir: format!("{LINUX_STATE_ROOT}{domain}"),
        linux_helper_runtime_dir: linux_runtime_dir,
        linux_helper_socket_path: linux_socket_path,
        linux_helper_service_unit: service_unit,
        linux_helper_socket_unit: socket_unit,
        linux_helper_fd_name: HELPER_SUFFIX.to_owned(),
    })
}

impl DerivedIdentity {
    /// Ordered `(name, value)` pairs for every generated string constant
    /// and manifest entry: reverse-DNS identifiers, then locations.
    #[must_use]
    pub fn string_fields(&self) -> Vec<(&'static str, &str)> {
        let mut fields = self.reverse_dns_fields().to_vec();
        fields.extend(self.location_fields());
        fields
    }

    /// Filesystem locations and systemd names derived from the complete
    /// product domain.
    #[must_use]
    pub fn location_fields(&self) -> [(&'static str, &str); 11] {
        [
            ("MACOS_HELPER_STATE_DIR", &self.macos_helper_state_dir),
            ("MACOS_HELPER_INSTALL_PATH", &self.macos_helper_install_path),
            (
                "MACOS_MOUNTER_INSTALL_PATH",
                &self.macos_mounter_install_path,
            ),
            (
                "MACOS_HELPER_LAUNCHD_PLIST",
                &self.macos_helper_launchd_plist,
            ),
            (
                "MACOS_MOUNTER_LAUNCHD_PLIST",
                &self.macos_mounter_launchd_plist,
            ),
            ("LINUX_HELPER_STATE_DIR", &self.linux_helper_state_dir),
            ("LINUX_HELPER_RUNTIME_DIR", &self.linux_helper_runtime_dir),
            ("LINUX_HELPER_SOCKET_PATH", &self.linux_helper_socket_path),
            ("LINUX_HELPER_SERVICE_UNIT", &self.linux_helper_service_unit),
            ("LINUX_HELPER_SOCKET_UNIT", &self.linux_helper_socket_unit),
            ("LINUX_HELPER_FD_NAME", &self.linux_helper_fd_name),
        ]
    }

    /// Reverse-DNS identifiers: Team ID, domain, and every name derived
    /// by appending a suffix to the domain.
    #[must_use]
    pub fn reverse_dns_fields(&self) -> [(&'static str, &str); 13] {
        [
            ("APPLE_TEAM_ID", &self.team_id),
            ("PRODUCT_DOMAIN", &self.domain),
            ("CLI_SIGNING_ID", &self.cli_signing_id),
            ("HELPER_SIGNING_ID", &self.helper_signing_id),
            ("MOUNTER_SIGNING_ID", &self.mounter_signing_id),
            ("HELPER_MACH_SERVICE", &self.helper_mach_service),
            ("HELPER_LAUNCHD_LABEL", &self.helper_launchd_label),
            ("MOUNTER_LAUNCHD_LABEL", &self.mounter_launchd_label),
            ("PACKAGE_IDENTIFIER", &self.package_identifier),
            (
                "AUTH_RIGHT_WORKSPACE_ADMIN",
                &self.auth_right_workspace_admin,
            ),
            (
                "AUTH_RIGHT_WORKSPACE_DESTROY",
                &self.auth_right_workspace_destroy,
            ),
            ("AUTH_RIGHT_AUDIT_ENROLL", &self.auth_right_audit_enroll),
            ("AUTH_RIGHT_SERVICE_RUN", &self.auth_right_service_run),
        ]
    }

    /// Rust source defining one literal constant per identifier.
    ///
    /// `{:?}` renders a `str` as a valid Rust string literal with any
    /// required escapes, so the generated source is correct for every
    /// value independent of the derivation alphabet.
    ///
    /// `manifest_json` is the structurally encoded manifest produced by
    /// `build.rs`; it is embedded verbatim as `IDENTITY_MANIFEST_JSON`.
    ///
    /// # Panics
    ///
    /// Panics if formatting into a `String` fails; its writer is infallible.
    #[must_use]
    pub fn to_rust_source(&self, manifest_json: &str) -> String {
        let mut source = String::from("// @generated by sesame-types/build.rs\n");
        for (name, value) in self.string_fields() {
            writeln!(source, "pub const {name}: &str = {value:?};")
                .expect("formatting into String is infallible");
        }
        writeln!(
            source,
            "pub const IS_DEVELOPMENT_IDENTITY: bool = {};",
            self.development
        )
        .expect("formatting into String is infallible");
        writeln!(
            source,
            "pub const IDENTITY_MANIFEST_JSON: &str = {manifest_json:?};"
        )
        .expect("formatting into String is infallible");
        source
    }
}

/// Identity manifest schema version. The manifest is encoded
/// structurally by `build.rs` with keys `schema_version`, `development`,
/// and every name in [`DerivedIdentity::string_fields`].
pub const MANIFEST_SCHEMA_VERSION: u32 = 6;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn team_id_accepts_ten_uppercase_alphanumerics() {
        assert_eq!(validate_team_id("ABCDE12345"), Ok(()));
    }

    #[test]
    fn team_id_rejects_wrong_length() {
        assert_eq!(
            validate_team_id("ABCDE1234"),
            Err(IdentityError::TeamIdLength { actual: 9 })
        );
        assert_eq!(
            validate_team_id("ABCDE123456"),
            Err(IdentityError::TeamIdLength { actual: 11 })
        );
    }

    #[test]
    fn team_id_rejects_lowercase() {
        assert_eq!(
            validate_team_id("ABCDe12345"),
            Err(IdentityError::TeamIdCharacter { index: 4 })
        );
    }

    #[test]
    fn team_id_rejects_nul() {
        assert_eq!(
            validate_team_id("ABCDE1234\0"),
            Err(IdentityError::NulByte {
                field: "team identifier"
            })
        );
    }

    #[test]
    fn domain_accepts_reverse_dns() {
        assert_eq!(validate_domain("zip.scopecreep.open-sesame"), Ok(()));
    }

    #[test]
    fn domain_rejects_empty() {
        assert!(matches!(
            validate_domain(""),
            Err(IdentityError::Empty { .. })
        ));
    }

    #[test]
    fn domain_rejects_nul() {
        assert!(matches!(
            validate_domain("zip.scope\0creep"),
            Err(IdentityError::NulByte { .. })
        ));
    }

    #[test]
    fn domain_rejects_non_ascii() {
        assert!(matches!(
            validate_domain("zip.scöpecreep"),
            Err(IdentityError::NonAscii { .. })
        ));
    }

    #[test]
    fn domain_rejects_leading_dot() {
        assert!(matches!(
            validate_domain(".zip.scopecreep"),
            Err(IdentityError::EmptyLabel { index: 0, .. })
        ));
    }

    #[test]
    fn domain_rejects_trailing_dot() {
        assert!(matches!(
            validate_domain("zip.scopecreep."),
            Err(IdentityError::EmptyLabel { index: 2, .. })
        ));
    }

    #[test]
    fn domain_rejects_consecutive_dots() {
        assert!(matches!(
            validate_domain("zip..scopecreep"),
            Err(IdentityError::EmptyLabel { index: 1, .. })
        ));
    }

    #[test]
    fn domain_rejects_leading_hyphen() {
        assert!(matches!(
            validate_domain("zip.-scopecreep"),
            Err(IdentityError::LabelHyphenBoundary { index: 1, .. })
        ));
    }

    #[test]
    fn domain_rejects_trailing_hyphen() {
        assert!(matches!(
            validate_domain("zip.scopecreep-"),
            Err(IdentityError::LabelHyphenBoundary { index: 1, .. })
        ));
    }

    #[test]
    fn domain_rejects_invalid_characters() {
        for invalid in [
            "zip.scope_creep",
            "zip.scope creep",
            "zip.scope/creep",
            "zip.\"x\"",
        ] {
            assert!(
                matches!(
                    validate_domain(invalid),
                    Err(IdentityError::LabelCharacter { .. })
                ),
                "{invalid} must be rejected"
            );
        }
    }

    #[test]
    fn domain_rejects_single_label() {
        assert!(matches!(
            validate_domain("scopecreep"),
            Err(IdentityError::TooFewLabels { .. })
        ));
    }

    #[test]
    fn domain_rejects_overlong_label() {
        let label = "a".repeat(MAX_LABEL_LENGTH + 1);
        assert!(matches!(
            validate_domain(&format!("zip.{label}")),
            Err(IdentityError::LabelTooLong { index: 1, .. })
        ));
    }

    #[test]
    fn domain_rejects_overlong_identifier() {
        let label = "a".repeat(MAX_LABEL_LENGTH);
        let domain = [label.as_str(); 5].join(".");
        assert!(matches!(
            validate_domain(&domain),
            Err(IdentityError::TooLong { .. })
        ));
    }

    #[test]
    fn missing_inputs_yield_development_identity() {
        let inputs = resolve_inputs(None, None, false).unwrap();
        assert!(inputs.development);
        assert_eq!(inputs.team_id, DEVELOPMENT_TEAM_ID);
        assert_eq!(inputs.domain, DEVELOPMENT_DOMAIN);
    }

    #[test]
    fn production_requirement_rejects_missing_inputs() {
        assert_eq!(
            resolve_inputs(None, None, true),
            Err(IdentityError::ProductionIdentityRequired)
        );
    }

    #[test]
    fn partial_inputs_fail_closed() {
        assert!(matches!(
            resolve_inputs(Some("ABCDE12345"), None, false),
            Err(IdentityError::PartialProductionIdentity { .. })
        ));
        assert!(matches!(
            resolve_inputs(None, Some("io.example.product"), false),
            Err(IdentityError::PartialProductionIdentity { .. })
        ));
    }

    #[test]
    fn development_team_rejected_as_production() {
        assert!(matches!(
            resolve_inputs(Some(DEVELOPMENT_TEAM_ID), Some("io.example.product"), false),
            Err(IdentityError::DevelopmentValueInProduction { .. })
        ));
    }

    #[test]
    fn development_domain_rejected_when_production_required() {
        assert!(matches!(
            resolve_inputs(Some("ABCDE12345"), Some(DEVELOPMENT_DOMAIN), true),
            Err(IdentityError::DevelopmentValueInProduction { .. })
        ));
    }

    #[test]
    fn production_inputs_are_not_development() {
        let inputs = resolve_inputs(Some("ABCDE12345"), Some("io.example.product"), true).unwrap();
        assert!(!inputs.development);
    }

    #[test]
    fn derived_identifiers_share_domain_and_are_distinct() {
        let inputs = resolve_inputs(Some("ABCDE12345"), Some("io.example.product"), true).unwrap();
        let derived = derive(&inputs).unwrap();
        let fields = derived.reverse_dns_fields();
        for (name, value) in &fields[2..] {
            assert!(
                value.starts_with("io.example.product."),
                "{name} = {value} must derive from the domain"
            );
        }
        assert_ne!(derived.cli_signing_id, derived.helper_signing_id);
        assert_ne!(derived.helper_signing_id, derived.mounter_signing_id);
        let rights = [
            &derived.auth_right_workspace_admin,
            &derived.auth_right_workspace_destroy,
            &derived.auth_right_audit_enroll,
            &derived.auth_right_service_run,
        ];
        for (index, one) in rights.iter().enumerate() {
            for other in &rights[index + 1..] {
                assert_ne!(one, other);
            }
        }
        assert_eq!(derived.helper_mach_service, derived.helper_signing_id);
    }

    #[test]
    fn derivation_rejects_domain_that_overflows_after_suffix() {
        let label = "a".repeat(MAX_LABEL_LENGTH);
        let domain = [label.as_str(); 4].join(".");
        assert_eq!(validate_domain(&domain), Ok(()));
        let inputs = IdentityInputs {
            team_id: "ABCDE12345".into(),
            domain,
            development: false,
        };
        assert!(matches!(
            derive(&inputs),
            Err(IdentityError::TooLong { .. })
        ));
    }

    fn domain_of_length(length: usize) -> String {
        // Two labels: "io." + filler, all within the 63-byte label limit.
        let mut labels = vec!["io".to_owned()];
        let mut remaining = length - 2;
        while remaining > 0 {
            // Account for the separating dot.
            let take = (remaining - 1).min(MAX_LABEL_LENGTH);
            labels.push("a".repeat(take));
            remaining -= take + 1;
        }
        labels.join(".")
    }

    #[test]
    fn launchd_names_at_limit_are_accepted() {
        // The mounter suffix is the longest launchd-bearing suffix.
        assert!(MOUNTER_SUFFIX.len() > HELPER_SUFFIX.len());
        let domain = domain_of_length(MAX_LAUNCHD_NAME_LENGTH - 1 - MOUNTER_SUFFIX.len());
        let helper = derive_one(&domain, HELPER_SUFFIX).unwrap();
        let mounter = derive_one(&domain, MOUNTER_SUFFIX).unwrap();
        assert_eq!(mounter.len(), MAX_LAUNCHD_NAME_LENGTH);
        assert_eq!(validate_launchd_name(&helper), Ok(()));
        assert_eq!(validate_launchd_name(&mounter), Ok(()));
    }

    #[test]
    fn launchd_valid_boundary_still_requires_a_valid_linux_socket_path() {
        let domain = domain_of_length(MAX_LAUNCHD_NAME_LENGTH - 1 - MOUNTER_SUFFIX.len());
        let socket_length =
            LINUX_RUNTIME_ROOT.len() + domain.len() + 1 + LINUX_HELPER_SOCKET_FILENAME.len();
        let inputs = IdentityInputs {
            team_id: "ABCDE12345".into(),
            domain,
            development: false,
        };
        assert_eq!(
            derive(&inputs),
            Err(IdentityError::TooLong {
                field: "Linux helper socket path",
                actual: socket_length,
                max: MAX_UNIX_SOCKET_PATH_LENGTH,
            })
        );
    }

    #[test]
    fn launchd_names_over_limit_are_rejected() {
        let domain = domain_of_length(MAX_LAUNCHD_NAME_LENGTH - MOUNTER_SUFFIX.len());
        assert_eq!(
            domain.len() + 1 + MOUNTER_SUFFIX.len(),
            MAX_LAUNCHD_NAME_LENGTH + 1
        );
        let inputs = IdentityInputs {
            team_id: "ABCDE12345".into(),
            domain,
            development: false,
        };
        assert_eq!(
            derive(&inputs),
            Err(IdentityError::TooLong {
                field: "launchd label or Mach service name",
                actual: MAX_LAUNCHD_NAME_LENGTH + 1,
                max: MAX_LAUNCHD_NAME_LENGTH,
            })
        );
    }

    fn production(domain: &str) -> DerivedIdentity {
        derive(&IdentityInputs {
            team_id: "ABCDE12345".into(),
            domain: domain.to_owned(),
            development: false,
        })
        .unwrap()
    }

    #[test]
    fn locations_use_the_complete_domain() {
        let derived = production("io.example.product");
        assert_eq!(
            derived.linux_helper_state_dir,
            "/var/lib/io.example.product"
        );
        assert_eq!(derived.linux_helper_runtime_dir, "/run/io.example.product");
        assert_eq!(
            derived.linux_helper_socket_path,
            "/run/io.example.product/workspace-helper.sock"
        );
        assert_eq!(
            derived.linux_helper_service_unit,
            "io.example.product.workspace-helper.service"
        );
        assert_eq!(
            derived.linux_helper_socket_unit,
            "io.example.product.workspace-helper.socket"
        );
        assert_eq!(derived.linux_helper_fd_name, "workspace-helper");
        assert_eq!(
            derived.macos_helper_state_dir,
            "/Library/Application Support/io.example.product"
        );
        assert_eq!(
            derived.macos_helper_install_path,
            "/Library/PrivilegedHelperTools/io.example.product.workspace-helper"
        );
        assert_eq!(
            derived.macos_mounter_install_path,
            "/Library/PrivilegedHelperTools/io.example.product.workspace-mounter"
        );
        assert_eq!(
            derived.macos_helper_launchd_plist,
            "/Library/LaunchDaemons/io.example.product.workspace-helper.plist"
        );
        assert_eq!(
            derived.macos_mounter_launchd_plist,
            "/Library/LaunchDaemons/io.example.product.workspace-mounter.plist"
        );
    }

    #[test]
    fn macos_install_paths_carry_the_launchd_labels() {
        let derived = production("io.example.product");
        assert!(
            derived
                .macos_helper_install_path
                .ends_with(&derived.helper_launchd_label)
        );
        assert!(
            derived
                .macos_mounter_install_path
                .ends_with(&derived.mounter_launchd_label)
        );
        assert!(
            derived
                .macos_helper_launchd_plist
                .ends_with(&format!("{}.plist", derived.helper_launchd_label))
        );
        assert_ne!(
            derived.macos_helper_install_path,
            derived.macos_mounter_install_path
        );
    }

    #[test]
    fn domains_sharing_a_final_label_do_not_collide() {
        let first = production("com.vendor-a.open-sesame");
        let second = production("org.vendor-b.open-sesame");
        for ((name, a), (_, b)) in first.location_fields().iter().zip(second.location_fields()) {
            if *name == "LINUX_HELPER_FD_NAME" {
                // Scoped to the unit; identical by design.
                continue;
            }
            assert_ne!(*a, b, "{name} collides across domains");
        }
    }

    #[test]
    fn punctuation_is_not_rewritten() {
        let dotted = production("io.a-b.c");
        let hyphenated = production("io.a.b-c");
        assert_ne!(
            dotted.linux_helper_socket_path,
            hyphenated.linux_helper_socket_path
        );
        assert_ne!(
            dotted.linux_helper_service_unit,
            hyphenated.linux_helper_service_unit
        );
    }

    #[test]
    fn service_and_socket_units_differ() {
        let derived = production("io.example.product");
        assert_ne!(
            derived.linux_helper_service_unit,
            derived.linux_helper_socket_unit
        );
    }

    /// A valid domain of exactly `length` bytes.
    fn domain_with_length(length: usize) -> String {
        let mut labels = vec!["io".to_owned()];
        let mut current = 2;
        while current < length {
            let take = (length - current - 1).min(MAX_LABEL_LENGTH);
            labels.push("a".repeat(take));
            current += take + 1;
        }
        let domain = labels.join(".");
        assert_eq!(domain.len(), length);
        domain
    }

    #[test]
    fn socket_path_at_limit_is_accepted() {
        let fixed = LINUX_RUNTIME_ROOT.len() + 1 + LINUX_HELPER_SOCKET_FILENAME.len();
        let derived = production(&domain_with_length(MAX_UNIX_SOCKET_PATH_LENGTH - fixed));
        assert_eq!(
            derived.linux_helper_socket_path.len(),
            MAX_UNIX_SOCKET_PATH_LENGTH
        );
    }

    #[test]
    fn socket_path_one_byte_over_limit_is_rejected() {
        let fixed = LINUX_RUNTIME_ROOT.len() + 1 + LINUX_HELPER_SOCKET_FILENAME.len();
        let domain = domain_with_length(MAX_UNIX_SOCKET_PATH_LENGTH + 1 - fixed);
        let inputs = IdentityInputs {
            team_id: "ABCDE12345".into(),
            domain,
            development: false,
        };
        assert_eq!(
            derive(&inputs),
            Err(IdentityError::TooLong {
                field: "Linux helper socket path",
                actual: MAX_UNIX_SOCKET_PATH_LENGTH + 1,
                max: MAX_UNIX_SOCKET_PATH_LENGTH,
            })
        );
    }

    #[test]
    fn generated_source_contains_only_literals() {
        let derived = derive(&resolve_inputs(None, None, false).unwrap()).unwrap();
        let source = derived.to_rust_source("{}");
        assert!(!source.contains("env!"));
        assert!(!source.contains("option_env!"));
        assert!(source.contains("pub const IS_DEVELOPMENT_IDENTITY: bool = true;"));
    }

    #[test]
    fn macos_system_directories_are_real_absolute_paths() {
        // `/etc` is a symlink on macOS; custody refuses links, so the
        // configuration root must already be the resolved directory.
        assert_eq!(MACOS_SYSTEM_CONFIGURATION_DIR, "/private/etc");
        for directory in [
            MACOS_SYSTEM_CONFIGURATION_DIR,
            MACOS_LAUNCH_DAEMONS_DIR,
            MACOS_PRIVILEGED_HELPER_TOOLS_DIR,
        ] {
            let path = std::path::Path::new(directory);
            assert!(path.is_absolute(), "{directory}");
            assert!(
                path.components().all(|component| matches!(
                    component,
                    std::path::Component::RootDir | std::path::Component::Normal(_)
                )),
                "{directory} must be normalized"
            );
            assert_ne!(directory, "/etc");
        }
    }
}
