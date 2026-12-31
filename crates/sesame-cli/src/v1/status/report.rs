//! External status fields. Only the CLI decides which observations to publish.

use std::collections::BTreeMap;
use std::path::Path;

use serde::Serialize;
use sesame_types::v1::{
    Condition, Confinement, Daemon, EnforcementReport, KernelEnforcement, MemberSet,
    ProcessEnforcement, SandboxEnforcement, TransportIo, TrustProfileName, UserNamespace,
    VaultInventory, VaultsObserved,
};

#[derive(Serialize)]
pub(super) struct Report<'a> {
    vaults: Vaults<'a>,
    default_profile: &'a str,
    daemons: Vec<Service<'a>>,
}

impl<'a> Report<'a> {
    pub(super) fn new(
        vaults: &'a VaultsObserved,
        default_profile: &'a TrustProfileName,
        enforcement: &'a [EnforcementReport],
    ) -> Self {
        Self {
            vaults: vaults.into(),
            default_profile: default_profile.as_ref(),
            daemons: Daemon::ALL
                .into_iter()
                .map(|daemon| {
                    let reported = super::enforcement_of(enforcement, daemon);
                    Service {
                        daemon: daemon.name(),
                        connected: reported.is_some(),
                        confinement: reported.map(|entry| entry.confinement.kind()),
                        sandbox: reported.and_then(|entry| match &entry.confinement {
                            Confinement::Sandboxed(sandbox) => Some(sandbox.into()),
                            Confinement::UnitOnly | Confinement::Unsupported => None,
                        }),
                        process: reported.map(|entry| (&entry.process).into()),
                    }
                })
                .collect(),
        }
    }
}

#[derive(Serialize)]
#[serde(untagged)]
enum Vaults<'a> {
    Unknown {
        unknown: &'a str,
    },
    Observed {
        observed_ms_ago: u64,
        locked: Option<BTreeMap<&'a str, bool>>,
        error: Option<&'a str>,
        active_profiles: Vec<&'a str>,
        unrenewed: Option<&'a str>,
    },
}

impl<'a> From<&'a VaultsObserved> for Vaults<'a> {
    fn from(value: &'a VaultsObserved) -> Self {
        match value {
            VaultsObserved::Unknown { reason } => Self::Unknown {
                unknown: reason.description(),
            },
            VaultsObserved::Observed {
                observed_ms_ago,
                lock_state,
                active_profiles,
                unrenewed,
            } => {
                let (locked, error) = match lock_state {
                    VaultInventory::Known(states) => (
                        Some(
                            states
                                .iter()
                                .map(|(name, locked)| (name.as_ref(), *locked))
                                .collect(),
                        ),
                        None,
                    ),
                    VaultInventory::Unavailable(error) => (None, Some(error.class())),
                };
                Self::Observed {
                    observed_ms_ago: *observed_ms_ago,
                    locked,
                    error,
                    active_profiles: active_profiles.iter().map(AsRef::as_ref).collect(),
                    unrenewed: unrenewed.map(sesame_types::v1::AccountFailure::description),
                }
            }
        }
    }
}

#[derive(Serialize)]
struct Service<'a> {
    daemon: &'static str,
    connected: bool,
    confinement: Option<&'static str>,
    sandbox: Option<Sandbox>,
    process: Option<ProcessReport<'a>>,
}

/// The names of a set's members, in the kind's order.
fn conditions<S: MemberSet<Member: Condition>>(members: S) -> Vec<&'static str> {
    members.members().map(Condition::name).collect()
}

#[derive(Serialize)]
struct Sandbox {
    architecture: &'static str,
    capabilities: Vec<&'static str>,
    kernel: Kernel,
    required: Vec<&'static str>,
    allowed_calls: u16,
}

#[derive(Serialize)]
struct Kernel {
    landlock: &'static str,
    unenforced: Vec<&'static str>,
}

impl From<&SandboxEnforcement> for Sandbox {
    fn from(value: &SandboxEnforcement) -> Self {
        let SandboxEnforcement {
            architecture,
            capabilities,
            kernel,
            required,
            allowed_calls,
        } = value;
        let KernelEnforcement {
            landlock,
            unenforced,
        } = kernel;
        Self {
            architecture: architecture.name(),
            capabilities: capabilities.names().collect(),
            kernel: Kernel {
                landlock: landlock.name(),
                unenforced: conditions(*unenforced),
            },
            required: conditions(*required),
            allowed_calls: *allowed_calls,
        }
    }
}

#[derive(Serialize)]
struct ProcessReport<'a> {
    transport_io: Transport,
    user_namespace: Namespace,
    custody_home: Option<Home<'a>>,
    unit_unenforced: Vec<&'static str>,
    process_unenforced: Vec<&'static str>,
    helper_unenforced: Vec<&'static str>,
}

#[derive(Serialize)]
#[serde(rename_all = "kebab-case")]
enum Home<'a> {
    Utf8(&'a str),
    Bytes(&'a [u8]),
}

impl<'a> From<&'a Path> for Home<'a> {
    fn from(path: &'a Path) -> Self {
        match path.to_str() {
            Some(text) => Self::Utf8(text),
            None => Self::Bytes(path.as_os_str().as_encoded_bytes()),
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "kebab-case")]
enum Transport {
    Ring,
    Blocking { cause: &'static str },
}

#[derive(Serialize)]
#[serde(rename_all = "kebab-case")]
enum Namespace {
    Initial,
    Private { mapped: u64 },
    Unread,
    Unsupported,
}

impl<'a> From<&'a ProcessEnforcement> for ProcessReport<'a> {
    fn from(value: &'a ProcessEnforcement) -> Self {
        let ProcessEnforcement {
            transport_io,
            user_namespace,
            custody_home,
            unit_unenforced,
            process_unenforced,
            helper_unenforced,
        } = value;
        Self {
            transport_io: match transport_io {
                TransportIo::Ring => Transport::Ring,
                TransportIo::Blocking { refusal } => Transport::Blocking {
                    cause: refusal.description(),
                },
            },
            user_namespace: match *user_namespace {
                UserNamespace::Initial => Namespace::Initial,
                UserNamespace::Private { mapped } => Namespace::Private { mapped },
                UserNamespace::Unread => Namespace::Unread,
                UserNamespace::Unsupported => Namespace::Unsupported,
            },
            custody_home: custody_home.as_deref().map(Home::from),
            unit_unenforced: conditions(*unit_unenforced),
            process_unenforced: conditions(*process_unenforced),
            helper_unenforced: conditions(*helper_unenforced),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, to_value};
    use sesame_types::v1::{HelperProtection, ProcessProtection, UnitProtection};

    #[test]
    fn an_unread_inventory_preserves_the_active_profiles() {
        let account = VaultsObserved::Observed {
            observed_ms_ago: 9,
            active_profiles: vec![TrustProfileName::try_from("a-b").unwrap()],
            lock_state: VaultInventory::Unavailable(sesame_types::v1::InventoryFailure::Io),
            unrenewed: None,
        };
        assert_eq!(
            to_value(Vaults::from(&account)).unwrap(),
            json!({
                "observed_ms_ago": 9, "locked": null, "error": "vault-inventory-io",
                "active_profiles": ["a-b"], "unrenewed": null
            })
        );
    }

    #[test]
    fn process_fields_use_report_names_and_keep_the_blocking_cause() {
        let mut process = ProcessEnforcement {
            transport_io: TransportIo::Blocking {
                refusal: sesame_types::v1::RingRefusal::Forbidden,
            },
            user_namespace: UserNamespace::Private { mapped: u64::MAX },
            custody_home: None,
            unit_unenforced: UnitProtection::SessionBus.into(),
            process_unenforced: ProcessProtection::Untraceable.into(),
            helper_unenforced: HelperProtection::DescriptorRefusal.into(),
        };
        assert_eq!(
            to_value(ProcessReport::from(&process)).unwrap(),
            json!({
                "transport_io": {"blocking": {"cause": "io_uring is forbidden by host policy"}},
                "user_namespace": {"private": {"mapped": u64::MAX}},
                "custody_home": null, "unit_unenforced": ["session-bus"],
                "process_unenforced": ["untraceable"], "helper_unenforced": ["descriptor-refusal"]
            })
        );
        process.transport_io = TransportIo::Ring;
        for (namespace, expected) in [
            (UserNamespace::Initial, "initial"),
            (UserNamespace::Unread, "unread"),
            (UserNamespace::Unsupported, "unsupported"),
        ] {
            process.user_namespace = namespace;
            let value = to_value(ProcessReport::from(&process)).unwrap();
            assert_eq!(value["transport_io"], "ring");
            assert_eq!(value["user_namespace"], expected);
        }
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt as _;
            process.custody_home = Some(
                sesame_types::v1::exact::NativePath::new(std::ffi::OsStr::from_bytes(b"/\xff"))
                    .unwrap(),
            );
            let value = to_value(ProcessReport::from(&process)).unwrap();
            assert_eq!(value["custody_home"], json!({"bytes": [47, 255]}));
        }
    }
}
