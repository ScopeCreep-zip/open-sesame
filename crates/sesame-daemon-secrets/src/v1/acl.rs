//! Per-secret access control.
//!
//! Pure functions over `sesame_config::v1::Config`: no I/O, no state.

use sesame_types::v1::Principal;
use sesame_types::v1::{Daemon, DaemonId, TrustProfileName};

/// What a secret request asks for.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Request<'a> {
    /// One secret by key (get, set, delete).
    Key(&'a str),
    /// The profile's key names.
    List,
}

// Rate and access decisions precede key admission.
impl std::fmt::Debug for Request<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Key(_) => "Key",
            Self::List => "List",
        })
    }
}

/// Whether `requester`, the name the hub admitted the asker under
/// (`sesame_types::v1::Principal::name`: a daemon's, or `user`), may
/// make `request` within `profile`.
///
/// Policy is `[profiles.<name>.secrets.access]`, a map from a principal's
/// name to the keys it may use:
/// - No profile has a map: ALLOWED (there is no policy).
/// - The profile is not in the configuration and another profile has a
///   map: DENIED. A request cannot step around a policy by naming a
///   profile the configuration does not have.
/// - The profile has no map: ALLOWED (there is no policy for it).
/// - The profile has a map that does not name the requester: DENIED. A
///   policy grants what it lists and nothing else.
/// - The map names the requester: a key is ALLOWED when it is listed; the
///   key names are ALLOWED when at least one key is. An empty list is no
///   access at all.
pub(crate) fn check_access(
    config: &sesame_config::v1::Config,
    profile: &TrustProfileName,
    requester: &str,
    request: Request<'_>,
) -> bool {
    let Some(profile_config) = config.profiles.get(profile.as_ref()) else {
        let any_acl_active = config
            .profiles
            .values()
            .any(|p| !p.secrets.access.is_empty());
        if any_acl_active {
            tracing::warn!(
                audit = "access-denied",
                ?request,
                %profile,
                "the profile is not in the configuration: denied, because another profile has an access policy"
            );
        }
        return !any_acl_active;
    };

    if profile_config.secrets.access.is_empty() {
        return true;
    }

    let Some(allowed_keys) = profile_config.secrets.access.get(requester) else {
        tracing::warn!(
            audit = "access-denied",
            ?request,
            %profile,
            requester,
            "the profile's access policy does not name the requester"
        );
        return false;
    };

    match request {
        Request::Key(key) => allowed_keys.iter().any(|k| k == key),
        Request::List => !allowed_keys.is_empty(),
    }
}

/// Log a requester that is not expected to ask for secrets.
///
/// The hub carries a secret request from the user and, for a read, from
/// the launcher (`sesame_bus::v1::serve::askers`), and from no other end.
/// One that arrives all the same is an anomaly of the hub's, recorded
/// here; the gates that follow decide the request.
pub(crate) fn check_secret_requester(requester: DaemonId, name: &str) {
    match Principal::named(name) {
        Some(Principal::User | Principal::Daemon(Daemon::Launcher)) => {}
        unexpected => {
            tracing::warn!(
                audit = "anomaly",
                anomaly_type = "unexpected-secret-requester",
                %requester,
                name,
                principal = ?unexpected,
                "an end not expected to request secrets"
            );
        }
    }
}

/// Emit a structured log entry for a secret operation or an unlock step.
pub(crate) fn audit_secret_access(
    event_type: &str,
    requester: DaemonId,
    profile: &str,
    key: Option<&str>,
    outcome: &str,
) {
    tracing::info!(
        audit = "secret-access",
        event_type,
        requester = %requester,
        profile,
        key = key.unwrap_or("-"),
        outcome,
        "secret access audit"
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v1::test_support::profile as profile_name;
    use sesame_config::v1::{Config, ProfileConfig, SecretsConfig};
    use std::collections::BTreeMap;

    /// A Config whose profile `work` has the access map `access`, each
    /// entry a principal and its allowed keys.
    fn work_with_acl(access: &[(&str, &[&str])]) -> Config {
        let access: BTreeMap<String, Vec<String>> = access
            .iter()
            .map(|(principal, keys)| {
                (
                    (*principal).to_owned(),
                    keys.iter().map(|k| (*k).to_owned()).collect(),
                )
            })
            .collect();
        let profile = ProfileConfig {
            name: profile_name("work"),
            secrets: SecretsConfig {
                access,
                ..Default::default()
            },
            ..Default::default()
        };
        Config {
            profiles: BTreeMap::from([("work".to_owned(), profile)]),
            ..Default::default()
        }
    }

    fn allowed(config: &Config, profile: &str, requester: &str, request: Request<'_>) -> bool {
        check_access(config, &profile_name(profile), requester, request)
    }

    const LAUNCHER: &str = Daemon::Launcher.name();
    const USER: &str = Principal::User.name();

    #[test]
    fn request_diagnostics_exclude_unchecked_key_names() {
        assert_eq!(format!("{:?}", Request::Key("../private-marker")), "Key");
        assert_eq!(format!("{:?}", Request::List), "List");
    }

    // SECURITY INVARIANT: With no access policy anywhere, every request on
    // any profile (even one absent from the configuration) is allowed.
    #[test]
    fn no_policy_anywhere_allows_every_request() {
        let config = work_with_acl(&[]);
        for request in [Request::Key("key"), Request::List] {
            assert!(allowed(&config, "nonexistent", LAUNCHER, request));
            assert!(allowed(&config, "work", LAUNCHER, request));
            assert!(allowed(&config, "work", USER, request));
        }
    }

    // SECURITY INVARIANT: With an access policy on any profile, a profile
    // absent from the configuration is denied: a request cannot bypass
    // the policy by naming a profile that does not exist.
    #[test]
    fn a_missing_profile_is_denied_when_any_policy_exists() {
        let config = work_with_acl(&[(USER, &["x"])]);
        for request in [Request::Key("key"), Request::List] {
            assert!(!allowed(&config, "unknown", LAUNCHER, request));
        }
    }

    // SECURITY INVARIANT: A policy grants what it lists and nothing else:
    // a principal the profile's map does not name is denied, the user's
    // tools included.
    #[test]
    fn a_principal_the_policy_does_not_name_is_denied() {
        let config = work_with_acl(&[(LAUNCHER, &["key"])]);
        for request in [Request::Key("key"), Request::List] {
            assert!(!allowed(&config, "work", USER, request));
            assert!(!allowed(&config, "work", Daemon::Wm.name(), request));
        }
    }

    // SECURITY INVARIANT: A listed principal reads exactly its allowed
    // keys, and may list them when it has at least one.
    #[test]
    fn a_listed_principal_reads_exactly_its_keys() {
        let config = work_with_acl(&[(LAUNCHER, &["api-key"]), (USER, &["api-key", "db-pass"])]);
        assert!(allowed(&config, "work", LAUNCHER, Request::Key("api-key")));
        assert!(!allowed(&config, "work", LAUNCHER, Request::Key("db-pass")));
        assert!(allowed(&config, "work", LAUNCHER, Request::List));
        assert!(allowed(&config, "work", USER, Request::Key("db-pass")));
    }

    // SECURITY INVARIANT: An empty allowed list is no access at all: no
    // key, and not even the key names.
    #[test]
    fn an_empty_list_denies_keys_and_listing() {
        let config = work_with_acl(&[(LAUNCHER, &[])]);
        for request in [Request::Key("any-key"), Request::List] {
            assert!(!allowed(&config, "work", LAUNCHER, request));
        }
    }
}
