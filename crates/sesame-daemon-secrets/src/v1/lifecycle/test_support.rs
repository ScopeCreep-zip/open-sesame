use std::path::Path;

use sesame_config::v1::{Config, ProfileConfig};
use sesame_types::v1::{
    DaemonId, ProfileAvailability, ProfileId, TransitionId, TransitionIntent, TrustProfileName,
};

use crate::v1::vault::VaultState;

/// An intent to activate profile `work`.
pub(super) fn intent() -> TransitionIntent {
    TransitionIntent {
        operation_id: TransitionId::generate(),
        target: ProfileId::new(),
        profile: TrustProfileName::try_from("work").unwrap(),
        requested_by: DaemonId::new(),
        desired: ProfileAvailability::Active,
        compensates: None,
    }
}

/// A state under `directory` with `intent`'s profile unlocked and not
/// active.
pub(super) fn state(directory: &Path, intent: &TransitionIntent) -> VaultState {
    crate::v1::test_support::unlocked(directory, &[intent.profile.as_ref()])
}

/// A configuration with `intent`'s profile.
pub(super) fn config(intent: &TransitionIntent) -> Config {
    let mut config = Config::default();
    config.profiles.insert(
        intent.profile.to_string(),
        ProfileConfig {
            name: intent.profile.clone(),
            ..Default::default()
        },
    );
    config
}
