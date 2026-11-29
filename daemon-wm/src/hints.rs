//! App keys and families.
//!
//! Each window's hint is its app's key: the key bound to the app in
//! `key_bindings`, else the first letter of its name, else a key from the
//! configured `hint_keys` pool. The windows sharing a key are a family:
//! typing the key narrows the picker to the family, and cycling then moves
//! within it. The same key launches the app when no window of it is open
//! (launch-or-focus).

use core_config::WmKeyBinding;
use std::collections::BTreeMap;

/// The last reverse-DNS segment of `app_id` (`com.mitchellh.ghostty` →
/// `ghostty`).
fn app_name(app_id: &str) -> &str {
    app_id.rsplit('.').next().unwrap_or(app_id)
}

/// The mnemonic key of an app id: the first letter of its name, lowercased.
#[must_use]
pub fn auto_key_for_app(app_id: &str) -> Option<char> {
    app_name(app_id)
        .chars()
        .find(char::is_ascii_alphabetic)
        .map(|c| c.to_ascii_lowercase())
}

/// The key bound to `app_id` in `key_bindings` — a pattern equal to the app
/// id or its name, ignoring case — else its mnemonic key.
#[must_use]
pub fn key_for_app(app_id: &str, key_bindings: &BTreeMap<String, WmKeyBinding>) -> Option<char> {
    let name = app_name(app_id);
    key_bindings
        .iter()
        .find(|(_, binding)| {
            binding.apps.iter().any(|pattern| {
                pattern.eq_ignore_ascii_case(app_id) || pattern.eq_ignore_ascii_case(name)
            })
        })
        .and_then(|(key, _)| key.chars().next())
        .or_else(|| auto_key_for_app(app_id))
}

/// The binding of key `key` (case-insensitive): what typing it launches
/// when no window of its family is open.
#[must_use]
pub fn binding_for_key(
    key: char,
    key_bindings: &BTreeMap<String, WmKeyBinding>,
) -> Option<&WmKeyBinding> {
    key_bindings.get(&key.to_lowercase().to_string())
}

/// The hint of each window of `app_ids`, in window order: its app's key
/// (see [`key_for_app`]). Apps without a key take the first `hint_keys`
/// key no other app on screen uses (the first pool key when every one is
/// taken).
#[must_use]
pub fn assign_app_hints(
    app_ids: &[&str],
    key_bindings: &BTreeMap<String, WmKeyBinding>,
    hint_keys: &str,
) -> Vec<char> {
    let keys: Vec<Option<char>> = app_ids
        .iter()
        .map(|app_id| key_for_app(app_id, key_bindings))
        .collect();
    let fallback = hint_keys
        .chars()
        .find(|c| !keys.contains(&Some(*c)))
        .or_else(|| hint_keys.chars().next());
    keys.into_iter()
        .filter_map(|key| key.or(fallback))
        .collect()
}

/// The windows the picker shows narrowed to `family`, in window order: the
/// indices of `hints` equal to its key (ignoring ASCII case), or every
/// window when `family` is `None`. The controller cycles and the renderer
/// draws through this one function, so the rows drawn are the rows cycled.
#[must_use]
pub fn members(family: Option<char>, hints: &[char]) -> Vec<usize> {
    hints
        .iter()
        .enumerate()
        .filter(|(_, hint)| family.is_none_or(|key| hint.eq_ignore_ascii_case(&key)))
        .map(|(index, _)| index)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn binding(apps: &[&str], launch: Option<&str>) -> WmKeyBinding {
        WmKeyBinding {
            apps: apps.iter().map(|&a| a.to_owned()).collect(),
            launch: launch.map(str::to_owned),
            tags: vec!["dev".into()],
            launch_args: Vec::new(),
        }
    }

    #[test]
    fn mnemonic_keys_are_the_first_letter_of_the_app_name() {
        assert_eq!(auto_key_for_app("com.mitchellh.ghostty"), Some('g'));
        assert_eq!(auto_key_for_app("Firefox"), Some('f'));
        assert_eq!(auto_key_for_app("org.x.123"), None);
    }

    #[test]
    fn bindings_win_over_mnemonics_and_match_ids_or_names() {
        let bindings = BTreeMap::from([("x".to_owned(), binding(&["Firefox"], None))]);
        assert_eq!(key_for_app("org.mozilla.firefox", &bindings), Some('x'));
        assert_eq!(key_for_app("firefox", &bindings), Some('x'));
        assert_eq!(key_for_app("ghostty", &bindings), Some('g'));
    }

    #[test]
    fn every_window_of_an_app_shares_its_key() {
        let assigned = assign_app_hints(
            &["firefox", "ghostty", "firefox", "firefox"],
            &BTreeMap::new(),
            "asd",
        );
        assert_eq!(assigned, ['f', 'g', 'f', 'f']);
    }

    #[test]
    fn apps_without_a_letter_take_a_free_pool_key() {
        // 'a' belongs to alacritty, so the letterless apps take 's'.
        let assigned = assign_app_hints(
            &["alacritty", "org.x.123", "org.y.456"],
            &BTreeMap::new(),
            "asd",
        );
        assert_eq!(assigned, ['a', 's', 's']);
        // With every pool key taken, the first is shared.
        let assigned = assign_app_hints(&["alacritty", "org.x.123"], &BTreeMap::new(), "a");
        assert_eq!(assigned, ['a', 'a']);
    }

    #[test]
    fn a_family_is_every_window_of_its_key_in_window_order() {
        let hints = ['e', 'g', 'e', 'f', 'e'];
        assert_eq!(members(Some('e'), &hints), [0, 2, 4]);
        assert_eq!(members(Some('E'), &hints), [0, 2, 4], "case-insensitive");
        assert_eq!(members(Some('g'), &hints), [1]);
        assert!(members(Some('z'), &hints).is_empty());
        assert_eq!(members(None, &hints), [0, 1, 2, 3, 4], "unnarrowed");
    }

    #[test]
    fn bindings_are_found_by_key_ignoring_case() {
        let bindings = BTreeMap::from([("g".to_owned(), binding(&["ghostty"], Some("ghostty")))]);
        assert_eq!(
            binding_for_key('G', &bindings).and_then(|b| b.launch.as_deref()),
            Some("ghostty")
        );
        assert!(binding_for_key('z', &bindings).is_none());
    }
}
