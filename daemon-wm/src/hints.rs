//! App keys and families.
//!
//! Each window's hint is its app's key. An app a binding in `key_bindings`
//! covers takes the first such key. An app no binding covers takes the
//! first letter of its name that no acting binding reserves and no other
//! unbound app on screen has taken, else a free key of the configured
//! `hint_keys` pool.
//! A key's family is every window its binding covers and every window
//! hinted with it: typing the key narrows the picker to the family, and
//! cycling then moves within it. The same key launches the app when no
//! window of it is open (launch-or-focus).

use core_config::WmKeyBinding;
use std::collections::{BTreeMap, BTreeSet};

/// The last reverse-DNS segment of `app_id` (`com.mitchellh.ghostty` →
/// `ghostty`).
fn app_name(app_id: &str) -> &str {
    app_id.rsplit('.').next().unwrap_or(app_id)
}

/// Whether `binding` covers `app_id`: it is enabled and one of its patterns
/// equals the app id or its name, ignoring ASCII case.
#[must_use]
pub fn covers(binding: &WmKeyBinding, app_id: &str) -> bool {
    let name = app_name(app_id);
    binding.enabled
        && binding.apps.iter().any(|pattern| {
            pattern.eq_ignore_ascii_case(app_id) || pattern.eq_ignore_ascii_case(name)
        })
}

/// The first key (in key order) whose binding covers `app_id`.
#[must_use]
pub fn bound_key(app_id: &str, key_bindings: &BTreeMap<String, WmKeyBinding>) -> Option<char> {
    key_bindings
        .iter()
        .find(|(_, binding)| covers(binding, app_id))
        .and_then(|(key, _)| key.chars().next())
}

/// The enabled binding of key `key` (case-insensitive): what typing it
/// launches when no window of its family is open.
#[must_use]
pub fn binding_for_key(
    key: char,
    key_bindings: &BTreeMap<String, WmKeyBinding>,
) -> Option<&WmKeyBinding> {
    key_bindings
        .get(&key.to_lowercase().to_string())
        .filter(|binding| binding.enabled)
}

/// The hint of each window of `app_ids`, in window order.
///
/// A bound app takes its [`bound_key`]. The key of every enabled binding
/// that can act stays reserved, so typing it always means its binding: a
/// binding with a launch command (typed with no window open, it stages the
/// launch), or one covering a window on screen. A binding that can do
/// neither (a role without a resolved application, an app neither open nor
/// launchable) or is turned off (`enabled = false`) leaves its key free.
/// The unbound apps on screen then take keys in name order (not window
/// order, so recency never reshuffles them): first each takes the first
/// letter of its name, lowercased, that is not taken; then each app left
/// without a free letter takes the first free `hint_keys` key, else the
/// first pool key, shared. Every window of an app shares its key.
#[must_use]
pub fn assign_app_hints(
    app_ids: &[&str],
    key_bindings: &BTreeMap<String, WmKeyBinding>,
    hint_keys: &str,
) -> Vec<char> {
    let mut taken: BTreeSet<char> = key_bindings
        .iter()
        .filter(|(_, binding)| {
            binding.enabled
                && (binding.launch.is_some()
                    || app_ids.iter().any(|app_id| covers(binding, app_id)))
        })
        .filter_map(|(key, _)| key.chars().next())
        .map(|key| key.to_ascii_lowercase())
        .collect();
    let mut unbound: Vec<&str> = app_ids
        .iter()
        .copied()
        .filter(|app_id| bound_key(app_id, key_bindings).is_none())
        .collect();
    unbound.sort_by_key(|app_id| (app_name(app_id).to_ascii_lowercase(), *app_id));
    unbound.dedup();
    let mut keys: BTreeMap<&str, char> = BTreeMap::new();
    for &app_id in &unbound {
        let letter = app_name(app_id)
            .chars()
            .filter(char::is_ascii_alphabetic)
            .map(|c| c.to_ascii_lowercase())
            .find(|c| !taken.contains(c));
        if let Some(letter) = letter {
            taken.insert(letter);
            keys.insert(app_id, letter);
        }
    }
    for &app_id in &unbound {
        if keys.contains_key(app_id) {
            continue;
        }
        let pool = hint_keys
            .chars()
            .find(|c| !taken.contains(c))
            .or_else(|| hint_keys.chars().next());
        if let Some(key) = pool {
            taken.insert(key);
            keys.insert(app_id, key);
        }
    }
    app_ids
        .iter()
        .map(|app_id| {
            bound_key(app_id, key_bindings)
                .or_else(|| keys.get(app_id).copied())
                // Only an empty `hint_keys`, which configuration validation
                // rejects, leaves a letterless app without a key: the window
                // keeps its row and is reached by cycling.
                .unwrap_or(UNKEYED)
        })
        .collect()
}

/// The hint of a window no key reaches.
const UNKEYED: char = '·';

/// The windows of `app_ids` (hinted `hints`, in window order) the picker
/// shows narrowed to `family`: every window hinted with its key (ignoring
/// ASCII case) or covered by its binding, or every window when `family` is
/// `None`. The one definition of a family: the controller cycles through
/// these windows and sends them to the overlay as the rows it draws.
#[must_use]
pub fn members(
    family: Option<char>,
    app_ids: &[&str],
    hints: &[char],
    key_bindings: &BTreeMap<String, WmKeyBinding>,
) -> Vec<usize> {
    let Some(key) = family else {
        return (0..app_ids.len()).collect();
    };
    let binding = binding_for_key(key, key_bindings);
    app_ids
        .iter()
        .zip(hints)
        .enumerate()
        .filter(|(_, (app_id, hint))| {
            hint.eq_ignore_ascii_case(&key) || binding.is_some_and(|b| covers(b, app_id))
        })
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
            ..WmKeyBinding::default()
        }
    }

    #[test]
    fn bindings_cover_ids_and_names_ignoring_case() {
        let bindings = BTreeMap::from([("x".to_owned(), binding(&["Firefox"], None))]);
        assert_eq!(bound_key("org.mozilla.firefox", &bindings), Some('x'));
        assert_eq!(bound_key("firefox", &bindings), Some('x'));
        assert_eq!(bound_key("ghostty", &bindings), None);
    }

    #[test]
    fn an_unbound_app_takes_its_initial_and_every_window_shares_it() {
        let assigned = assign_app_hints(
            &["firefox", "com.mitchellh.ghostty", "firefox", "firefox"],
            &BTreeMap::new(),
            "asd",
        );
        assert_eq!(assigned, ['f', 'g', 'f', 'f']);
    }

    /// A launchable binding's key is reserved even with its app closed:
    /// the unbound `foot` takes `o`, its first free letter, so `f` keeps
    /// meaning Firefox.
    #[test]
    fn a_taken_initial_yields_the_next_free_letter_of_the_name() {
        let bindings = BTreeMap::from([("f".to_owned(), binding(&["firefox"], Some("firefox")))]);
        assert_eq!(assign_app_hints(&["foot"], &bindings, "asd"), ['o']);
    }

    /// A binding that can neither launch nor focus anything on screen (an
    /// unresolved role, a focus-only app that is not open, a key turned
    /// off) leaves its key to an unbound app's initial.
    #[test]
    fn a_binding_that_cannot_act_leaves_its_key_free() {
        let bindings = BTreeMap::from([
            ("c".to_owned(), binding(&["chromium"], None)),
            ("t".to_owned(), WmKeyBinding::default()),
        ]);
        assert_eq!(
            assign_app_hints(&["calibre", "org.x.thunar"], &bindings, "asd"),
            ['c', 't']
        );
        assert_eq!(
            assign_app_hints(&["chromium", "calibre"], &bindings, "asd"),
            ['c', 'a'],
            "with chromium open, c is its binding's; calibre takes its next letter"
        );
    }

    /// A key turned off (`enabled = false`) neither covers, launches, nor
    /// reserves: its app's windows take their initial, and the key has no
    /// binding to stage.
    #[test]
    fn a_key_turned_off_is_unbound() {
        let mut ghostty = binding(&["ghostty"], Some("ghostty"));
        ghostty.enabled = false;
        let bindings = BTreeMap::from([("t".to_owned(), ghostty)]);
        assert_eq!(bound_key("ghostty", &bindings), None);
        assert_eq!(
            assign_app_hints(&["ghostty", "thunar"], &bindings, "asd"),
            ['g', 't']
        );
        assert!(binding_for_key('t', &bindings).is_none());
        assert_eq!(members(Some('t'), &["ghostty"], &['g'], &bindings), [0; 0]);
    }

    /// Contending unbound apps take keys in name order, so the assignment
    /// does not follow window (recency) order.
    #[test]
    fn contending_apps_take_keys_in_name_order_whatever_the_window_order() {
        let none = BTreeMap::new();
        assert_eq!(
            assign_app_hints(&["gnome-maps", "gimp"], &none, "asd"),
            ['n', 'g'],
            "gimp sorts first and takes g; gnome-maps takes n"
        );
        assert_eq!(
            assign_app_hints(&["gimp", "gnome-maps"], &none, "asd"),
            ['g', 'n']
        );
    }

    #[test]
    fn apps_without_a_free_letter_take_a_free_pool_key() {
        let assigned = assign_app_hints(
            &["alacritty", "org.x.123", "org.y.456"],
            &BTreeMap::new(),
            "asd",
        );
        assert_eq!(
            assigned,
            ['a', 's', 'd'],
            "a belongs to alacritty; the letterless apps take s and d"
        );
        // With every pool key taken, the first is shared.
        let assigned = assign_app_hints(&["alacritty", "org.x.123"], &BTreeMap::new(), "a");
        assert_eq!(assigned, ['a', 'a']);
    }

    #[test]
    fn a_family_is_every_window_of_its_key_in_window_order() {
        let apps = ["edge", "ghostty", "edge", "firefox", "edge"];
        let hints = ['e', 'g', 'e', 'f', 'e'];
        let none = BTreeMap::new();
        assert_eq!(members(Some('e'), &apps, &hints, &none), [0, 2, 4]);
        assert_eq!(
            members(Some('E'), &apps, &hints, &none),
            [0, 2, 4],
            "case-insensitive"
        );
        assert_eq!(members(Some('g'), &apps, &hints, &none), [1]);
        assert!(members(Some('z'), &apps, &hints, &none).is_empty());
        assert_eq!(
            members(None, &apps, &hints, &none),
            [0, 1, 2, 3, 4],
            "unnarrowed"
        );
    }

    /// A role key's family holds the windows its binding covers even when
    /// they are hinted with an earlier key: ghostty windows hinted `g` are
    /// the `t` family when the terminal role resolves to ghostty.
    #[test]
    fn a_family_includes_the_windows_its_binding_covers() {
        let bindings = BTreeMap::from([
            ("g".to_owned(), binding(&["ghostty"], Some("ghostty"))),
            (
                "t".to_owned(),
                binding(&["com.mitchellh.ghostty", "thunderbird"], None),
            ),
        ]);
        let apps = ["com.mitchellh.ghostty", "firefox", "com.mitchellh.ghostty"];
        let hints = assign_app_hints(&apps, &bindings, "asd");
        assert_eq!(hints, ['g', 'f', 'g'], "the first covering key is the hint");
        assert_eq!(members(Some('t'), &apps, &hints, &bindings), [0, 2]);
        assert_eq!(members(Some('g'), &apps, &hints, &bindings), [0, 2]);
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
