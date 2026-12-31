//! App keys, families, and the hint badges that show them.
//!
//! One map binds keys to apps: the static bindings (configuration over the
//! compiled defaults, roles resolved) and the dynamic ones [`KeyRegistry`]
//! adds. A window's badge is every key whose binding covers its app, and a
//! key selects exactly the windows its binding covers, so every key a badge
//! shows selects that window and every key that selects it is on its badge.
//! Typing a key narrows the picker to its family; cycling then moves within
//! it. The same key launches its binding's app when no window of it is open
//! (launch-or-focus). The rows `?` reveals in the picker are those launches
//! ([`launch_keys`]), read from the same map by the same family rule, so a
//! revealed row's badge launches exactly what typing its key stages.

use sesame_config::v1::WmKeyBinding;
use sesame_types::v1::{app_is_named, app_name};
use std::collections::{BTreeMap, BTreeSet};

/// An app's name as the overlay shows it: `sesame_types::v1::app_name`,
/// capitalized (`com.mitchellh.ghostty` → `Ghostty`).
#[must_use]
pub fn display_name(app_id: &str) -> String {
    let mut chars = app_name(app_id).chars();
    chars.next().map_or_else(String::new, |first| {
        first.to_uppercase().chain(chars).collect()
    })
}

/// Whether `binding` covers `app_id`: it is enabled and one of its patterns
/// names the app (`sesame_types::v1::app_is_named`: the app id or its name,
/// ignoring ASCII case), the rule the launcher resolves a binding's
/// launch name by.
#[must_use]
pub fn covers(binding: &WmKeyBinding, app_id: &str) -> bool {
    binding.enabled
        && binding
            .apps
            .iter()
            .any(|pattern| app_is_named(app_id, pattern))
}

/// The enabled binding of key `key` (case-insensitive): what typing it
/// selects and, with no window of its family open, launches.
#[must_use]
pub fn binding_for_key(
    key: char,
    key_bindings: &BTreeMap<String, WmKeyBinding>,
) -> Option<&WmKeyBinding> {
    key_bindings
        .get(&key.to_lowercase().to_string())
        .filter(|binding| binding.enabled)
}

/// Every key (in key order) whose binding covers `app_id`: its key and its
/// aliases.
#[must_use]
pub fn keys_for_app(app_id: &str, key_bindings: &BTreeMap<String, WmKeyBinding>) -> Vec<char> {
    keys_for_apps(&[app_id], key_bindings)
}

/// Every key (in key order, each once) whose binding covers any of
/// `app_ids`: the ids one application's windows report.
#[must_use]
pub fn keys_for_apps(app_ids: &[&str], key_bindings: &BTreeMap<String, WmKeyBinding>) -> Vec<char> {
    key_bindings
        .iter()
        .filter(|(_, binding)| app_ids.iter().any(|app_id| covers(binding, app_id)))
        .filter_map(|(key, _)| key.chars().next())
        .collect()
}

/// The badge of a window no key selects; it is reached by cycling.
pub const UNKEYED: &str = "\u{b7}";

/// The badge of an application known by `app_ids` (a window's app id, or
/// every id an application's windows report): every key that selects or
/// launches it ([`keys_for_apps`]), else [`UNKEYED`]. The one badge rule of
/// every picker row.
#[must_use]
pub fn badge(app_ids: &[&str], key_bindings: &BTreeMap<String, WmKeyBinding>) -> String {
    let keys: String = keys_for_apps(app_ids, key_bindings).into_iter().collect();
    if keys.is_empty() {
        UNKEYED.to_owned()
    } else {
        keys
    }
}

/// The badge of each window of `app_ids`, in window order ([`badge`]).
#[must_use]
pub fn badges(app_ids: &[&str], key_bindings: &BTreeMap<String, WmKeyBinding>) -> Vec<String> {
    app_ids
        .iter()
        .map(|app_id| badge(&[app_id], key_bindings))
        .collect()
}

/// The binding that configures the launch of an application known by
/// `app_ids`: the first (in key order) enabled binding with a launch that
/// covers any of them, whose tags and arguments a launch of it composes,
/// as its key's launch would.
#[must_use]
pub fn launch_binding<'b>(
    app_ids: &[&str],
    key_bindings: &'b BTreeMap<String, WmKeyBinding>,
) -> Option<&'b WmKeyBinding> {
    key_bindings.values().find(|binding| {
        binding.launch.is_some() && app_ids.iter().any(|app_id| covers(binding, app_id))
    })
}

/// The windows of `app_ids` (in window order) the picker shows narrowed to
/// `family`: every window its key's binding covers, or every window when
/// `family` is `None`. The one definition of a family: the controller cycles
/// through these windows and sends them to the overlay as the rows it draws.
#[must_use]
pub fn members(
    family: Option<char>,
    app_ids: &[&str],
    key_bindings: &BTreeMap<String, WmKeyBinding>,
) -> Vec<usize> {
    let Some(key) = family else {
        return (0..app_ids.len()).collect();
    };
    let Some(binding) = binding_for_key(key, key_bindings) else {
        return Vec::new();
    };
    app_ids
        .iter()
        .enumerate()
        .filter(|(_, app_id)| covers(binding, app_id))
        .map(|(index, _)| index)
        .collect()
}

/// Every key (in key order) that launches with the windows of `app_ids`
/// open: an enabled binding with a launch whose family ([`members`]) has no
/// window. Typing one stages its launch; a key whose family has a window
/// narrows to it instead, and a key without a launch does nothing.
#[must_use]
pub fn launch_keys(app_ids: &[&str], key_bindings: &BTreeMap<String, WmKeyBinding>) -> Vec<char> {
    key_bindings
        .iter()
        .filter(|(_, binding)| binding.enabled && binding.launch.is_some())
        .filter_map(|(key, _)| key.chars().next())
        .filter(|&key| members(Some(key), app_ids, key_bindings).is_empty())
        .collect()
}

/// The dynamic keys of the open apps no static binding covers, held from the
/// moment each is first seen open until its last window closes.
///
/// An app takes the first letter of its name, lowercased, that no enabled
/// static binding holds (whether or not that binding's app is open) and no
/// app opened before it holds; without one, the first such key of
/// `hint_keys`; without one, no key. So with no static `f` or `b`, foo and
/// bar opened take `f` and `b`; fizz and buzz opened next take `i` and `u`;
/// bop and fop next take `o` and `p`. A key held stays the app's while it is
/// open, whatever opens or closes around it; a configuration that binds the
/// key or the app takes it back, and the app is keyed again.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KeyRegistry {
    /// Each keyed app's dynamic key.
    keys: BTreeMap<String, char>,
}

impl KeyRegistry {
    /// `static_bindings` with a dynamic binding for each app of `opened`
    /// (the open apps, in the order each was first seen open) that no static
    /// binding covers.
    #[must_use]
    pub fn bindings(
        &mut self,
        opened: &[String],
        static_bindings: &BTreeMap<String, WmKeyBinding>,
        hint_keys: &str,
    ) -> BTreeMap<String, WmKeyBinding> {
        let reserved: BTreeSet<char> = static_bindings
            .iter()
            .filter(|(_, binding)| binding.enabled)
            .filter_map(|(key, _)| key.chars().next())
            .map(|key| key.to_ascii_lowercase())
            .collect();
        let unbound = |app_id: &str| {
            !static_bindings
                .values()
                .any(|binding| covers(binding, app_id))
        };
        self.keys.retain(|app_id, key| {
            opened.contains(app_id) && unbound(app_id) && !reserved.contains(key)
        });
        let mut taken: BTreeSet<char> =
            reserved.iter().chain(self.keys.values()).copied().collect();
        for app_id in opened {
            if self.keys.contains_key(app_id) || !unbound(app_id) {
                continue;
            }
            let key = app_name(app_id)
                .chars()
                .filter(char::is_ascii_alphabetic)
                .map(|c| c.to_ascii_lowercase())
                .find(|c| !taken.contains(c))
                .or_else(|| hint_keys.chars().find(|c| !taken.contains(c)));
            if let Some(key) = key {
                taken.insert(key);
                self.keys.insert(app_id.clone(), key);
            }
        }
        let mut bindings = static_bindings.clone();
        for (app_id, key) in &self.keys {
            bindings.insert(
                key.to_string(),
                WmKeyBinding {
                    apps: vec![app_id.clone()],
                    ..WmKeyBinding::default()
                },
            );
        }
        bindings
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn binding(apps: &[&str], launch: Option<&str>) -> WmKeyBinding {
        WmKeyBinding {
            apps: apps.iter().map(|&a| a.to_owned()).collect(),
            launch: launch.map(|name| name.parse().unwrap()),
            tags: vec!["dev".parse().unwrap()],
            ..WmKeyBinding::default()
        }
    }

    fn opened(apps: &[&str]) -> Vec<String> {
        apps.iter().map(|&app| app.to_owned()).collect()
    }

    /// The badges of `apps` under `bindings`.
    fn badges_of(bindings: &BTreeMap<String, WmKeyBinding>, apps: &[&str]) -> Vec<String> {
        badges(apps, bindings)
    }

    #[test]
    fn bindings_cover_ids_and_names_ignoring_case() {
        let bindings = BTreeMap::from([("x".to_owned(), binding(&["Firefox"], None))]);
        assert_eq!(keys_for_app("org.mozilla.firefox", &bindings), ['x']);
        assert_eq!(keys_for_app("firefox", &bindings), ['x']);
        assert_eq!(keys_for_app("ghostty", &bindings), Vec::<char>::new());
    }

    /// The issue's own sequence: keys follow the order apps are opened, and
    /// a key held is never taken by an app opened later.
    #[test]
    fn apps_take_the_first_free_letter_of_their_name_in_the_order_opened() {
        let none = BTreeMap::new();
        let mut registry = KeyRegistry::default();
        let first = registry.bindings(&opened(&["foo", "bar"]), &none, "");
        assert_eq!(badges_of(&first, &["foo", "bar"]), ["f", "b"]);
        let second = registry.bindings(&opened(&["foo", "bar", "fizz", "buzz"]), &none, "");
        assert_eq!(badges_of(&second, &["fizz", "buzz"]), ["i", "u"]);
        let all = ["foo", "bar", "fizz", "buzz", "bop", "fop"];
        let third = registry.bindings(&opened(&all), &none, "");
        assert_eq!(badges_of(&third, &all), ["f", "b", "i", "u", "o", "p"]);
    }

    /// A key stays its app's while the app is open, whatever closes around
    /// it; a closed app's key is free again.
    #[test]
    fn a_key_held_is_kept_until_its_app_closes() {
        let none = BTreeMap::new();
        let mut registry = KeyRegistry::default();
        let _ = registry.bindings(&opened(&["bar", "buzz"]), &none, "");
        let after_bar_closes = registry.bindings(&opened(&["buzz"]), &none, "");
        assert_eq!(
            badges_of(&after_bar_closes, &["buzz"]),
            ["u"],
            "buzz keeps u"
        );
        let reopened = registry.bindings(&opened(&["buzz", "bar"]), &none, "");
        assert_eq!(badges_of(&reopened, &["bar"]), ["b"], "b was freed");
    }

    /// Every enabled static key is reserved, its app open or not; a key
    /// turned off is free.
    #[test]
    fn static_keys_are_reserved_and_a_key_turned_off_is_free() {
        let mut off = binding(&["thunderbird"], None);
        off.enabled = false;
        let bindings = BTreeMap::from([
            ("f".to_owned(), binding(&["firefox"], Some("firefox"))),
            ("c".to_owned(), binding(&["chromium"], None)),
            ("t".to_owned(), off),
        ]);
        let mut registry = KeyRegistry::default();
        let apps = ["foot", "calibre", "thunar"];
        let keyed = registry.bindings(&opened(&apps), &bindings, "");
        assert_eq!(badges_of(&keyed, &apps), ["o", "a", "t"]);
    }

    /// A configuration that comes to bind an app's dynamic key or the app
    /// itself takes it back.
    #[test]
    fn a_static_binding_takes_a_dynamic_key_back() {
        let mut registry = KeyRegistry::default();
        let _ = registry.bindings(&opened(&["foot"]), &BTreeMap::new(), "");
        let f = BTreeMap::from([("f".to_owned(), binding(&["firefox"], None))]);
        let rebound = registry.bindings(&opened(&["foot"]), &f, "");
        assert_eq!(badges_of(&rebound, &["foot"]), ["o"]);
        let z = BTreeMap::from([("z".to_owned(), binding(&["foot"], None))]);
        let claimed = registry.bindings(&opened(&["foot"]), &z, "");
        assert_eq!(badges_of(&claimed, &["foot"]), ["z"], "only its static key");
    }

    #[test]
    fn apps_without_a_free_letter_take_a_free_pool_key_else_none() {
        let mut registry = KeyRegistry::default();
        let apps = ["alacritty", "org.x.123", "org.y.456", "org.z.789"];
        let keyed = registry.bindings(&opened(&apps), &BTreeMap::new(), "as");
        assert_eq!(
            badges_of(&keyed, &apps),
            ["a", "s", UNKEYED, UNKEYED],
            "a is alacritty's; s is the last free pool key"
        );
    }

    /// A badge shows every key that selects the window, and each of those
    /// keys narrows to it: an app bound twice shows both.
    #[test]
    fn a_badge_shows_every_key_that_selects_its_window() {
        let bindings = BTreeMap::from([
            (
                "e".to_owned(),
                binding(&["microsoft-edge"], Some("microsoft-edge")),
            ),
            ("w".to_owned(), binding(&["microsoft-edge"], None)),
            ("g".to_owned(), binding(&["ghostty"], Some("ghostty"))),
        ]);
        let apps = ["microsoft-edge", "ghostty", "microsoft-edge"];
        let shown = badges(&apps, &bindings);
        assert_eq!(shown, ["ew", "g", "ew"]);
        for (index, badge) in shown.iter().enumerate() {
            for key in badge.chars() {
                assert!(
                    members(Some(key), &apps, &bindings).contains(&index),
                    "{key} selects window {index}"
                );
            }
        }
        for key in ['e', 'w', 'g', 'z'] {
            for index in members(Some(key), &apps, &bindings) {
                assert!(
                    shown[index].contains(key),
                    "{key} is on window {index}'s badge"
                );
            }
        }
    }

    #[test]
    fn a_family_is_every_window_its_key_covers_in_window_order() {
        let bindings = BTreeMap::from([
            ("e".to_owned(), binding(&["edge"], None)),
            ("g".to_owned(), binding(&["ghostty"], None)),
        ]);
        let apps = ["edge", "ghostty", "edge", "firefox", "edge"];
        assert_eq!(members(Some('e'), &apps, &bindings), [0, 2, 4]);
        assert_eq!(
            members(Some('E'), &apps, &bindings),
            [0, 2, 4],
            "case-insensitive"
        );
        assert_eq!(members(Some('g'), &apps, &bindings), [1]);
        assert_eq!(members(Some('z'), &apps, &bindings), Vec::<usize>::new());
        assert_eq!(
            members(None, &apps, &bindings),
            [0, 1, 2, 3, 4],
            "unnarrowed"
        );
    }

    #[test]
    fn a_key_turned_off_selects_nothing() {
        let mut ghostty = binding(&["ghostty"], Some("ghostty"));
        ghostty.enabled = false;
        let bindings = BTreeMap::from([("t".to_owned(), ghostty)]);
        assert_eq!(keys_for_app("ghostty", &bindings), Vec::<char>::new());
        assert!(binding_for_key('t', &bindings).is_none());
        assert_eq!(
            members(Some('t'), &["ghostty"], &bindings),
            Vec::<usize>::new()
        );
    }

    #[test]
    fn display_names_are_the_capitalized_app_name() {
        assert_eq!(app_name("com.mitchellh.ghostty"), "ghostty");
        assert_eq!(display_name("com.mitchellh.ghostty"), "Ghostty");
        assert_eq!(display_name("firefox"), "Firefox");
        assert_eq!(display_name(""), "");
    }

    /// The launch keys are the keys with a launch and no open window of
    /// their family, in key order; a key with an open window, without a
    /// launch, or turned off is not one.
    #[test]
    fn launch_keys_are_the_keys_that_launch_with_these_windows_open() {
        let mut off = binding(&["slack"], Some("slack"));
        off.enabled = false;
        let bindings = BTreeMap::from([
            (
                "w".to_owned(),
                binding(&["com.microsoft.Edge"], Some("com.microsoft.Edge")),
            ),
            ("f".to_owned(), binding(&["firefox"], Some("firefox"))),
            ("c".to_owned(), binding(&["chromium"], None)),
            ("s".to_owned(), off),
            ("g".to_owned(), binding(&["ghostty"], Some("ghostty"))),
        ]);
        assert_eq!(
            launch_keys(&["com.microsoft.Edge"], &bindings),
            ['f', 'g'],
            "w has a window, c no launch, s is off"
        );
        assert_eq!(
            launch_keys(&[], &bindings),
            ['f', 'g', 'w'],
            "with no window open every key with a launch launches"
        );
    }

    /// No key is both on an open window's badge and a launch key: a key
    /// either narrows to its windows or launches.
    #[test]
    fn a_key_focuses_or_launches_never_both() {
        let mut registry = KeyRegistry::default();
        let statics = BTreeMap::from([
            (
                "e".to_owned(),
                binding(&["microsoft-edge"], Some("microsoft-edge")),
            ),
            ("w".to_owned(), binding(&["microsoft-edge"], None)),
            ("f".to_owned(), binding(&["firefox"], Some("firefox"))),
        ]);
        let apps = ["microsoft-edge", "foot"];
        let bindings = registry.bindings(&opened(&apps), &statics, "");
        let shown = badges(&apps, &bindings);
        let launching = launch_keys(&apps, &bindings);
        assert_eq!(launching, ['f']);
        for key in shown.iter().flat_map(|badge| badge.chars()) {
            assert!(!launching.contains(&key), "{key} is on a badge");
        }
    }

    /// An application known by several ids has one badge, every key that
    /// covers any of them, each once; its launch is configured by the first
    /// enabled binding with a launch that covers it.
    #[test]
    fn an_application_of_several_ids_has_one_badge_and_one_launch_binding() {
        let mut off = binding(&["org.mozilla.firefox"], Some("firefox"));
        off.enabled = false;
        let bindings = BTreeMap::from([
            ("b".to_owned(), binding(&["firefox"], None)),
            (
                "f".to_owned(),
                binding(&["firefox", "org.mozilla.firefox"], Some("firefox")),
            ),
            ("a".to_owned(), off),
        ]);
        let ids = ["org.mozilla.firefox", "firefox"];
        assert_eq!(
            badge(&ids, &bindings),
            "bf",
            "each key once, a key off excluded"
        );
        assert_eq!(badge(&["ghostty"], &bindings), UNKEYED);
        assert_eq!(
            launch_binding(&ids, &bindings).and_then(WmKeyBinding::launch_name),
            Some("firefox"),
            "b covers it but launches nothing; a is off"
        );
        assert!(launch_binding(&["ghostty"], &bindings).is_none());
    }

    #[test]
    fn bindings_are_found_by_key_ignoring_case() {
        let bindings = BTreeMap::from([("g".to_owned(), binding(&["ghostty"], Some("ghostty")))]);
        assert_eq!(
            binding_for_key('G', &bindings).and_then(WmKeyBinding::launch_name),
            Some("ghostty")
        );
        assert!(binding_for_key('z', &bindings).is_none());
    }
}
