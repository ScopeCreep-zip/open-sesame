//! The application each `AppRole` resolves to on a Linux desktop: the
//! `[Default Applications]` of the XDG MIME Applications Associations
//! specification's `mimeapps.list` files, then the desktop's own shipped
//! application.
//!
//! The files are layered (`sesame_layout::v1::Layout::mimeapps_lists`, highest
//! precedence first): the first file whose defaults name an eligible
//! application for any of a role's MIME types decides the role, so a user's
//! `~/.config/cosmic-mimeapps.list` overrides `~/.config/mimeapps.list`,
//! which overrides the system lists. Within a file the role's MIME types are
//! taken in order, and within a MIME type its listed entries in order.
//!
//! An application is eligible when the catalog holds its entry launchable
//! on this desktop (`crate::v1::catalog`) and it is not a terminal application:
//! the windows of a `Terminal=true` entry belong to the terminal it runs in.

use crate::v1::catalog::{Catalog, Entry};
use dcbor::TryClone;
use sesame_layout::v1::Layout;
use sesame_types::v1::exact::identifier::Identifier;
use sesame_types::v1::{AppRole, DefaultApp, LaunchApp};
use std::collections::BTreeMap;
use std::path::PathBuf;

/// The MIME types whose default names `role`'s application, primary first:
/// the types COSMIC Settings' Default Applications page reads and writes for
/// the role. Settings and the system monitor have none; only the desktop's
/// shipped application names them.
#[must_use]
pub const fn mime_types(role: AppRole) -> &'static [&'static str] {
    match role {
        AppRole::WebBrowser => &[
            "x-scheme-handler/http",
            "x-scheme-handler/https",
            "text/html",
        ],
        AppRole::Files => &["inode/directory"],
        AppRole::Mail => &["x-scheme-handler/mailto"],
        AppRole::Music => &["audio/mpeg", "application/ogg", "audio/x-flac"],
        AppRole::Video => &["video/mp4"],
        AppRole::Photos => &["image/png"],
        AppRole::Calendar => &["text/calendar"],
        AppRole::Terminal => &[
            "x-scheme-handler/terminal",
            "application/x-terminal-emulator",
        ],
        AppRole::TextEditor => &["text/plain"],
        AppRole::AppStore => &["x-scheme-handler/appstream"],
        AppRole::Settings | AppRole::SystemMonitor => &[],
    }
}

/// The application `desktop` (a lowercased `$XDG_CURRENT_DESKTOP` name)
/// ships for `role`, the role's last resort when no MIME default names an
/// eligible application.
#[must_use]
pub const fn shipped_app(desktop: &str, role: AppRole) -> Option<&'static str> {
    if !desktop.eq_ignore_ascii_case("cosmic") {
        return None;
    }
    match role {
        AppRole::Files => Some("com.system76.CosmicFiles"),
        AppRole::Music | AppRole::Video => Some("com.system76.CosmicPlayer"),
        AppRole::Photos => Some("com.system76.CosmicViewer"),
        AppRole::Terminal => Some("com.system76.CosmicTerm"),
        AppRole::TextEditor => Some("com.system76.CosmicEdit"),
        AppRole::AppStore => Some("com.system76.CosmicStore"),
        AppRole::Settings => Some("com.system76.CosmicSettings"),
        AppRole::SystemMonitor => Some("com.system76.CosmicMonitor"),
        AppRole::WebBrowser | AppRole::Mail | AppRole::Calendar => None,
    }
}

/// The `[Default Applications]` of one `mimeapps.list`: for each MIME type,
/// the desktop-file IDs (without `.desktop`) in their listed order.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DefaultApplications(BTreeMap<String, Vec<String>>);

impl DefaultApplications {
    /// The defaults of a `mimeapps.list`'s `text`, parsed as a desktop entry
    /// key file (`freedesktop_desktop_entry::parse_line`). Lines of other
    /// groups, lines that are not key-value pairs, and listed values without
    /// the `.desktop` suffix the specification requires are not defaults.
    #[must_use]
    pub fn parse(text: &str) -> Self {
        let mut defaults: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut in_defaults = false;
        for line in text.lines() {
            match freedesktop_desktop_entry::parse_line(line) {
                Ok(freedesktop_desktop_entry::Line::Group(group)) => {
                    in_defaults = group == "Default Applications";
                }
                Ok(freedesktop_desktop_entry::Line::Entry(mime, ids)) if in_defaults => {
                    let ids = ids
                        .split(';')
                        .map(str::trim)
                        .filter_map(|id| id.strip_suffix(".desktop"))
                        .filter(|id| !id.is_empty())
                        .map(str::to_owned);
                    defaults
                        .entry(mime.trim().to_owned())
                        .or_default()
                        .extend(ids);
                }
                Ok(_) | Err(_) => {}
            }
        }
        Self(defaults)
    }

    /// The desktop-file IDs listed for MIME type `mime`, in order.
    pub(crate) fn listed(&self, mime: &str) -> &[String] {
        self.0.get(mime).map_or(&[], Vec::as_slice)
    }
}

/// The text of every file of `paths` that exists, in their order, each read
/// as `parse` reads it. A file that exists but cannot be read is skipped
/// and logged, and the layers below it decide: an unreadable higher list
/// is treated as an absent one. `mimeapps.list` and `xdg-terminals.list`
/// files are read through it.
#[must_use]
pub fn read_present<T>(paths: &[PathBuf], parse: impl Fn(&str) -> T) -> Vec<T> {
    paths
        .iter()
        .filter_map(|path| match std::fs::read_to_string(path) {
            Ok(text) => Some(parse(&text)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => {
                tracing::warn!(errno = e.raw_os_error(), "list unreadable, skipped");
                None
            }
        })
        .collect()
}

/// The defaults of every file of `paths` that exists ([`read_present`]).
#[must_use]
fn read_lists(paths: &[PathBuf]) -> Vec<DefaultApplications> {
    read_present(paths, DefaultApplications::parse)
}

/// The entry `role` resolves to: the first eligible entry the `lists`
/// (highest precedence first) name for the role's MIME types, else the
/// eligible application the first of `desktops` that ships one ships.
/// `entry` is the catalog's entry of a desktop-file ID.
pub fn resolve_entry<'a>(
    role: AppRole,
    lists: &[DefaultApplications],
    desktops: &[String],
    entry: impl Fn(&str) -> Option<&'a Entry>,
) -> Option<&'a Entry> {
    let eligible = |id: &str| -> Option<&'a Entry> {
        entry(id).filter(|entry| entry.unavailable.is_none() && !entry.desktop.terminal())
    };
    lists
        .iter()
        .flat_map(|list| {
            mime_types(role)
                .iter()
                .flat_map(move |mime| list.listed(mime))
        })
        .find_map(|id| eligible(id.as_str()))
        .or_else(|| {
            desktops
                .iter()
                .filter_map(|desktop| shipped_app(desktop, role))
                .find_map(eligible)
        })
}

/// Every role that resolves (see [`resolve_entry`]), in role order: the
/// entry and the app ids its windows report.
///
/// # Errors
/// Refuses the complete reply if any resolved role cannot be retained.
pub fn resolve_all<'a>(
    lists: &[DefaultApplications],
    desktops: &[String],
    entry: impl Fn(&str) -> Option<&'a Entry>,
) -> Result<Vec<DefaultApp>, std::collections::TryReserveError> {
    let mut roles = Vec::new();
    roles.try_reserve_exact(AppRole::ALL.len())?;
    for role in AppRole::ALL {
        if let Some(resolved) = resolve_entry(role, lists, desktops, &entry) {
            roles.push(DefaultApp {
                role,
                entry_id: resolved.id.try_clone()?,
                window_app_ids: resolved.window_app_ids()?,
            });
        }
    }
    Ok(roles)
}

/// The entry `role` resolves to on `layout`'s desktop, from its
/// `mimeapps.list` files as they are now ([`resolve_entry`]).
#[must_use]
pub fn role_entry<'a>(role: AppRole, layout: &Layout, catalog: &'a Catalog) -> Option<&'a Entry> {
    let lists = read_lists(&layout.mimeapps_lists());
    resolve_entry(role, &lists, &layout.current_desktops(), |id| {
        catalog.get(id)
    })
}

/// The application every role resolves to on `layout`'s desktop, from its
/// `mimeapps.list` files as they are now ([`resolve_all`]).
///
/// # Errors
/// Propagates storage refusal from [`resolve_all`].
pub fn role_apps(
    layout: &Layout,
    catalog: &Catalog,
) -> Result<Vec<DefaultApp>, std::collections::TryReserveError> {
    let lists = read_lists(&layout.mimeapps_lists());
    resolve_all(&lists, &layout.current_desktops(), |id| catalog.get(id))
}

/// The application each of `names` resolves to in `catalog`
/// (`Catalog::resolve`, the resolution a launch of the name makes), each
/// name once, in the order given. A name that resolves to no entry, or to
/// several, is absent: launching it is denied with the reason.
///
/// # Errors
/// Refuses the entire answer when a row or its identifiers cannot be retained.
pub fn resolve_launches(
    names: &[Identifier],
    catalog: &Catalog,
) -> Result<Vec<LaunchApp>, std::collections::TryReserveError> {
    let mut launches: Vec<LaunchApp> = Vec::new();
    for name in names {
        if launches.iter().any(|known| &known.name == name) {
            continue;
        }
        if let Some(entry) = catalog.unique(name.as_str()) {
            launches.try_reserve(1)?;
            launches.push(LaunchApp {
                name: name.try_clone()?,
                entry_id: entry.id.try_clone()?,
                window_app_ids: entry.window_app_ids()?,
            });
        }
    }
    Ok(launches)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v1::catalog::tests::{app, catalog_of, ids};

    /// A launch name's application is the entry a launch of it starts,
    /// with the app ids its windows report; unresolvable names are left
    /// out.
    #[test]
    fn launch_names_resolve_to_their_entries_and_window_ids() {
        let (_dir, catalog) = catalog_of(&[
            (
                "chromium_chromium.desktop",
                &app(
                    "Chromium",
                    "/snap/bin/chromium %U",
                    "StartupWMClass=chromium\nX-SnapAppName=chromium\n",
                ),
            ),
            ("org.gnome.Terminal.desktop", &app("T", "t", "")),
            ("org.kde.terminal.desktop", &app("T", "t", "")),
        ]);
        let names = ids(["chromium", "absent", "terminal", "chromium"]);
        let launches = resolve_launches(&names, &catalog).unwrap();
        assert_ne!(
            launches[0].name.as_str().as_ptr(),
            names[0].as_str().as_ptr()
        );
        drop(names);
        drop(catalog);
        let [name, entry_id] = ids(["chromium", "chromium_chromium"]);
        assert_eq!(
            launches,
            [LaunchApp {
                name,
                entry_id,
                window_app_ids: ids(["chromium_chromium", "chromium"]).into(),
            }],
            "once; the absent and the ambiguous name are left out"
        );
    }

    /// The catalog of entries `(id, StartupWMClass, Terminal)`.
    fn installed(entries: &[(&str, Option<&str>, bool)]) -> (tempfile::TempDir, Catalog) {
        let files: Vec<(String, String)> = entries
            .iter()
            .map(|&(id, class, terminal)| {
                let mut extra = format!("Terminal={terminal}\n");
                if let Some(class) = class {
                    extra += "StartupWMClass=";
                    extra += class;
                    extra += "\n";
                }
                (format!("{id}.desktop"), app(id, id, &extra))
            })
            .collect();
        let files: Vec<(&str, &str)> = files
            .iter()
            .map(|(name, text)| (name.as_str(), text.as_str()))
            .collect();
        catalog_of(&files)
    }

    fn lookup<'a>(catalog: &'a Catalog) -> impl Fn(&str) -> Option<&'a Entry> + 'a {
        move |id| catalog.get(id)
    }

    /// `role`'s resolution as [`resolve_all`] reports it.
    fn resolve<'a>(
        role: AppRole,
        lists: &[DefaultApplications],
        desktops: &[String],
        entry: impl Fn(&str) -> Option<&'a Entry>,
    ) -> Option<DefaultApp> {
        resolve_all(lists, desktops, entry)
            .unwrap()
            .into_iter()
            .find(|app| app.role == role)
    }

    #[test]
    fn defaults_parse_from_their_group_only() {
        let list = DefaultApplications::parse(
            "# comment\n\
             [Added Associations]\n\
             text/html=other.desktop\n\
             [Default Applications]\n\
             text/html = a.desktop; b.desktop;\n\
             x-scheme-handler/http=no-suffix;c.desktop\n\
             not a pair\n",
        );
        assert_eq!(list.listed("text/html"), ["a", "b"]);
        assert_eq!(list.listed("x-scheme-handler/http"), ["c"]);
        assert_eq!(list.listed("image/png"), &Vec::<String>::new());
    }

    /// The user's desktop-specific list overrides their generic one, which
    /// overrides the system's: the mithril layering of the terminal role.
    #[test]
    fn the_highest_list_naming_the_role_decides_it() {
        let lists = [
            DefaultApplications::parse(
                "[Default Applications]\nx-scheme-handler/terminal=com.mitchellh.ghostty.desktop\n",
            ),
            DefaultApplications::parse(
                "[Default Applications]\nx-scheme-handler/terminal=com.system76.CosmicTerm.desktop\n",
            ),
        ];
        let (_dir, entries) = installed(&[
            (
                "com.mitchellh.ghostty",
                Some("com.mitchellh.ghostty"),
                false,
            ),
            ("com.system76.CosmicTerm", None, false),
        ]);
        let app = resolve(AppRole::Terminal, &lists, &[], lookup(&entries)).unwrap();
        assert_eq!(app.entry_id.as_str(), "com.mitchellh.ghostty");
        assert_eq!(
            app.window_app_ids,
            ids(["com.mitchellh.ghostty"]),
            "one id when the class is the id"
        );
    }

    /// A secondary MIME type in a higher list beats the primary type in a
    /// lower one: the higher layer decides the role.
    #[test]
    fn a_higher_list_wins_over_a_lower_lists_primary_type() {
        let lists = [
            DefaultApplications::parse("[Default Applications]\ntext/html=edge.desktop\n"),
            DefaultApplications::parse(
                "[Default Applications]\nx-scheme-handler/http=firefox.desktop\n",
            ),
        ];
        let (_dir, entries) = installed(&[
            ("edge", Some("microsoft-edge"), false),
            ("firefox", Some("firefox"), false),
        ]);
        let app = resolve(AppRole::WebBrowser, &lists, &[], lookup(&entries)).unwrap();
        assert_eq!(app.entry_id.as_str(), "edge");
        assert_eq!(app.window_app_ids, ids(["edge", "microsoft-edge"]));
    }

    /// An uninstalled or terminal entry is passed over for the next one:
    /// the editor default `nvim` (Terminal=true) yields to the system list.
    #[test]
    fn uninstalled_and_terminal_entries_are_not_role_targets() {
        let lists = [
            DefaultApplications::parse(
                "[Default Applications]\ntext/plain=missing.desktop;nvim.desktop\n",
            ),
            DefaultApplications::parse(
                "[Default Applications]\ntext/plain=com.system76.CosmicEdit.desktop\n",
            ),
        ];
        let (_dir, entries) = installed(&[
            ("nvim", None, true),
            ("com.system76.CosmicEdit", None, false),
        ]);
        let app = resolve(AppRole::TextEditor, &lists, &[], lookup(&entries)).unwrap();
        assert_eq!(app.entry_id.as_str(), "com.system76.CosmicEdit");
    }

    #[test]
    fn the_shipped_app_is_the_last_resort() {
        let (_dir, entries) = installed(&[("com.system76.CosmicSettings", None, false)]);
        let cosmic = ["cosmic".to_owned()];
        assert_eq!(
            resolve(AppRole::Settings, &[], &cosmic, lookup(&entries))
                .unwrap()
                .entry_id
                .as_str(),
            "com.system76.CosmicSettings"
        );
        assert!(
            resolve(
                AppRole::Settings,
                &[],
                &["gnome".to_owned()],
                lookup(&entries)
            )
            .is_none(),
            "another desktop ships no COSMIC application"
        );
        assert!(
            resolve(AppRole::Terminal, &[], &cosmic, lookup(&entries)).is_none(),
            "a shipped application that is not installed resolves nothing"
        );
    }

    #[test]
    fn every_resolving_role_is_listed_in_role_order() {
        let lists = [DefaultApplications::parse(
            "[Default Applications]\nx-scheme-handler/mailto=thunderbird.desktop\n\
             inode/directory=com.system76.CosmicFiles.desktop\n",
        )];
        let (_dir, entries) = installed(&[
            ("thunderbird", Some("thunderbird-esr"), false),
            ("com.system76.CosmicFiles", None, false),
        ]);
        let roles: Vec<AppRole> = resolve_all(&lists, &[], lookup(&entries))
            .unwrap()
            .into_iter()
            .map(|app| app.role)
            .collect();
        assert_eq!(roles, [AppRole::Files, AppRole::Mail]);
    }

    #[test]
    fn a_missing_list_is_absent() {
        let dir = tempfile::tempdir().unwrap();
        let present = dir.path().join("mimeapps.list");
        std::fs::write(&present, "[Default Applications]\ntext/plain=a.desktop\n").unwrap();
        let lists = read_lists(&[dir.path().join("absent.list"), present]);
        assert_eq!(lists.len(), 1);
        assert_eq!(lists[0].listed("text/plain"), ["a"]);
    }
}
