//! The application each `AppRole` resolves to on a Linux desktop: the
//! `[Default Applications]` of the XDG MIME Applications Associations
//! specification's `mimeapps.list` files, then the desktop's own shipped
//! application.
//!
//! The files are layered (`core_layout::Layout::mimeapps_lists`, highest
//! precedence first): the first file whose defaults name an eligible
//! application for any of a role's MIME types decides the role, so a user's
//! `~/.config/cosmic-mimeapps.list` overrides `~/.config/mimeapps.list`,
//! which overrides the system lists. Within a file the role's MIME types are
//! taken in order, and within a MIME type its listed entries in order.
//!
//! An application is eligible when its desktop entry is installed (not
//! `Hidden`, with an `Exec`) and is not a terminal application: the windows
//! of a `Terminal=true` entry belong to the terminal it runs in.

use core_types::{AppRole, DefaultApp};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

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

/// What resolution needs of an installed desktop entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Handler {
    /// The entry's `StartupWMClass`, the class its windows carry when it
    /// differs from the desktop-file ID.
    pub startup_wm_class: Option<String>,
    /// `Terminal=true`: the entry runs inside a terminal.
    pub terminal: bool,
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

    /// The defaults of the file at `path`; `None` when it does not exist.
    ///
    /// # Errors
    ///
    /// When the file exists but cannot be read.
    pub fn read(path: &Path) -> std::io::Result<Option<Self>> {
        match std::fs::read_to_string(path) {
            Ok(text) => Ok(Some(Self::parse(&text))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// The desktop-file IDs listed for `mime`, in order.
    fn for_mime(&self, mime: &str) -> &[String] {
        self.0.get(mime).map_or(&[], Vec::as_slice)
    }
}

/// The defaults of every file of `paths` that exists, in their order. A
/// file that exists but cannot be read is skipped and logged: the layers
/// below it still resolve.
#[must_use]
pub fn read_lists(paths: &[PathBuf]) -> Vec<DefaultApplications> {
    paths
        .iter()
        .filter_map(|path| match DefaultApplications::read(path) {
            Ok(list) => list,
            Err(e) => {
                tracing::warn!(path = %path.display(), error = %e, "mimeapps.list unreadable, skipped");
                None
            }
        })
        .collect()
}

/// The application `role` resolves to: the first eligible entry the
/// `lists` (highest precedence first) name for the role's MIME types, else
/// the eligible application the first of `desktops` that ships one ships.
/// `handler` is the installed entry of a desktop-file ID.
pub fn resolve(
    role: AppRole,
    lists: &[DefaultApplications],
    desktops: &[String],
    handler: impl Fn(&str) -> Option<Handler>,
) -> Option<DefaultApp> {
    let eligible = |id: &str| -> Option<DefaultApp> {
        handler(id)
            .filter(|handler| !handler.terminal)
            .map(|handler| default_app(role, id, handler.startup_wm_class))
    };
    lists
        .iter()
        .flat_map(|list| {
            mime_types(role)
                .iter()
                .flat_map(move |mime| list.for_mime(mime))
        })
        .find_map(|id| eligible(id.as_str()))
        .or_else(|| {
            desktops
                .iter()
                .filter_map(|desktop| shipped_app(desktop, role))
                .find_map(eligible)
        })
}

/// Every role that resolves (see [`resolve`]), in role order.
pub fn resolve_all(
    lists: &[DefaultApplications],
    desktops: &[String],
    handler: impl Fn(&str) -> Option<Handler>,
) -> Vec<DefaultApp> {
    AppRole::ALL
        .into_iter()
        .filter_map(|role| resolve(role, lists, desktops, &handler))
        .collect()
}

/// `role`'s application `id`: its windows carry the ID and, when it names a
/// different one, its window class.
fn default_app(role: AppRole, id: &str, startup_wm_class: Option<String>) -> DefaultApp {
    let mut window_app_ids = vec![id.to_owned()];
    window_app_ids.extend(startup_wm_class.filter(|class| !class.eq_ignore_ascii_case(id)));
    DefaultApp {
        role,
        entry_id: id.to_owned(),
        window_app_ids,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn installed(entries: &[(&str, Option<&str>, bool)]) -> HashMap<String, Handler> {
        entries
            .iter()
            .map(|&(id, class, terminal)| {
                (
                    id.to_owned(),
                    Handler {
                        startup_wm_class: class.map(str::to_owned),
                        terminal,
                    },
                )
            })
            .collect()
    }

    fn lookup(entries: &HashMap<String, Handler>) -> impl Fn(&str) -> Option<Handler> + '_ {
        |id| entries.get(id).cloned()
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
        assert_eq!(list.for_mime("text/html"), ["a", "b"]);
        assert_eq!(list.for_mime("x-scheme-handler/http"), ["c"]);
        assert!(list.for_mime("image/png").is_empty());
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
        let entries = installed(&[
            (
                "com.mitchellh.ghostty",
                Some("com.mitchellh.ghostty"),
                false,
            ),
            ("com.system76.CosmicTerm", None, false),
        ]);
        let app = resolve(AppRole::Terminal, &lists, &[], lookup(&entries)).unwrap();
        assert_eq!(app.entry_id, "com.mitchellh.ghostty");
        assert_eq!(
            app.window_app_ids,
            ["com.mitchellh.ghostty"],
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
        let entries = installed(&[
            ("edge", Some("microsoft-edge"), false),
            ("firefox", Some("firefox"), false),
        ]);
        let app = resolve(AppRole::WebBrowser, &lists, &[], lookup(&entries)).unwrap();
        assert_eq!(app.entry_id, "edge");
        assert_eq!(app.window_app_ids, ["edge", "microsoft-edge"]);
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
        let entries = installed(&[
            ("nvim", None, true),
            ("com.system76.CosmicEdit", None, false),
        ]);
        let app = resolve(AppRole::TextEditor, &lists, &[], lookup(&entries)).unwrap();
        assert_eq!(app.entry_id, "com.system76.CosmicEdit");
    }

    #[test]
    fn the_shipped_app_is_the_last_resort() {
        let entries = installed(&[("com.system76.CosmicSettings", None, false)]);
        let cosmic = ["cosmic".to_owned()];
        assert_eq!(
            resolve(AppRole::Settings, &[], &cosmic, lookup(&entries))
                .unwrap()
                .entry_id,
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
        let entries = installed(&[
            ("thunderbird", Some("thunderbird-esr"), false),
            ("com.system76.CosmicFiles", None, false),
        ]);
        let roles: Vec<AppRole> = resolve_all(&lists, &[], lookup(&entries))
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
        assert_eq!(lists[0].for_mime("text/plain"), ["a"]);
    }
}
