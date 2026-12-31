//! The terminal a `Terminal=true` entry runs in, the first of:
//!
//! 1. The terminal role's application (`crate::v1::default_apps`): on COSMIC
//!    the terminal COSMIC Settings' Default Applications chose (it writes
//!    the choice to `mimeapps.list`), else COSMIC Terminal.
//! 2. The Default Terminal Execution specification's choice
//!    (`xdg-terminal-exec(1)`): the first entry the `xdg-terminals.list`
//!    files name that is a terminal (`Categories=TerminalEmulator`), else
//!    the first terminal entry they do not exclude (`-<id>`).
//! 3. Debian's `x-terminal-emulator` alternative, then the first installed
//!    of the terminals `GLib` 2.91 knows (`prepend_terminal_to_vector` of
//!    `gio/gdesktopappinfo.c`).
//!
//! The command runs after the terminal's command line and its execution
//! argument: the entry's `X-TerminalArgExec`, else the argument `GLib`
//! knows for it, else `-e`.
//!
//! A terminal decides where it runs the command: a single-instance
//! terminal hands it to its running instance (`--gtk-single-instance=true`
//! of ghostty 1.3 sends the arguments and no environment),
//! which runs it in that instance's environment. So the command a
//! terminal is given is the launch's helper (`crate::v1::spawn`), which
//! applies the launch's environment in the process that becomes the
//! application, wherever the terminal runs it. A terminal is not asked to
//! run the command over D-Bus (`org.freedesktop.Terminal1`): the launcher
//! supports one way of starting a process.

use crate::v1::catalog::{Catalog, Entry};
use crate::v1::exec;
use sesame_types::v1::LaunchDenial;
use std::ffi::OsStr;

/// The terminals `GLib` knows and the argument each runs a command after
/// (`None`: the command follows the program).
const KNOWN: &[(&str, Option<&str>)] = &[
    ("kgx", Some("-e")),
    ("gnome-terminal", Some("--")),
    ("mate-terminal", Some("-x")),
    ("xfce4-terminal", Some("-x")),
    ("tilix", Some("-e")),
    ("konsole", Some("-e")),
    ("nxterm", Some("-e")),
    ("color-xterm", Some("-e")),
    ("rxvt", Some("-e")),
    ("dtterm", Some("-e")),
    ("xterm", Some("-e")),
];

/// What the choice reads.
pub struct Choice<'a> {
    pub catalog: &'a Catalog,
    /// The terminal role's application (`default_apps::role_entry`).
    pub role: Option<&'a Entry>,
    /// The `xdg-terminals.list` files' contents, highest precedence first.
    pub xdg_terminals: &'a [String],
    /// The executable search path the installed terminals are found in.
    pub search_path: Option<&'a OsStr>,
}

/// The command line a command runs after: the chosen terminal's program,
/// its arguments and its execution argument (see the module
/// documentation).
///
/// # Errors
///
/// [`LaunchDenial::TerminalUnavailable`] when no terminal is installed;
/// the chosen terminal entry's own command-line denials
/// ([`exec::invocations`]).
pub fn prefix(choice: &Choice<'_>) -> Result<Vec<String>, LaunchDenial> {
    if let Some(entry) = choice
        .role
        .filter(|entry| entry.unavailable.is_none() && entry.desktop.exec().is_some())
        .or_else(|| xdg_terminal(choice))
    {
        return wrap(entry, choice.catalog.locales());
    }
    for (program, arg) in
        std::iter::once(("x-terminal-emulator", Some("-e"))).chain(KNOWN.iter().copied())
    {
        if exec::find_program(program, choice.search_path, None).is_ok() {
            let mut prefix = vec![program.to_owned()];
            prefix.extend(arg.map(str::to_owned));
            return Ok(prefix);
        }
    }
    Err(LaunchDenial::TerminalUnavailable)
}

/// The prefix running a command in terminal `entry`: its command line and
/// its execution argument. A denial of the terminal's own command line
/// names the terminal.
fn wrap(entry: &Entry, locales: &[String]) -> Result<Vec<String>, LaunchDenial> {
    let mut prefix = exec::invocations(&entry.desktop, None, &[], &[], locales)
        .map_err(|mut denial| {
            if let LaunchDenial::ExecInvalid { terminal, .. } = &mut denial {
                *terminal = Some(entry.id.clone());
            }
            denial
        })?
        .into_iter()
        .next()
        .map(|invocation| invocation.argv)
        .ok_or(LaunchDenial::TerminalUnavailable)?;
    prefix.extend(exec_arg(entry));
    Ok(prefix)
}

/// The argument `terminal` takes a command after: its
/// `X-TerminalArgExec`, else the one [`KNOWN`] for the program it runs
/// (`Entry::program`), else `-e`.
fn exec_arg(terminal: &Entry) -> Option<String> {
    if let Some(arg) = terminal
        .desktop
        .desktop_entry("X-TerminalArgExec")
        .map(str::trim)
        .filter(|arg| !arg.is_empty())
    {
        return Some(arg.to_owned());
    }
    let program = terminal.program();
    match KNOWN.iter().find(|(known, _)| Some(*known) == program) {
        Some((_, arg)) => arg.map(str::to_owned),
        None => Some("-e".to_owned()),
    }
}

/// Whether `entry` is a terminal emulator a command can run after: it
/// has a command line (`Exec`) and `Categories=TerminalEmulator`.
fn is_terminal(entry: &Entry) -> bool {
    entry.unavailable.is_none()
        && entry.desktop.exec().is_some()
        && entry
            .desktop
            .categories()
            .unwrap_or_default()
            .into_iter()
            .any(|category| category.trim() == "TerminalEmulator")
}

/// The terminal the `xdg-terminals.list` files choose (see the module
/// documentation): the first listed entry, else the first terminal entry
/// not excluded. Directives (`/...`) and actions (`:<action>`) are not
/// distinguished: the entry runs with its own command line.
fn xdg_terminal<'a>(choice: &Choice<'a>) -> Option<&'a Entry> {
    let mut excluded: Vec<&str> = Vec::new();
    let mut kept: Vec<&str> = Vec::new();
    let mut listed: Vec<&str> = Vec::new();
    for line in choice.xdg_terminals.iter().flat_map(|text| text.lines()) {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with('/') {
            continue;
        }
        let id_of = |item: &'a str| {
            item.split(':')
                .next()
                .and_then(|id| id.strip_suffix(".desktop"))
                .filter(|id| !id.is_empty())
        };
        if let Some(rest) = line.strip_prefix('-') {
            if let Some(id) = id_of(rest).filter(|id| !kept.contains(id)) {
                excluded.push(id);
            }
        } else if let Some(rest) = line.strip_prefix('+') {
            if let Some(id) = id_of(rest).filter(|id| !excluded.contains(id)) {
                kept.push(id);
            }
        } else if let Some(id) = id_of(line) {
            listed.push(id);
        }
    }
    listed
        .iter()
        .filter_map(|id| choice.catalog.get(id))
        .find(|entry| is_terminal(entry))
        .or_else(|| {
            choice
                .catalog
                .entries()
                .filter(|entry| !excluded.contains(&entry.id()))
                .find(|entry| is_terminal(entry))
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v1::catalog::tests::{app, catalog_of};
    use crate::v1::exec::tests::bin;

    fn prefix_in(
        catalog: &Catalog,
        role: Option<&str>,
        xdg_terminals: &[String],
        tools: &tempfile::TempDir,
    ) -> Result<Vec<String>, LaunchDenial> {
        prefix(&Choice {
            catalog,
            role: role.and_then(|id| catalog.get(id)),
            xdg_terminals,
            search_path: Some(tools.path().as_os_str()),
        })
    }

    const TERMINAL: &str = "Categories=System;TerminalEmulator;\n";

    #[test]
    fn the_role_runs_the_command_after_its_declared_or_known_argument() {
        let tools = bin(&[], &[]);
        let (_dir, catalog) = catalog_of(&[
            (
                "com.system76.CosmicTerm.desktop",
                &app("Terminal", "cosmic-term", TERMINAL),
            ),
            (
                "com.mitchellh.ghostty.desktop",
                &app(
                    "Ghostty",
                    "ghostty --gtk-single-instance=true",
                    "X-TerminalArgExec=-e\nDBusActivatable=true\n",
                ),
            ),
            (
                "org.gnome.Terminal.desktop",
                &app("Terminal", "gnome-terminal", ""),
            ),
        ]);
        let wrapped = |role| prefix_in(&catalog, Some(role), &[], &tools).unwrap();
        assert_eq!(wrapped("com.system76.CosmicTerm"), ["cosmic-term", "-e"]);
        assert_eq!(
            wrapped("com.mitchellh.ghostty"),
            ["ghostty", "--gtk-single-instance=true", "-e"]
        );
        assert_eq!(wrapped("org.gnome.Terminal"), ["gnome-terminal", "--"]);
    }

    #[test]
    fn the_xdg_terminals_list_chooses_and_excludes() {
        let tools = bin(&[], &[]);
        let (_dir, catalog) = catalog_of(&[
            (
                "alacritty.desktop",
                &app("Alacritty", "alacritty", TERMINAL),
            ),
            (
                "foot.desktop",
                &app("Foot", "foot", &format!("{TERMINAL}X-TerminalArgExec=--\n")),
            ),
        ]);
        let wrapped = |lists: &[String]| prefix_in(&catalog, None, lists, &tools).unwrap();
        assert_eq!(wrapped(&["# mine\nfoot.desktop\n".into()]), ["foot", "--"]);
        assert_eq!(
            wrapped(&[]),
            ["alacritty", "-e"],
            "the first terminal entry"
        );
        assert_eq!(
            wrapped(&["-alacritty.desktop\n".into()]),
            ["foot", "--"],
            "an excluded entry is passed over"
        );
    }

    /// A terminal entry without a command line (D-Bus activation only) is
    /// passed over; a terminal whose command line is invalid is a denial
    /// naming the terminal, not the application.
    #[test]
    fn terminals_without_a_usable_command_line_are_passed_over_or_named() {
        let tools = bin(&[], &[]);
        let (_dir, catalog) = catalog_of(&[
            (
                "a.bus.desktop",
                &format!(
                    "[Desktop Entry]\nType=Application\nName=Bus\nDBusActivatable=true\n{TERMINAL}"
                ),
            ),
            ("foot.desktop", &app("Foot", "foot", TERMINAL)),
            (
                "z.broken.desktop",
                &app("Broken", "\"unterminated", TERMINAL),
            ),
        ]);
        assert_eq!(
            prefix_in(&catalog, Some("a.bus"), &[], &tools).unwrap(),
            ["foot", "-e"],
            "neither the role nor the first terminal entry"
        );
        let broken = prefix_in(&catalog, Some("z.broken"), &[], &tools);
        assert_eq!(
            broken.unwrap_err(),
            LaunchDenial::ExecInvalid {
                reason: sesame_types::v1::ExecError::UnmatchedQuote,
                terminal: Some(catalog.get("z.broken").unwrap().id.clone()),
            }
        );
    }

    #[test]
    fn installed_programs_are_the_last_terminals_and_none_is_a_denial() {
        let (_dir, catalog) = catalog_of(&[]);
        let debian = bin(&["x-terminal-emulator", "xterm"], &[]);
        assert_eq!(
            prefix_in(&catalog, None, &[], &debian).unwrap(),
            ["x-terminal-emulator", "-e"]
        );
        let gnome = bin(&["gnome-terminal", "xterm"], &[]);
        assert_eq!(
            prefix_in(&catalog, None, &[], &gnome).unwrap(),
            ["gnome-terminal", "--"]
        );
        let none = bin(&[], &[]);
        assert_eq!(
            prefix_in(&catalog, None, &[], &none).unwrap_err(),
            LaunchDenial::TerminalUnavailable
        );
    }
}
