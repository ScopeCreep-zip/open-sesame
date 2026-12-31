//! An entry's command lines: its `Exec` (or its desktop action's) split by
//! the Desktop Entry Specification's quoting rules and its field codes
//! expanded.
//!
//! Splitting: outside double quotes, whitespace separates arguments and a
//! backslash takes the next character literally; inside double quotes a
//! backslash escapes `"`, `` ` ``, `$` and `\` and is literal before any
//! other character. Field codes are recognized outside quotes, also
//! inside a larger argument (`--file=%f`). Inside quotes a `%` is literal:
//! the specification leaves a field code in a quoted argument undefined
//! (`expand_macro` of `GLib` 2.91's `gio/gdesktopappinfo.c` expands it
//! there). The codes:
//!
//! - `%f` `%u`: the invocation's file or URL; an entry taking one at a
//!   time runs once per file or URL given. `%f` passes a `file:` URL as
//!   its local path.
//! - `%F` `%U`: every file or URL, one argument each.
//! - `%i`: `--icon <Icon>` as a whole argument, the icon name inside one;
//!   nothing without `Icon`.
//! - `%c`: the localized `Name`. `%k`: the entry's file. `%%`: `%`.
//! - The deprecated `%d %D %n %N %v %m`, and unknown codes, expand to
//!   nothing.
//!
//! Given files or URLs and an `Exec` with no file code, the entry takes
//! one file at a time after its arguments (an implicit `%f`, as
//! `expand_application_parameters` of `GLib` appends one).
//!
//! The program, the first argument, stays as written. It is resolved by
//! the process that executes it, in the environment it runs in
//! (`crate::v1::spawn::run_helper`, with [`find_program`]); `GLib` resolves it
//! in the child's `PATH` likewise. Arguments are UTF-8 without NUL; what
//! is not is refused, never passed on altered.

use freedesktop_desktop_entry::DesktopEntry;
use sesame_types::v1::exact::identifier::{Identifier, Text};
use sesame_types::v1::{ExecError, HelperReport, LaunchDenial};
use std::ffi::OsStr;
use std::path::{Path, PathBuf};

/// One process a launch starts: its program as written (a name or a path)
/// and arguments, and the files or URLs it was given.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invocation {
    pub argv: Vec<String>,
    pub uris: Vec<Text>,
}

/// Whether `entry` declares desktop action `action` (`Actions=`): the
/// test of an action's existence, whatever then carries it out.
#[must_use]
pub fn declares_action(entry: &DesktopEntry, action: &str) -> bool {
    entry
        .actions()
        .unwrap_or_default()
        .into_iter()
        .any(|id| id.trim() == action)
}

/// The program `exec` (an `Exec` value) runs: its first argument as
/// written, by the splitting rules of the module documentation. `None`
/// for a value that does not split, has no argument, or whose first
/// argument holds a field code.
#[must_use]
pub fn program(exec: &str) -> Option<String> {
    let first = split(exec).ok()?.into_iter().next()?;
    first
        .into_iter()
        .map(|piece| match piece {
            Piece::Literal(text) => Some(text),
            Piece::Code(_) => None,
        })
        .collect()
}

/// The invocations of `entry`'s `Exec`, or desktop action `action`'s,
/// given `uris` (see the module documentation), each followed by
/// `launch_args`; `%c` is localized in `locales`.
///
/// # Errors
///
/// - [`LaunchDenial::ActionNotFound`]: `action` is not declared
///   ([`declares_action`]) or has no `Exec`.
/// - [`LaunchDenial::ExecInvalid`]: no `Exec`, an unmatched quote, an
///   empty command, a first argument assigning a variable, an argument
///   holding NUL, or an entry file whose path is not UTF-8.
/// - [`LaunchDenial::UriInvalid`]: a `file:` URI of `uris` that names no
///   local path, where the command line takes local paths (`%f`, `%F`).
pub fn invocations(
    entry: &DesktopEntry,
    action: Option<&Identifier>,
    uris: &[Text],
    launch_args: &[Text],
    locales: &[String],
) -> Result<Vec<Invocation>, LaunchDenial> {
    let exec = match action {
        Some(action) => entry
            .action_exec(action.as_str())
            .filter(|_| declares_action(entry, action.as_str()))
            .ok_or_else(|| LaunchDenial::ActionNotFound {
                action: action.clone(),
            })?,
        None => entry.exec().ok_or_else(|| invalid(ExecError::Missing))?,
    };
    let mut words = split(exec)?;
    let has_code = |codes: &[char]| {
        words
            .iter()
            .flatten()
            .any(|piece| matches!(piece, Piece::Code(c) if codes.contains(c)))
    };
    let takes_list = has_code(&['F', 'U']);
    let takes_one = has_code(&['f', 'u']);
    if !uris.is_empty() && !takes_list && !takes_one {
        words.push(vec![Piece::Code('f')]);
    }
    let batches: Vec<Vec<Text>> = if uris.is_empty() || takes_list {
        vec![uris.to_vec()]
    } else {
        uris.iter().map(|uri| vec![uri.clone()]).collect()
    };
    let values = Values {
        icon: entry.icon().filter(|icon| !icon.is_empty()),
        name: entry
            .name(locales)
            .map_or_else(|| entry.id().to_owned(), std::borrow::Cow::into_owned),
        file: entry
            .path
            .to_str()
            .ok_or_else(|| invalid(ExecError::PathEncoding))?,
    };
    batches
        .into_iter()
        .map(|batch| {
            let mut argv = expand(&words, &batch, &values)?;
            let Some(program) = argv.first() else {
                return Err(invalid(ExecError::Empty));
            };
            if program.contains('=') {
                return Err(invalid(ExecError::Assignment));
            }
            argv.extend(launch_args.iter().map(|arg| arg.as_str().to_owned()));
            if argv.iter().any(|arg| arg.contains('\0')) {
                return Err(invalid(ExecError::Nul));
            }
            Ok(Invocation { argv, uris: batch })
        })
        .collect()
}

/// The executable `program` names: as a path when it holds a `/` (a
/// relative one against `working_dir`), else the first file of that name
/// in a directory of `search_path` this process may execute.
///
/// # Errors
///
/// [`HelperReport::ProgramNotFound`] when no such file exists;
/// [`HelperReport::ProgramNotExecutable`] when the file it names, or the
/// only one the search path holds, is one this process may not execute.
pub fn find_program(
    program: &str,
    search_path: Option<&OsStr>,
    working_dir: Option<&Path>,
) -> Result<PathBuf, HelperReport> {
    let not_found = || HelperReport::ProgramNotFound {
        program: program.into(),
    };
    let not_executable = |path: &Path| HelperReport::ProgramNotExecutable {
        path: path.to_string_lossy().into_owned().into(),
    };
    if program.contains('/') {
        let path = Path::new(program);
        let path = if path.is_absolute() {
            path.to_path_buf()
        } else {
            working_dir.ok_or_else(not_found)?.join(path)
        };
        return match executable(&path) {
            Some(true) => Ok(path),
            Some(false) => Err(not_executable(&path)),
            None => Err(not_found()),
        };
    }
    let mut refused = None;
    for dir in search_path
        .map(std::env::split_paths)
        .into_iter()
        .flatten()
        .filter(|dir| dir.is_absolute())
    {
        let candidate = dir.join(program);
        match executable(&candidate) {
            Some(true) => return Ok(candidate),
            Some(false) => {
                refused.get_or_insert(candidate);
            }
            None => {}
        }
    }
    Err(refused.map_or_else(not_found, |path| not_executable(&path)))
}

/// Whether this process may execute the file at `path`, by its effective
/// user and groups (`faccessat` with `AT_EACCESS`: the kernel's own answer
/// for mode bits, ACLs and `noexec` mounts); `None` when there is no file.
/// A file it may execute can still fail to execute (a missing interpreter,
/// an invalid format): the execution itself is the authority
/// (`crate::v1::spawn`).
fn executable(path: &Path) -> Option<bool> {
    use rustix::fs::{Access, AtFlags, CWD, accessat};
    std::fs::metadata(path)
        .ok()
        .filter(std::fs::Metadata::is_file)?;
    Some(accessat(CWD, path, Access::EXEC_OK, AtFlags::EACCESS).is_ok())
}

fn invalid(reason: ExecError) -> LaunchDenial {
    LaunchDenial::ExecInvalid {
        reason,
        terminal: None,
    }
}

/// A part of an argument: literal text, or a field code (its letter).
#[derive(Debug, Clone, PartialEq, Eq)]
enum Piece {
    Literal(String),
    Code(char),
}

/// One argument of an `Exec` value, as written.
type Word = Vec<Piece>;

/// Split `exec` into its arguments (see the module documentation).
fn split(exec: &str) -> Result<Vec<Word>, LaunchDenial> {
    let mut words: Vec<Word> = Vec::new();
    let mut word: Option<Word> = None;
    let literal = |word: &mut Option<Word>, c: char| {
        let word = word.get_or_insert_with(Vec::new);
        match word.last_mut() {
            Some(Piece::Literal(text)) => text.push(c),
            _ => word.push(Piece::Literal(c.to_string())),
        }
    };
    let mut chars = exec.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => {
                let word = word.get_or_insert_with(Vec::new);
                if !matches!(word.last(), Some(Piece::Literal(_))) {
                    word.push(Piece::Literal(String::new()));
                }
                let mut quoted = Some(std::mem::take(word));
                loop {
                    match chars.next() {
                        None => return Err(invalid(ExecError::UnmatchedQuote)),
                        Some('"') => break,
                        Some('\\') => match chars.next() {
                            None => return Err(invalid(ExecError::UnmatchedQuote)),
                            Some(e @ ('"' | '`' | '$' | '\\')) => literal(&mut quoted, e),
                            Some(other) => {
                                literal(&mut quoted, '\\');
                                literal(&mut quoted, other);
                            }
                        },
                        Some(other) => literal(&mut quoted, other),
                    }
                }
                *word = quoted.unwrap_or_default();
            }
            '\\' => literal(&mut word, chars.next().unwrap_or('\\')),
            '%' => match chars.next() {
                Some('%') | None => literal(&mut word, '%'),
                Some(code) => word.get_or_insert_with(Vec::new).push(Piece::Code(code)),
            },
            c if c.is_ascii_whitespace() => words.extend(word.take()),
            c => literal(&mut word, c),
        }
    }
    words.extend(word);
    Ok(words)
}

/// What the entry-valued field codes expand to.
struct Values<'a> {
    icon: Option<&'a str>,
    name: String,
    file: &'a str,
}

/// The arguments `words` expand to for the files or URLs `uris`.
fn expand(words: &[Word], uris: &[Text], values: &Values<'_>) -> Result<Vec<String>, LaunchDenial> {
    let mut argv = Vec::new();
    for word in words {
        if let [Piece::Code('i')] = word.as_slice() {
            if let Some(icon) = values.icon {
                argv.extend(["--icon".to_owned(), icon.to_owned()]);
            }
            continue;
        }
        let mut current = String::new();
        let mut written = false;
        let given = || uris.iter().map(|uri| uri.as_str().to_owned());
        for piece in word {
            let parts: Vec<String> = match piece {
                Piece::Literal(text) => vec![text.clone()],
                Piece::Code('f') => uris
                    .first()
                    .map(local_path)
                    .transpose()?
                    .into_iter()
                    .collect(),
                Piece::Code('u') => given().take(1).collect(),
                Piece::Code('F') => uris.iter().map(local_path).collect::<Result<_, _>>()?,
                Piece::Code('U') => given().collect(),
                Piece::Code('i') => values.icon.map(str::to_owned).into_iter().collect(),
                Piece::Code('c') => vec![values.name.clone()],
                Piece::Code('k') => vec![values.file.to_owned()],
                Piece::Code(_) => Vec::new(),
            };
            for (index, part) in parts.into_iter().enumerate() {
                if index > 0 {
                    argv.push(std::mem::take(&mut current));
                }
                current.push_str(&part);
                written = true;
            }
        }
        if written {
            argv.push(current);
        }
    }
    Ok(argv)
}

/// `uri` as `%f` and `%F` pass it: the local path of a `file:` URI
/// (`sesame_types::v1::file_uri_to_path`), anything else as given.
fn local_path(uri: &Text) -> Result<String, LaunchDenial> {
    match sesame_types::v1::file_uri_to_path(uri.as_str()) {
        Ok(Some(path)) => Ok(path),
        Ok(None) => Ok(uri.as_str().to_owned()),
        Err(reason) => Err(LaunchDenial::UriInvalid {
            uri: uri.clone(),
            reason,
        }),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A search path holding executable `tools` and non-executable
    /// `plain` files.
    pub(crate) fn bin(tools: &[&str], plain: &[&str]) -> tempfile::TempDir {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        for (names, mode) in [(tools, 0o755), (plain, 0o644)] {
            for name in names {
                let file = dir.path().join(name);
                std::fs::write(&file, "").unwrap();
                std::fs::set_permissions(&file, std::fs::Permissions::from_mode(mode)).unwrap();
            }
        }
        dir
    }

    fn entry(fields: &str) -> DesktopEntry {
        let text = format!("[Desktop Entry]\nType=Application\nName=Viewer\n{fields}");
        DesktopEntry::from_str("/x/applications/viewer.desktop", &text, Some(&["en_US"])).unwrap()
    }

    /// The argv of each invocation.
    fn run(
        fields: &str,
        action: Option<&str>,
        uris: &[&str],
    ) -> Result<Vec<Vec<String>>, LaunchDenial> {
        let uris: Vec<Text> = uris.iter().map(|&uri| uri.into()).collect();
        let action = action.map(|action| Identifier::new(action).unwrap());
        let locales = ["en_US".to_owned()];
        Ok(
            invocations(&entry(fields), action.as_ref(), &uris, &[], &locales)?
                .into_iter()
                .map(|invocation| invocation.argv)
                .collect(),
        )
    }

    #[test]
    fn field_codes_expand_to_their_values() {
        assert_eq!(
            run(
                "Icon=viewer-icon\nExec=viewer %i --title %c %k %F\n",
                None,
                &["/a b.png", "file:///c%20d.png"]
            )
            .unwrap(),
            [[
                "viewer",
                "--icon",
                "viewer-icon",
                "--title",
                "Viewer",
                "/x/applications/viewer.desktop",
                "/a b.png",
                "/c d.png",
            ]]
        );
    }

    #[test]
    fn codes_inside_arguments_expand_in_place_and_percent_is_literal() {
        assert_eq!(
            run(
                "Exec=viewer --file=%f --at=100%% \\\\%f\n",
                None,
                &["/a.png"]
            )
            .unwrap(),
            [["viewer", "--file=/a.png", "--at=100%", "%f"]]
        );
        assert_eq!(
            run("Exec=viewer --open=%U\n", None, &["https://a", "https://b"]).unwrap(),
            [["viewer", "--open=https://a", "https://b"]],
            "a list inside an argument continues as one argument per value"
        );
    }

    /// The key file's own escapes come first: `\\` in the file is one
    /// backslash of the `Exec` value, which then quotes per the
    /// specification.
    #[test]
    fn quoted_codes_are_literal_and_quotes_unescape() {
        assert_eq!(
            run(
                concat!(r#"Exec=viewer "%f" "a \\"b\\" \\\\c \\x" """#, "\n"),
                None,
                &[]
            )
            .unwrap(),
            [["viewer", "%f", "a \"b\" \\c \\x", ""]]
        );
    }

    #[test]
    fn an_entry_taking_one_file_runs_once_per_file() {
        assert_eq!(
            run("Exec=viewer --one %u\n", None, &["https://a", "https://b"]).unwrap(),
            [
                ["viewer", "--one", "https://a"],
                ["viewer", "--one", "https://b"]
            ]
        );
        assert_eq!(
            run("Exec=viewer %U\n", None, &["https://a", "https://b"]).unwrap(),
            [["viewer", "https://a", "https://b"]],
            "a list code takes them all at once"
        );
    }

    #[test]
    fn files_without_a_file_code_follow_the_arguments_one_at_a_time() {
        assert_eq!(
            run("Exec=viewer --new\n", None, &["/a", "/b"]).unwrap(),
            [["viewer", "--new", "/a"], ["viewer", "--new", "/b"]]
        );
    }

    #[test]
    fn codes_without_values_expand_to_nothing() {
        assert_eq!(
            run("Exec=viewer %i %u %F %d %n %m %z\n", None, &[]).unwrap(),
            [["viewer"]]
        );
    }

    /// The program of an `Exec` is its first argument by the same quoting
    /// rules its command line splits by.
    #[test]
    fn the_program_is_the_first_argument_as_split() {
        assert_eq!(program("code %F").as_deref(), Some("code"));
        assert_eq!(
            program(r#""/opt/My App/run" --flag %F"#).as_deref(),
            Some("/opt/My App/run")
        );
        assert_eq!(
            program(r"/opt/My\ App/run").as_deref(),
            Some("/opt/My App/run")
        );
        assert_eq!(program("%u"), None, "a field code is no program");
        assert_eq!(program(""), None);
        assert_eq!(program("\"unterminated"), None);
    }

    /// The program stays as written: the process that executes it resolves
    /// it, in its own environment.
    #[test]
    fn the_program_is_not_resolved_here() {
        assert_eq!(
            run("Exec=only-in-a-devshell --flag\n", None, &[]).unwrap(),
            [["only-in-a-devshell", "--flag"]]
        );
        assert_eq!(
            run("Exec=/opt/app/run\n", None, &[]).unwrap(),
            [["/opt/app/run"]]
        );
    }

    #[test]
    fn actions_run_their_own_exec_when_declared() {
        let fields = "Exec=firefox %u\nActions=private;\n\n[Desktop Action private]\n\
                      Name=Private\nExec=firefox --private-window %u\n\n\
                      [Desktop Action hidden]\nName=Hidden\nExec=firefox --hidden\n";
        assert_eq!(
            run(fields, Some("private"), &[]).unwrap(),
            [["firefox", "--private-window"]]
        );
        assert!(declares_action(&entry(fields), "private"));
        for action in ["hidden", "absent"] {
            assert!(!declares_action(&entry(fields), action), "{action}");
            assert_eq!(
                run(fields, Some(action), &[]).unwrap_err(),
                LaunchDenial::ActionNotFound {
                    action: Identifier::new(action).unwrap()
                },
                "{action}"
            );
        }
    }

    #[test]
    fn malformed_command_lines_are_refused() {
        for (exec, reason) in [
            ("app \"unterminated", ExecError::UnmatchedQuote),
            ("PRIVATE=private-marker app", ExecError::Assignment),
            ("%u", ExecError::Empty),
            ("", ExecError::Empty),
        ] {
            let result = run(&format!("Exec={exec}\n"), None, &[]);
            assert_eq!(result.unwrap_err(), invalid(reason));
        }
        assert!(matches!(
            run("DBusActivatable=true\n", None, &[]),
            Err(LaunchDenial::ExecInvalid { .. })
        ));
        let nul = ["a\0b".into()];
        assert!(matches!(
            invocations(&entry("Exec=app\n"), None, &[], &nul, &[]),
            Err(LaunchDenial::ExecInvalid { .. })
        ));
    }

    /// A `file:` URI that names no local path is refused where a local
    /// path is taken, and passed as given where a URL is.
    #[test]
    fn file_uris_without_a_local_path_are_refused_for_file_codes() {
        let remote = "file://other-host/x";
        assert_eq!(
            run("Exec=viewer %f\n", None, &[remote]).unwrap_err(),
            LaunchDenial::UriInvalid {
                uri: remote.into(),
                reason: sesame_types::v1::FileUriError::AnotherHost
            }
        );
        assert_eq!(
            run("Exec=viewer %u\n", None, &[remote]).unwrap(),
            [["viewer", remote]]
        );
    }

    #[test]
    fn programs_resolve_to_files_this_process_may_execute() {
        let tools = bin(&["present"], &["plain"]);
        let path = Some(tools.path().as_os_str());
        assert_eq!(
            find_program("present", path, None).unwrap(),
            tools.path().join("present")
        );
        assert_eq!(
            find_program("absent", path, None).unwrap_err(),
            HelperReport::ProgramNotFound {
                program: "absent".into()
            }
        );
        assert_eq!(
            find_program("plain", path, None).unwrap_err(),
            HelperReport::ProgramNotExecutable {
                path: tools
                    .path()
                    .join("plain")
                    .to_string_lossy()
                    .into_owned()
                    .into()
            }
        );
        assert_eq!(
            find_program("./present", None, Some(tools.path())).unwrap(),
            tools.path().join("./present"),
            "a relative path resolves against the working directory"
        );
        assert!(matches!(
            find_program("./present", None, None),
            Err(HelperReport::ProgramNotFound { .. })
        ));
    }

    #[test]
    fn launch_args_follow_every_invocation() {
        let args = ["--profile".into()];
        let uris = ["/a", "/b"].map(Text::from);
        let runs = invocations(&entry("Exec=app %f\n"), None, &uris, &args, &[]).unwrap();
        assert_eq!(runs.len(), 2);
        assert!(
            runs.iter()
                .all(|run| run.argv.last().unwrap() == "--profile")
        );
        assert_eq!(runs[1].uris, uris[1..]);
    }
}
