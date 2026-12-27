//! Content filters whose program is not installed.
//!
//! Git runs a program the user configured for the paths `.gitattributes`
//! assigns it (`filter.<name>.process` or `.clean` and `.smudge`; `git-lfs`
//! is the common one). gix runs it through `sh`, so for a program that is
//! not installed it reports a failed protocol handshake, and `sh` prints
//! `not found` once for each attempt. The filters that cannot run are found
//! here first: each is replaced, in memory, by a command that fails without
//! output, and a failure is reported by the name of the missing program.

use std::fmt;
use std::path::{Path, PathBuf};

/// A configured content filter whose program is not installed.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MissingFilter {
    /// The filter's name in git's configuration (`filter.<name>`).
    pub filter: String,
    /// The program its command starts.
    pub program: String,
}

impl fmt::Display for MissingFilter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} (content filter '{}') is not installed",
            self.program, self.filter
        )
    }
}

/// What the command that stands in for a missing filter starts with. It
/// fails before it reads or writes; the comment after it carries the
/// filter's name into gix's error, which quotes the command.
const STAND_IN: &str = "exit 127 # sesame-missing-filter:";

/// The filters of `repo`'s configuration whose program is not installed,
/// each replaced in `repo`'s in-memory configuration by its stand-in
/// ([`find_missing`]). The configuration files are not written.
///
/// # Errors
///
/// The configured filters cannot be read, or the replacement is refused.
pub(crate) fn replace_missing(repo: &mut gix::Repository) -> gix::Result<Vec<MissingFilter>> {
    let (missing, overrides) = find_missing(repo)?;
    if !overrides.is_empty() {
        let mut config = repo.config_snapshot_mut();
        config.append_config(overrides, gix::config::Source::Api)?;
        config.commit()?;
    }
    Ok(missing)
}

/// The filters of `repo`'s configuration whose program is not installed,
/// and the configuration values (`key=value`) that replace each of their
/// commands by one that fails without output. A repository opened with
/// these values gives them to the worktrees gix opens from it.
///
/// # Errors
///
/// The configured filters cannot be read.
pub(crate) fn find_missing(
    repo: &gix::Repository,
) -> gix::Result<(Vec<MissingFilter>, Vec<String>)> {
    let directories = crate::v1::env::program_directories();
    let mut missing = Vec::new();
    let mut overrides = Vec::new();
    for driver in gix::filter::Pipeline::options(repo)?.drivers {
        // A name that cannot be written as a configuration key is left to
        // gix, which reports the filter's failure in its own words.
        let filter = driver.name.to_string();
        if !filter
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        {
            continue;
        }
        for (key, command) in [
            ("process", &driver.process),
            ("clean", &driver.clean),
            ("smudge", &driver.smudge),
        ] {
            let Some(command) = command.as_ref().map(ToString::to_string) else {
                continue;
            };
            if let Some(program) = program_of(&command)
                && !is_installed(program, &directories)
            {
                overrides.push(format!("filter.{filter}.{key}={STAND_IN}{filter}"));
                missing.push(MissingFilter {
                    filter: filter.clone(),
                    program: program.to_owned(),
                });
            }
        }
    }
    missing.sort();
    missing.dedup();
    Ok((missing, overrides))
}

/// The filter of `missing` whose stand-in failed, by the failure's message
/// with its causes.
pub(crate) fn failed<'a>(missing: &'a [MissingFilter], causes: &str) -> Option<&'a MissingFilter> {
    let (_, after) = causes.split_once(STAND_IN)?;
    let name: &str = after
        .split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_')))
        .next()?;
    missing.iter().find(|filter| filter.filter == name)
}

/// The program `command` starts, when that can be told without a shell:
/// `None` for a command with shell syntax, for one that starts with a shell
/// builtin that is no program, and for a path relative to the repository.
fn program_of(command: &str) -> Option<&str> {
    const SHELL_SYNTAX: &[char] = &[
        '|', '&', ';', '<', '>', '(', ')', '$', '`', '\\', '"', '\'', '\n', '*', '?', '[', '#',
        '~', '=',
    ];
    const BUILTINS: &[&str] = &["exec", "command", "eval", ".", ":", "exit"];
    if command.contains(SHELL_SYNTAX) {
        return None;
    }
    let program = command.split_whitespace().next()?;
    let relative = program.contains('/') && !Path::new(program).is_absolute();
    (!relative && !BUILTINS.contains(&program)).then_some(program)
}

/// Whether `program` is a file at its absolute path or in one of
/// `directories`.
fn is_installed(program: &str, directories: &[PathBuf]) -> bool {
    if Path::new(program).is_absolute() {
        return Path::new(program).is_file();
    }
    directories.iter().any(|directory| {
        directory
            .join(format!("{program}{}", std::env::consts::EXE_SUFFIX))
            .is_file()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn programs_are_told_only_without_a_shell() {
        for (command, program) in [
            ("git-lfs filter-process", Some("git-lfs")),
            ("git-lfs clean -- %f", Some("git-lfs")),
            ("/opt/bin/tool --clean", Some("/opt/bin/tool")),
            ("cat", Some("cat")),
            ("FOO=1 tool", None),
            ("tool | other", None),
            ("\"my tool\" run", None),
            ("exec tool", None),
            ("scripts/clean.sh", None),
            ("", None),
        ] {
            assert_eq!(program_of(command), program, "{command:?}");
        }
    }

    #[test]
    fn a_program_is_installed_when_a_search_directory_holds_it() {
        let dir = tempfile::tempdir().unwrap();
        let name = format!("tool{}", std::env::consts::EXE_SUFFIX);
        std::fs::write(dir.path().join(&name), "").unwrap();
        let directories = [dir.path().to_path_buf()];
        assert!(is_installed("tool", &directories));
        assert!(!is_installed("absent", &directories));
        assert!(!is_installed("tool", &[]));
        assert!(is_installed(dir.path().join(&name).to_str().unwrap(), &[]));
    }

    #[test]
    fn a_missing_filter_is_replaced_in_memory_and_named_by_its_failure() {
        let dir = tempfile::tempdir().unwrap();
        let config = crate::v1::git::marker::test_repos::init(dir.path())
            .config()
            .unwrap();
        let mut config = config;
        config
            .set_str("filter.absent.process", "sesame-test-absent-program run")
            .unwrap();
        let file = dir.path().join(".git/config");
        let before = std::fs::read(&file).unwrap();

        let mut repo = gix::open(dir.path()).unwrap();
        let missing = replace_missing(&mut repo).unwrap();
        let absent = MissingFilter {
            filter: "absent".into(),
            program: "sesame-test-absent-program".into(),
        };
        assert!(missing.contains(&absent), "{missing:?}");
        let command = repo
            .config_snapshot()
            .string("filter.absent.process")
            .unwrap()
            .to_string();
        assert_eq!(command, "exit 127 # sesame-missing-filter:absent");
        assert_eq!(std::fs::read(&file).unwrap(), before);

        let causes = format!("handshake failed, command=\"sh\" \"-c\" \"{command}\" \"sh\"");
        assert_eq!(failed(&missing, &causes), Some(&absent));
        assert_eq!(failed(&missing, "unknown encoding"), None);
    }
}
