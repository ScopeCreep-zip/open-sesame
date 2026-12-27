//! CLI integration tests for `sesame`.
//!
//! Tests CLI argument parsing, validation errors, exit codes, and help output.
//! These tests do NOT require a running daemon — they verify the CLI boundary.

use assert_cmd::cargo::cargo_bin_cmd;
use predicates::prelude::*;

fn sesame() -> assert_cmd::Command {
    cargo_bin_cmd!("sesame")
}

// ===== T2.3: CLI Argument Parsing and Validation =====

#[test]
fn help_flag_exits_zero() {
    sesame()
        .arg("--help")
        .assert()
        .success()
        .stdout(predicate::str::contains("sesame").or(predicate::str::contains("Sesame")));
}

#[test]
fn version_flag_exits_zero() {
    sesame().arg("--version").assert().success();
}

#[test]
fn unknown_subcommand_exits_nonzero() {
    sesame()
        .arg("nonexistent")
        .assert()
        .failure()
        .stderr(predicate::str::contains("error").or(predicate::str::contains("unrecognized")));
}

#[test]
fn missing_required_args_exits_nonzero() {
    // `sesame secret get` without --profile and key should fail
    sesame()
        .args(["secret", "get"])
        .assert()
        .failure()
        .stderr(predicate::str::is_empty().not());
}

#[test]
fn secret_subcommand_help_exits_zero() {
    sesame()
        .args(["secret", "--help"])
        .assert()
        .success()
        .stdout(predicate::str::contains("secret").or(predicate::str::contains("Secret")));
}

#[test]
fn profile_subcommand_help_exits_zero() {
    sesame()
        .args(["profile", "--help"])
        .assert()
        .success()
        .stdout(predicate::str::contains("profile").or(predicate::str::contains("Profile")));
}

#[test]
fn launch_search_help_exits_zero() {
    sesame()
        .args(["launch", "search", "--help"])
        .assert()
        .success()
        .stdout(predicate::str::contains("query").or(predicate::str::contains("Search")));
}

#[test]
fn launch_run_help_exits_zero() {
    sesame()
        .args(["launch", "run", "--help"])
        .assert()
        .success()
        .stdout(predicate::str::contains("entry").or(predicate::str::contains("Launch")));
}

#[test]
fn env_requires_profile_and_command() {
    sesame()
        .arg("env")
        .assert()
        .failure()
        .stderr(predicate::str::is_empty().not());
}

#[test]
fn env_help_exits_zero() {
    sesame().args(["env", "--help"]).assert().success().stdout(
        predicate::str::contains("environment")
            .or(predicate::str::contains("secrets"))
            .or(predicate::str::contains("SESAME_PROFILE")),
    );
}

// ===== WM subcommand tests =====

#[test]
fn wm_help_exits_zero() {
    sesame()
        .args(["wm", "--help"])
        .assert()
        .success()
        .stdout(predicate::str::contains("wm").or(predicate::str::contains("Window")));
}

#[test]
fn wm_list_help_exits_zero() {
    sesame()
        .args(["wm", "list", "--help"])
        .assert()
        .success()
        .stdout(predicate::str::contains("List").or(predicate::str::contains("window")));
}

#[test]
fn wm_switch_help_exits_zero() {
    sesame()
        .args(["wm", "switch", "--help"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Switch").or(predicate::str::contains("backward")));
}

#[test]
fn wm_focus_requires_window_id() {
    sesame()
        .args(["wm", "focus"])
        .assert()
        .failure()
        .stderr(predicate::str::is_empty().not());
}

// ===== Workspace listing with an unusable content filter =====

/// A `filter.<name>.process` that closes its input, then answers the first
/// half of the handshake: the client's next write finds no reader. A filter
/// program that is not installed ends the same way when the shell exits
/// before the client's first write.
#[cfg(unix)]
const DEAD_FILTER: &str =
    r"exec 0<&-; printf '0016git-filter-server\n000eversion=2\n0000'; sleep 1";

/// The directory name of the account the test runs as, as `sesame` places
/// it: `id -un`, lowercase.
#[cfg(unix)]
fn login_user() -> String {
    let output = std::process::Command::new("id")
        .arg("-un")
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    String::from_utf8(output.stdout)
        .unwrap()
        .trim()
        .to_ascii_lowercase()
}

/// A repository at `path` with one committed file, `data.bin`. With
/// `filter`, the file is assigned that required process filter, and its
/// index entry is stale, so a status check has to run the filter.
#[cfg(unix)]
fn repository(path: &std::path::Path, filter: Option<&str>) {
    let repo = git2::Repository::init(path).unwrap();
    std::fs::write(path.join("data.bin"), "content\n").unwrap();
    let mut index = repo.index().unwrap();
    index.add_path(std::path::Path::new("data.bin")).unwrap();
    if let Some(process) = filter {
        std::fs::write(path.join(".gitattributes"), "*.bin filter=dead\n").unwrap();
        index
            .add_path(std::path::Path::new(".gitattributes"))
            .unwrap();
        let mut config = repo.config().unwrap();
        config.set_str("filter.dead.process", process).unwrap();
        config.set_bool("filter.dead.required", true).unwrap();
    }
    index.write().unwrap();
    let tree = repo.find_tree(index.write_tree().unwrap()).unwrap();
    let author = git2::Signature::now("alice", "alice@example.invalid").unwrap();
    repo.commit(Some("HEAD"), &author, &author, "init", &tree, &[])
        .unwrap();
    if filter.is_some() {
        std::fs::File::options()
            .write(true)
            .open(path.join("data.bin"))
            .unwrap()
            .set_modified(std::time::SystemTime::UNIX_EPOCH)
            .unwrap();
    }
}

/// A workspace root with the organization `github.com/org`, and the home
/// directory `sesame` runs with.
#[cfg(unix)]
struct Workspace {
    root: tempfile::TempDir,
    home: tempfile::TempDir,
}

#[cfg(unix)]
impl Workspace {
    fn new() -> Self {
        Self {
            root: tempfile::tempdir().unwrap(),
            home: tempfile::tempdir().unwrap(),
        }
    }

    fn org(&self) -> std::path::PathBuf {
        // `sesame` prints physical paths.
        let root = self.root.path().canonicalize().unwrap();
        root.join(login_user()).join("github.com/org")
    }

    fn sesame(&self, args: &[&str]) -> assert_cmd::assert::Assert {
        sesame()
            .arg("workspace")
            .args(args)
            .env("HOME", self.home.path())
            .env("XDG_CONFIG_HOME", self.home.path().join(".config"))
            .env("SESAME_WORKSPACE_ROOT", self.root.path())
            .env("NO_COLOR", "1")
            .assert()
    }
}

/// A repository whose filter program cannot be used loses its own status,
/// not the listing: `sesame` is not ended by the broken pipe, every
/// repository is listed, and the failed one is marked, with the cause.
#[cfg(unix)]
#[test]
fn a_dead_content_filter_does_not_end_the_workspace_listing() {
    let workspace = Workspace::new();
    repository(&workspace.org().join("broken"), Some(DEAD_FILTER));
    repository(&workspace.org().join("plain"), None);
    workspace
        .sesame(&["list", "--columns", "name,status"])
        .success()
        .stdout(
            predicate::str::is_match(r"(?m)^  broken +!")
                .unwrap()
                .and(predicate::str::is_match(r"(?m)^  plain +clean").unwrap()),
        )
        .stderr(
            predicate::str::is_match(r"(?m)^warning: .*/broken: status read: .*handshake").unwrap(),
        );
}

/// A filter program that is not installed is named once, with every
/// repository that needs it, and no shell prints `not found`.
#[cfg(unix)]
#[test]
fn a_missing_filter_program_is_named_once_for_every_repository() {
    let workspace = Workspace::new();
    let missing = "sesame-test-absent-program filter-process";
    repository(&workspace.org().join("one"), Some(missing));
    repository(&workspace.org().join("two"), Some(missing));
    let assert = workspace
        .sesame(&["list", "--columns", "name,status"])
        .success()
        .stdout(predicate::str::is_match(r"(?m)^  one +!\s*\n  two +!").unwrap());
    let stderr = String::from_utf8(assert.get_output().stderr.clone()).unwrap();
    assert_eq!(
        stderr,
        format!(
            "warning: sesame-test-absent-program (content filter 'dead') is not installed; \
             status not read for:\n  {0}/one\n  {0}/two\n",
            workspace.org().display()
        )
    );
}

/// Every remote is listed, and a repository is found by one that is not
/// `origin`.
#[cfg(unix)]
#[test]
fn repositories_are_found_by_any_of_their_remotes() {
    let workspace = Workspace::new();
    for (name, remotes) in [
        ("fork", &["origin=Org", "alice=Alice"][..]),
        ("plain", &["origin=Org"]),
    ] {
        repository(&workspace.org().join(name), None);
        let repo = git2::Repository::open(workspace.org().join(name)).unwrap();
        for remote in remotes {
            let (remote, owner) = remote.split_once('=').unwrap();
            repo.remote(remote, &format!("https://github.com/{owner}/{name}"))
                .unwrap();
        }
    }
    for filter in [&["--multi-remote"][..], &["--remote", "github.com/alice/"]] {
        workspace
            .sesame(&[&["list"][..], filter].concat())
            .success()
            .stdout(
                predicate::str::contains(
                    "origin=https://github.com/Org/fork, alice=https://github.com/Alice/fork",
                )
                .and(predicate::str::contains("plain").not()),
            );
    }
}

/// A repository below a directory with capitals is listed, with its remotes,
/// under the names on disk, beside the one its canonical name belongs to; the
/// name is still reported, and still fails the command.
#[cfg(unix)]
#[test]
fn a_repository_with_a_non_canonical_path_is_listed_with_its_remotes() {
    let workspace = Workspace::new();
    let server = workspace.org().parent().unwrap().to_owned();
    // A case-insensitive filesystem holds one of the two spellings.
    let names = if cfg!(target_os = "macos") {
        &["Other"][..]
    } else {
        &["Other", "other"]
    };
    for org in names {
        let path = server.join(org).join("App");
        repository(&path, None);
        let repo = git2::Repository::open(&path).unwrap();
        for remote in ["origin", "upstream"] {
            repo.remote(remote, &format!("https://github.com/{org}/{remote}"))
                .unwrap();
        }
    }
    let assert = workspace
        .sesame(&["list", "--multi-remote", "--columns", "org,name,remotes"])
        .failure()
        .stderr(predicate::str::contains("[non-canonical]"));
    let stdout = String::from_utf8(assert.get_output().stdout.clone()).unwrap();
    for org in names {
        let row = format!(
            r"(?m)^github\.com/{org}\n  {org} +App +origin=https://github\.com/{org}/origin, upstream="
        );
        assert!(
            predicate::str::is_match(row).unwrap().eval(&stdout),
            "{stdout}"
        );
    }
}

/// A linked worktree is one by git's own record, not by where it is.
#[cfg(unix)]
#[test]
fn a_worktree_outside_the_worktrees_directory_is_a_worktree() {
    let workspace = Workspace::new();
    let app = workspace.org().join("app");
    repository(&app, None);
    git2::Repository::open(&app)
        .unwrap()
        .worktree("v1", &workspace.org().join("app-v1"), None)
        .unwrap();
    workspace.sesame(&["list"]).success().stdout(
        predicate::str::contains("app-v1").and(predicate::str::contains("1 repo, 1 worktree")),
    );
    workspace
        .sesame(&["list", "--no-worktrees"])
        .success()
        .stdout(
            predicate::str::contains("app-v1")
                .not()
                .and(predicate::str::contains("1 repo, 0 worktrees")),
        );
}

/// JSON reads the fields of the columns named and of the filters, and
/// every field when no column is named.
#[cfg(unix)]
#[test]
fn json_reads_the_named_columns_only() {
    let workspace = Workspace::new();
    let app = workspace.org().join("app");
    repository(&app, None);
    git2::Repository::open(&app)
        .unwrap()
        .remote("origin", "https://github.com/org/app")
        .unwrap();
    let record = |arguments: &[&str]| {
        let assert = workspace
            .sesame(&[&["list", "--format", "json"][..], arguments].concat())
            .success();
        let document: serde_json::Value =
            sesame_types::v1::archive::decode(&assert.get_output().stdout).unwrap();
        document["workspaces"][0].clone()
    };
    let read = |record: &serde_json::Value| {
        ["remotes", "commit", "status", "size_bytes"].map(|field| record.get(field).is_some())
    };
    assert_eq!(read(&record(&[])), [true; 4]);
    assert_eq!(
        read(&record(&["--columns", "remotes"])),
        [true, false, false, false]
    );
    assert_eq!(
        read(&record(&["--columns", "commit", "--remote", "org/app"])),
        [true, true, false, false]
    );
}

/// A worktree's whole life through the command line: added beside its
/// repository with its path alone on stdout, listed under the repository's
/// organization, refused removal while it holds changes, and removed.
#[cfg(unix)]
#[test]
fn a_worktree_is_added_listed_and_removed() {
    let workspace = Workspace::new();
    repository(&workspace.org().join("app"), None);
    let path = workspace.org().join("app.worktrees/alice-fix");

    workspace
        .sesame(&["worktree", "add", "alice/Fix", "--repo", "org/app"])
        .success()
        .stdout(format!("{}\n", path.display()));
    assert!(path.join("data.bin").is_file());
    workspace
        .sesame(&["list"])
        .success()
        .stdout(
            predicate::str::contains("app@alice-fix").and(predicate::str::contains(
                "1 server, 1 org, 1 repo, 1 worktree, 0 workspace repos",
            )),
        );
    workspace
        .sesame(&["list", "--no-worktrees"])
        .success()
        .stdout(predicate::str::contains("app@alice-fix").not());

    std::fs::write(path.join("unsaved.txt"), "work").unwrap();
    let remove = ["wt", "rm", "alice-fix", "-R", "org/app"];
    workspace.sesame(&remove).failure();
    assert!(path.join("unsaved.txt").is_file());
    workspace
        .sesame(&[&remove[..], &["--force"]].concat())
        .success();
    assert!(!path.parent().unwrap().exists());
}

// ===== SSH subcommand tests =====

#[test]
fn ssh_help_exits_zero() {
    sesame()
        .args(["ssh", "--help"])
        .assert()
        .success()
        .stdout(predicate::str::contains("SSH").or(predicate::str::contains("ssh")));
}

#[test]
fn ssh_enroll_help_exits_zero() {
    sesame()
        .args(["ssh", "enroll", "--help"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Enroll").or(predicate::str::contains("enroll")));
}

#[test]
fn ssh_list_help_exits_zero() {
    sesame()
        .args(["ssh", "list", "--help"])
        .assert()
        .success()
        .stdout(predicate::str::contains("List").or(predicate::str::contains("list")));
}

#[test]
fn ssh_revoke_help_exits_zero() {
    sesame()
        .args(["ssh", "revoke", "--help"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Revoke").or(predicate::str::contains("revoke")));
}
