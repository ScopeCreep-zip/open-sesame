//! The repository tool (`cargo xtask <task>`): what the repository renders
//! from the product's own definitions, and the check that holds a committed
//! rendering to its source.
//!
//! - The man pages and shell completions are rendered from
//!   `sesame_cli::v1::cli::Cli`, the definition the `sesame` executable
//!   parses with, as the build this crate's `desktop` feature selects. A
//!   page is written for the command and for every subcommand it does not
//!   hide, at every depth (`sesame-secret-get.1.gz`), since each page names
//!   its subcommands' pages. A run writes the same bytes on every host: the
//!   pages carry no date and the gzip header no time stamp. Each set lands
//!   whole in `target/man` or `target/completions` under the workspace root,
//!   where the packages take it, holding nothing an earlier run left.
//! - The user guide's sandbox tables are rendered from
//!   `sesame_daemon::v1::sandbox` (`sandbox-docs`); `--check` fails when the
//!   committed file differs from them.
//! - What the deb and rpm packages take from a build beside its executables
//!   (`package-inputs`): the storage helper's units rendered by the built
//!   helper, the man pages, the completions, and each package's maintainer
//!   scripts rendered from the daemons' definitions and those units.
//! - rustdoc and the mdBook user guide are built by the `cargo` that runs
//!   this tool and the devshell's `mdbook`; a program that is missing is an
//!   error naming where it comes from, never something this tool installs.
//!
//! Every path is the workspace root's, so a run from any directory reads and
//! writes the same files.

mod build_info;
#[cfg(target_os = "linux")]
mod package;
mod runtimes;
#[cfg(target_os = "linux")]
mod sandbox_docs;

use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process;

use anyhow::{Context, Result, bail};
use clap::{CommandFactory, Parser, Subcommand, ValueEnum};
use clap_complete::{Generator, Shell};
use clap_complete_nushell::Nushell;
use flate2::Compression;
use flate2::write::GzEncoder;
use sesame_cli::v1::cli::Cli;

/// The installed name of the command line's executable.
const BIN_NAME: &str = "sesame";

/// The man pages, relative to the workspace root.
const MAN_DIR: &str = "target/man";

/// The shell completions, relative to the workspace root.
const COMPLETIONS_DIR: &str = "target/completions";

/// The storage helper's rendered artifacts and the packages' maintainer
/// scripts, relative to the workspace root (`package-inputs`).
const HELPER_DIR: &str = "target/helper";
const SCRIPTS_DIR: &str = "target/package-scripts";

/// The mdBook source directory and its output, relative to the workspace
/// root.
const BOOK_SOURCE: &str = "docs";
const BOOK_DIR: &str = "docs/book";

/// The `cargo` this tool was built by, which runs it (`cargo xtask`).
const CARGO: &str = env!("CARGO");

/// The suffix of the directory a set is rendered into before it takes its
/// place.
const STAGING_SUFFIX: &str = ".partial";

/// The repository tool.
#[derive(Parser)]
#[command(name = "cargo xtask")]
struct Xtask {
    #[command(subcommand)]
    task: Task,
}

#[derive(Subcommand)]
enum Task {
    /// Check each binary's locked normal dependencies in isolation.
    CheckRuntimes,
    /// Render the man pages: target/man/sesame.1.gz and one page for each
    /// subcommand.
    Man,
    /// Render completions for bash, elvish, fish, nushell, PowerShell and zsh
    /// in target/completions.
    Completions,
    /// Build rustdoc for the workspace.
    Docs,
    /// Build the mdBook user guide (docs/book).
    Book,
    /// Render the user guide's sandbox tables
    /// (docs/src/architecture/sandbox-tables.md) from the daemons' capability
    /// tables.
    SandboxDocs {
        /// Fail when the committed file differs instead of writing it.
        #[arg(long)]
        check: bool,
    },
    /// Render what the deb and rpm packages take beside the executables:
    /// target/helper (by the built helper), target/man, target/completions,
    /// target/package-scripts.
    PackageInputs {
        /// The built storage helper, relative to the workspace root
        /// (`target/<triple>/release/sesame-storage-helper`).
        #[arg(long)]
        helper: PathBuf,
    },
    /// Write the record of a build beside its packages: the epoch their
    /// bytes carry (`SOURCE_DATE_EPOCH`), the time the build ran, the tools'
    /// versions, and every file's size and SHA-256 (`deb-buildinfo(5)`'s
    /// fields).
    BuildInfo {
        /// The record's path, relative to the workspace root.
        #[arg(long)]
        output: PathBuf,
        /// The packages' version.
        #[arg(long)]
        version: String,
        /// The packages' architecture.
        #[arg(long)]
        architecture: String,
        /// A tool whose `--version` the record states, a command line split
        /// on whitespace, such as `cargo deb`. The option repeats.
        #[arg(long = "tool")]
        tools: Vec<String>,
        /// The files the build made, relative to the workspace root.
        #[arg(required = true)]
        files: Vec<PathBuf>,
    },
    /// Run man, completions, docs and book.
    All,
    /// Remove what man, completions, docs and book write.
    Clean,
}

/// Run the task the command line names.
///
/// # Errors
///
/// The task's failure.
pub(crate) fn main() -> Result<()> {
    let root = workspace_root()?;
    match Xtask::parse().task {
        Task::CheckRuntimes => runtimes::check(&root),
        Task::Man => man(&root.join(MAN_DIR)),
        Task::Completions => completions(&root.join(COMPLETIONS_DIR)),
        Task::Docs => run(&root, CARGO, &["doc", "--no-deps", "--workspace"]),
        Task::Book => run(&root, "mdbook", &["build", BOOK_SOURCE]),
        #[cfg(target_os = "linux")]
        Task::SandboxDocs { check } => {
            sandbox_docs::sandbox_docs(&root.join(sandbox_docs::OUTPUT), check)
        }
        #[cfg(not(target_os = "linux"))]
        Task::SandboxDocs { .. } => {
            bail!(
                "the sandbox tables are rendered on Linux, where the daemons' tables are compiled"
            )
        }
        #[cfg(target_os = "linux")]
        Task::PackageInputs { helper } => package::package_inputs(&root, &helper),
        #[cfg(not(target_os = "linux"))]
        Task::PackageInputs { .. } => {
            bail!("the deb and rpm packages' inputs are rendered on Linux, where the helper runs")
        }
        Task::BuildInfo {
            output,
            version,
            architecture,
            tools,
            files,
        } => build_info::build_info(
            &root,
            &output,
            &build_info::Build {
                version: &version,
                architecture: &architecture,
                tools: &tools,
                files: &files,
            },
        ),
        Task::All => {
            man(&root.join(MAN_DIR))?;
            completions(&root.join(COMPLETIONS_DIR))?;
            run(&root, CARGO, &["doc", "--no-deps", "--workspace"])?;
            run(&root, "mdbook", &["build", BOOK_SOURCE])
        }
        Task::Clean => clean(&root),
    }
}

/// The workspace root: two directories above this crate's (`crates/xtask`).
fn workspace_root() -> Result<PathBuf> {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .map(Path::to_path_buf)
        .context("this crate's directory has no workspace root two levels above it")
}

/// The `sesame` command tree.
fn sesame_command() -> clap::Command {
    Cli::command().bin_name(BIN_NAME)
}

/// Render the man pages into `out`, each compressed.
fn man(out: &Path) -> Result<()> {
    replace_directory(out, |staging| {
        clap_mangen::generate_to(sesame_command(), staging).context("render the man pages")?;
        for page in entries(staging)? {
            compress(&page)?;
        }
        Ok(())
    })?;
    report(out)
}

/// Every shell's completion generator: each the completion generator knows,
/// and nushell's.
fn generators() -> Vec<Box<dyn Generator>> {
    Shell::value_variants()
        .iter()
        .map(|shell| Box::new(*shell) as Box<dyn Generator>)
        .chain(std::iter::once(Box::new(Nushell) as Box<dyn Generator>))
        .collect()
}

/// Render every shell's completions into `out`, each under the name its
/// shell loads. A write that fails is an error, where the generator's own
/// `generate_to` panics.
fn completions(out: &Path) -> Result<()> {
    replace_directory(out, |staging| {
        let mut command = sesame_command();
        command.build();
        for generator in generators() {
            let path = staging.join(generator.file_name(BIN_NAME));
            let mut file =
                fs::File::create(&path).with_context(|| format!("create {}", path.display()))?;
            generator
                .try_generate(&command, &mut file)
                .with_context(|| format!("render {}", path.display()))?;
        }
        Ok(())
    })?;
    report(out)
}

/// `page` replaced by `page.gz`, with no file name and no time stamp in the
/// gzip header, so the same page compresses to the same bytes.
fn compress(page: &Path) -> Result<()> {
    let text = fs::read(page).with_context(|| format!("read {}", page.display()))?;
    let mut compressed = page.as_os_str().to_os_string();
    compressed.push(".gz");
    let compressed = PathBuf::from(compressed);
    let file = fs::File::create(&compressed)
        .with_context(|| format!("create {}", compressed.display()))?;
    let mut encoder = GzEncoder::new(file, Compression::best());
    encoder
        .write_all(&text)
        .and_then(|()| encoder.finish().map(drop))
        .with_context(|| format!("write {}", compressed.display()))?;
    fs::remove_file(page).with_context(|| format!("remove {}", page.display()))
}

/// `fill` writes into a staging directory beside `dir`, which then takes
/// `dir`'s place. `dir` holds this run's output and nothing an earlier run
/// left, or, when `fill` fails, what it held before.
fn replace_directory(dir: &Path, fill: impl FnOnce(&Path) -> Result<()>) -> Result<()> {
    let staging = staging_of(dir)?;
    remove_directory(&staging)?;
    fs::create_dir_all(&staging).with_context(|| format!("create {}", staging.display()))?;
    fill(&staging)?;
    remove_directory(dir)?;
    fs::rename(&staging, dir)
        .with_context(|| format!("move {} to {}", staging.display(), dir.display()))
}

/// The staging directory beside `dir`.
fn staging_of(dir: &Path) -> Result<PathBuf> {
    let name = dir
        .file_name()
        .with_context(|| format!("{} names no directory", dir.display()))?;
    let mut staging = name.to_os_string();
    staging.push(STAGING_SUFFIX);
    Ok(dir.with_file_name(staging))
}

/// `dir` and everything in it removed; one that is absent is no error.
fn remove_directory(dir: &Path) -> Result<()> {
    match fs::remove_dir_all(dir) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| format!("remove {}", dir.display())),
    }
}

/// The files in `dir`, in name order.
fn entries(dir: &Path) -> Result<Vec<PathBuf>> {
    let mut entries = fs::read_dir(dir)
        .with_context(|| format!("list {}", dir.display()))?
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<std::io::Result<Vec<_>>>()
        .with_context(|| format!("list {}", dir.display()))?;
    entries.sort();
    Ok(entries)
}

/// Each file written into `dir`, one line each.
fn report(dir: &Path) -> Result<()> {
    for entry in entries(dir)? {
        println!("created {}", entry.display());
    }
    Ok(())
}

/// Run `program args` in the workspace root and fail on a non-zero exit.
fn run(root: &Path, program: &str, args: &[&str]) -> Result<()> {
    let status = match process::Command::new(program)
        .args(args)
        .current_dir(root)
        .status()
    {
        Ok(status) => status,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            bail!("{program} is not on PATH; the devshell provides it (`nix develop`)")
        }
        Err(error) => return Err(error).with_context(|| format!("run {program}")),
    };
    if !status.success() {
        bail!("{program} {} failed: {status}", args.join(" "));
    }
    Ok(())
}

/// Remove the man pages, the completions, the package inputs, the mdBook
/// output and rustdoc's (through `cargo clean --doc`, as Cargo owns its
/// target directory).
fn clean(root: &Path) -> Result<()> {
    for dir in [MAN_DIR, COMPLETIONS_DIR, HELPER_DIR, SCRIPTS_DIR, BOOK_DIR] {
        let dir = root.join(dir);
        remove_directory(&dir)?;
        remove_directory(&staging_of(&dir)?)?;
        println!("removed {}", dir.display());
    }
    run(root, CARGO, &["clean", "--doc"])
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The display names of `command` and of every subcommand it does not
    /// hide, at every depth: the pages there are to be.
    fn documented(command: &clap::Command, names: &mut Vec<String>) {
        names.push(
            command
                .get_display_name()
                .unwrap_or_else(|| command.get_name())
                .to_owned(),
        );
        for subcommand in command.get_subcommands().filter(|s| !s.is_hide_set()) {
            documented(subcommand, names);
        }
    }

    fn file_names(dir: &Path) -> Vec<String> {
        entries(dir)
            .unwrap()
            .iter()
            .map(|path| path.file_name().unwrap().to_string_lossy().into_owned())
            .collect()
    }

    /// The command and every subcommand it shows have one page each, and
    /// there is no other page: every page a page names exists.
    #[test]
    fn every_documented_command_has_one_page_and_there_is_no_other() {
        let scratch = tempfile::tempdir().unwrap();
        let out = scratch.path().join("man");
        man(&out).unwrap();

        let mut command = sesame_command().disable_help_subcommand(true);
        command.build();
        let mut expected = Vec::new();
        documented(&command, &mut expected);
        let mut expected: Vec<String> = expected
            .into_iter()
            .map(|name| format!("{name}.1.gz"))
            .collect();
        expected.sort();

        assert!(expected.len() > 1, "the command has subcommands");
        assert_eq!(file_names(&out), expected);
    }

    /// Two runs write the same bytes, and no gzip header records a time.
    #[test]
    fn a_run_writes_the_same_bytes_as_the_run_before() {
        let scratch = tempfile::tempdir().unwrap();
        let first = scratch.path().join("first");
        let second = scratch.path().join("second");
        man(&first).unwrap();
        man(&second).unwrap();

        assert_eq!(file_names(&first), file_names(&second));
        for name in file_names(&first) {
            let one = fs::read(first.join(&name)).unwrap();
            let other = fs::read(second.join(&name)).unwrap();
            assert_eq!(one, other, "{name}");
            assert_eq!(
                one.get(4..8),
                Some(&[0_u8; 4][..]),
                "{name}'s gzip time stamp"
            );
        }
    }

    /// A page an earlier run left, for a command since removed, is gone.
    #[test]
    fn a_page_an_earlier_run_left_is_gone() {
        let scratch = tempfile::tempdir().unwrap();
        let out = scratch.path().join("man");
        fs::create_dir_all(&out).unwrap();
        fs::write(out.join("sesame-retired.1.gz"), b"stale").unwrap();

        man(&out).unwrap();

        assert!(!out.join("sesame-retired.1.gz").exists());
        assert!(out.join("sesame.1.gz").exists());
        assert!(!staging_of(&out).unwrap().exists());
    }

    /// A run that fails leaves what was there as it was.
    #[test]
    fn a_failed_run_leaves_the_earlier_output_as_it_was() {
        let scratch = tempfile::tempdir().unwrap();
        let out = scratch.path().join("man");
        fs::create_dir_all(&out).unwrap();
        fs::write(out.join("sesame.1.gz"), b"earlier").unwrap();

        let failed = replace_directory(&out, |_| bail!("rendering failed"));

        assert!(failed.is_err());
        assert_eq!(fs::read(out.join("sesame.1.gz")).unwrap(), b"earlier");
    }

    /// Each shell's completions are written under the name its shell loads.
    #[test]
    fn every_shell_has_its_completions() {
        let scratch = tempfile::tempdir().unwrap();
        let out = scratch.path().join("completions");
        completions(&out).unwrap();

        assert_eq!(
            file_names(&out),
            [
                "_sesame",
                "_sesame.ps1",
                "sesame.bash",
                "sesame.elv",
                "sesame.fish",
                "sesame.nu"
            ]
        );
    }

    /// The root is the directory holding the workspace manifest.
    #[test]
    fn the_workspace_root_holds_the_workspace_manifest() {
        let root = workspace_root().unwrap();
        let manifest = fs::read_to_string(root.join("Cargo.toml")).unwrap();
        assert!(manifest.contains("[workspace]"));
        assert!(manifest.contains("\"crates/xtask\""));
    }
}
