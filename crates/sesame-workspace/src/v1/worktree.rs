//! Linked worktrees of the layout's repositories.
//!
//! A worktree is placed beside its repository, at
//! `{root}/{user}/{server}/{namespace...}/{repo}.worktrees/{name}`:
//! - its path is computed from the repository and the name, so no operation
//!   here walks the workspace, whatever the number of repositories in it;
//! - it is outside the repository's working tree, so neither the
//!   repository's status nor a build in it sees the worktree;
//! - every worktree of one repository is in one directory, which discovery
//!   attributes to that repository (`WorkspaceKind::Worktree`).
//!
//! gix adds and removes worktrees: it holds that a branch is checked out
//! once, undoes a failed checkout, and refuses to remove changes or a
//! locked worktree. libgit2 creates the branch and its upstream.

use std::path::{Path, PathBuf};

use sesame_config::v1::WorkspaceConfig;
use sesame_workspace_types::v1::{WorkspaceCoordinate, WorkspaceKind, WorktreeDir};

use crate::v1::WorkspaceError;
use crate::v1::config::WorkspaceLayout;
use crate::v1::git::{GitMarker, MissingFilter, causes, filter, git_marker};

/// A repository of the layout whose worktrees are worked on.
#[derive(Debug, Clone)]
pub struct WorktreeRepository {
    coordinate: WorkspaceCoordinate,
    /// The repository's main working tree.
    path: PathBuf,
}

impl WorktreeRepository {
    /// The repository `argument` names: a path (absolute, or starting with
    /// `.`) in the repository or one of its worktrees, or a remote as
    /// `sesame workspace clone` takes it (`org/repo`, `server/org/repo`, a
    /// URL). The form alone decides which; the filesystem is not consulted.
    ///
    /// # Errors
    ///
    /// The [`Self::containing`] errors for a path; the
    /// `convention::parse_clone_input` errors for a remote, and
    /// `WorkspaceError::PathValidation` when the remote is no regular
    /// repository or is not cloned.
    pub fn named(
        layout: &WorkspaceLayout,
        config: &WorkspaceConfig,
        argument: &str,
    ) -> Result<Self, WorkspaceError> {
        if Path::new(argument).is_absolute() || argument.starts_with('.') {
            return Self::containing(layout, Path::new(argument));
        }
        let input = crate::v1::convention::parse_clone_input(
            argument,
            &config.settings.default_server.to_string(),
            config.settings.transport,
            &config.settings.workspace_repo,
        )?;
        Self::at(layout, input.coordinate)
    }

    /// The repository whose working tree, or a worktree of which, contains
    /// `path`.
    ///
    /// # Errors
    ///
    /// `WorkspaceError::PathValidation` when no repository contains `path`,
    /// or the repository is a workspace repository;
    /// `WorkspaceError::NotInWorkspace` when it is outside the layout; the
    /// `convention::parse_path` errors.
    pub fn containing(layout: &WorkspaceLayout, path: &Path) -> Result<Self, WorkspaceError> {
        let physical = std::fs::canonicalize(path).map_err(|e| WorkspaceError::io_at(path, e))?;
        let mut root = None;
        for directory in physical.ancestors() {
            if git_marker(directory)?.is_repository_root() {
                root = Some(directory);
                break;
            }
        }
        let root = root.ok_or_else(|| {
            WorkspaceError::PathValidation(format!(
                "{} is in no git repository; name one with --repo",
                path.display()
            ))
        })?;
        let parsed = crate::v1::convention::parse_path(&layout.root, root)?;
        let coordinate = parsed.repository().ok_or_else(|| no_worktrees(root))?;
        Self::at(layout, coordinate)
    }

    fn at(
        layout: &WorkspaceLayout,
        coordinate: WorkspaceCoordinate,
    ) -> Result<Self, WorkspaceError> {
        let path = layout.checked_path(&coordinate)?;
        if !matches!(coordinate.kind(), WorkspaceKind::Repository(_)) {
            return Err(no_worktrees(&path));
        }
        match git_marker(&path) {
            Ok(GitMarker::Repository) => Ok(Self { coordinate, path }),
            Ok(_) => Err(WorkspaceError::PathValidation(format!(
                "{} is not a repository; clone it with: sesame workspace clone",
                path.display()
            ))),
            Err(e) => Err(e),
        }
    }

    /// The repository's main working tree.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The path of the worktree `name`, whether or not it exists.
    ///
    /// # Errors
    ///
    /// The `WorkspaceLayout::checked_path` errors.
    fn worktree_path(
        &self,
        layout: &WorkspaceLayout,
        name: &WorktreeDir,
    ) -> Result<PathBuf, WorkspaceError> {
        let coordinate = self
            .coordinate
            .with_worktree(name.clone())
            .ok_or_else(|| no_worktrees(&self.path))?;
        layout.checked_path(&coordinate)
    }

    /// The repository, with a committer for the new worktree's reflog where
    /// the user has configured none: the one gix gives a clone. It is an
    /// option of the opening because gix opens the worktree with the same
    /// options, not with this repository's configuration in memory. gix
    /// reads the fallback keys after every configured identity.
    fn open(&self) -> Result<gix::Repository, WorkspaceError> {
        self.open_with(Vec::new())
    }

    /// [`Self::open`], with every content filter whose program is not
    /// installed replaced by its stand-in, here and in the worktrees gix
    /// opens from the repository; and those filters.
    fn open_for_files(&self) -> Result<(gix::Repository, Vec<MissingFilter>), WorkspaceError> {
        let repo = self.open()?;
        let (missing, stand_ins) =
            filter::find_missing(&repo).map_err(|e| git_error(&self.path, &causes(&e)))?;
        if missing.is_empty() {
            return Ok((repo, missing));
        }
        Ok((self.open_with(stand_ins)?, missing))
    }

    fn open_with(&self, mut overrides: Vec<String>) -> Result<gix::Repository, WorkspaceError> {
        overrides.extend(
            [
                "gitoxide.committer.nameFallback=no name configured",
                "gitoxide.committer.emailFallback=noEmailAvailable@example.com",
            ]
            .map(String::from),
        );
        gix::open::Options::default()
            .config_overrides(overrides)
            .open(&self.path)
            .map_err(|e| git_error(&self.path, &causes(&e)))
    }
}

/// The refusal of a workspace repository: the directory beside it is
/// another organization's.
fn no_worktrees(path: &Path) -> WorkspaceError {
    WorkspaceError::PathValidation(format!(
        "{} is an organization's directory; only a repository in it has worktrees",
        path.display()
    ))
}

/// What a new worktree checks out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Checkout<'a> {
    /// The branch of this name: the local branch when it exists, else a new
    /// one. A new branch starts at `from`; without it, at `origin`'s branch
    /// of the same name, which it then tracks, or else at `origin`'s default
    /// branch, or HEAD when `origin` states none.
    Branch {
        name: &'a str,
        from: Option<&'a str>,
    },
    /// The commit of this revision, on no branch.
    Detached { revision: &'a str },
}

impl Checkout<'_> {
    fn revision(&self) -> &str {
        match self {
            Self::Branch { name, .. } => name,
            Self::Detached { revision } => revision,
        }
    }
}

/// What a worktree was added on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AddedHead {
    /// A local branch that existed.
    ExistingBranch { name: String },
    /// A branch created for the worktree.
    NewBranch {
        name: String,
        /// The revision it starts at.
        start: String,
        /// Whether it tracks `start`, a branch of `origin`.
        tracks: bool,
    },
    /// A commit, on no branch.
    Detached { commit: String },
}

/// An added worktree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Added {
    pub path: PathBuf,
    pub head: AddedHead,
}

/// Add a worktree of `repository` for `checkout`, in the directory `name`,
/// or in the one its branch or revision gives
/// (`WorktreeDir::from_revision`).
///
/// A failure leaves neither the worktree nor a branch created for it.
///
/// # Errors
///
/// - `WorkspaceError::PathValidation` when the directory is taken, no
///   directory name can be made of the revision, or the branch name is not
///   one to create.
/// - `WorkspaceError::GitError` when the revision does not exist, the
///   branch is checked out in another worktree, or the checkout fails; it
///   names the program of a content filter that is not installed.
pub fn add(
    layout: &WorkspaceLayout,
    repository: &WorktreeRepository,
    checkout: Checkout<'_>,
    name: Option<WorktreeDir>,
) -> Result<Added, WorkspaceError> {
    let revision = checkout.revision();
    let name = match name {
        Some(name) => name,
        None => WorktreeDir::from_revision(revision).map_err(|e| {
            WorkspaceError::PathValidation(format!(
                "no worktree directory can be named after {revision:?} ({e}); pass --name"
            ))
        })?,
    };
    let path = repository.worktree_path(layout, &name)?;
    match std::fs::symlink_metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(WorkspaceError::io_at(&path, e)),
        Ok(_) => {
            return Err(WorkspaceError::PathValidation(format!(
                "{} exists; pass --name to place the worktree elsewhere",
                path.display()
            )));
        }
    }

    let git =
        git2::Repository::open(&repository.path).map_err(|e| git_error(&repository.path, &e))?;
    let (head, added) = resolve_head(&git, checkout)?;
    let result = repository.open_for_files().and_then(|(repo, missing)| {
        repo.add_worktree(
            &path,
            head,
            gix::progress::Discard,
            &gix::interrupt::IS_INTERRUPTED,
        )
        .map_err(|e| files_error(&missing, &path, &e))
    });
    if let Err(e) = result {
        let mut undo = Vec::new();
        if let AddedHead::NewBranch { name, .. } = &added
            && let Err(e) = git
                .find_branch(name, git2::BranchType::Local)
                .and_then(|mut branch| branch.delete())
        {
            undo.push(format!("branch {name} remains: {e}"));
        }
        if let Err(e) = remove_empty_parent(&path) {
            undo.push(e.to_string());
        }
        return Err(if undo.is_empty() {
            e
        } else {
            WorkspaceError::GitError(format!("{e}\nadditionally, {}", undo.join("; ")))
        });
    }
    Ok(Added { path, head: added })
}

/// Resolve `checkout` in `git` to the HEAD of the new worktree, creating the
/// branch it names when there is none.
fn resolve_head(
    git: &git2::Repository,
    checkout: Checkout<'_>,
) -> Result<(gix::worktree::add::Head, AddedHead), WorkspaceError> {
    use gix::worktree::add::Head;

    let (name, from) = match checkout {
        Checkout::Detached { revision } => {
            let commit = commit_of(git, revision)?.id().to_string();
            let id = gix::ObjectId::from_hex(commit.as_bytes())
                .map_err(|e| WorkspaceError::GitError(format!("{commit}: {e}")))?;
            return Ok((Head::Detached(id), AddedHead::Detached { commit }));
        }
        Checkout::Branch { name, from } => (name, from),
    };
    let full_name = gix::refs::FullName::try_from(format!("refs/heads/{name}"))
        .map_err(|e| WorkspaceError::PathValidation(format!("branch name {name:?}: {e}")))?;

    let error = |e: &git2::Error| WorkspaceError::GitError(format!("branch {name}: {e}"));
    match git.find_branch(name, git2::BranchType::Local) {
        Ok(_) if from.is_some() => {
            return Err(WorkspaceError::PathValidation(format!(
                "branch {name} exists; --from is where a new branch starts"
            )));
        }
        Ok(_) => {
            let name = name.to_owned();
            return Ok((
                Head::Attached(full_name),
                AddedHead::ExistingBranch { name },
            ));
        }
        Err(e) if e.code() == git2::ErrorCode::NotFound => {}
        Err(e) => return Err(error(&e)),
    }
    // `origin/main` names what `main` tracks, not a branch to create.
    if exists(git, &format!("refs/remotes/{name}"))? {
        let local = name.split_once('/').map_or(name, |(_, local)| local);
        return Err(WorkspaceError::PathValidation(format!(
            "{name} is a remote's branch; name the local branch ({local}), or pass --detach"
        )));
    }

    let tracked = format!("origin/{name}");
    let (start, tracks) = match from {
        Some(from) => (from.to_owned(), false),
        None if exists(git, &format!("refs/remotes/{tracked}"))? => (tracked, true),
        None if exists(git, "refs/remotes/origin/HEAD")? => ("origin/HEAD".to_owned(), false),
        None => ("HEAD".to_owned(), false),
    };
    let commit = commit_of(git, &start)?;
    let mut branch = git.branch(name, &commit, false).map_err(|e| error(&e))?;
    if tracks && let Err(e) = branch.set_upstream(Some(&start)) {
        let undone = branch.delete();
        return Err(match undone {
            Ok(()) => error(&e),
            Err(undo) => WorkspaceError::GitError(format!(
                "branch {name}: {e}\nadditionally, the branch remains: {undo}"
            )),
        });
    }
    let added = AddedHead::NewBranch {
        name: name.to_owned(),
        start,
        tracks,
    };
    Ok((Head::Attached(full_name), added))
}

fn exists(git: &git2::Repository, reference: &str) -> Result<bool, WorkspaceError> {
    match git.find_reference(reference) {
        Ok(_) => Ok(true),
        Err(e) if e.code() == git2::ErrorCode::NotFound => Ok(false),
        // A name that cannot be a reference names none.
        Err(e) if e.code() == git2::ErrorCode::InvalidSpec => Ok(false),
        Err(e) => Err(WorkspaceError::GitError(format!("{reference}: {e}"))),
    }
}

fn commit_of<'repo>(
    git: &'repo git2::Repository,
    revision: &str,
) -> Result<git2::Commit<'repo>, WorkspaceError> {
    git.revparse_single(revision)
        .and_then(|object| object.peel_to_commit())
        .map_err(|e| WorkspaceError::GitError(format!("revision {revision}: {e}")))
}

/// A linked worktree of a repository, wherever it is.
#[derive(Debug, Clone, serde::Serialize)]
pub struct WorktreeRecord {
    /// The checkout, which may be missing (`prunable`).
    pub path: String,
    /// Its directory in the repository's worktrees directory; omitted for a
    /// worktree elsewhere.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<WorktreeDir>,
    /// The branch checked out; omitted for a detached HEAD.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub commit: Option<String>,
    /// Whether removal is refused until the worktree is unlocked.
    pub locked: bool,
    /// Whether the checkout is gone, leaving only its registration.
    pub prunable: bool,
}

/// Every linked worktree registered with `repository`, sorted by path,
/// including ones outside its worktrees directory.
///
/// # Errors
///
/// `WorkspaceError::GitError` when the registrations, or one's checkout
/// location or HEAD, cannot be read.
pub fn list(
    layout: &WorkspaceLayout,
    repository: &WorktreeRepository,
) -> Result<Vec<WorktreeRecord>, WorkspaceError> {
    let repo = repository.open()?;
    let error = |e: &gix::Error| git_error(&repository.path, &causes(e));
    let mut records = Vec::new();
    for proxy in repo.worktrees().map_err(|e| error(&e))? {
        let path = proxy.base().map_err(|e| error(&e))?;
        let name = path
            .file_name()
            .and_then(std::ffi::OsStr::to_str)
            .and_then(|name| WorktreeDir::parse(name).ok());
        let name = match name {
            Some(name) if repository.worktree_path(layout, &name)? == path => Some(name),
            _ => None,
        };
        let (locked, prunable) = (proxy.is_locked(), proxy.is_prunable());
        let linked = proxy
            .into_repo_with_possibly_inaccessible_worktree()
            .map_err(|e| error(&e))?;
        records.push(WorktreeRecord {
            path: path.display().to_string(),
            name,
            branch: linked
                .head_name()
                .map_err(|e| error(&e))?
                .map(|branch| branch.shorten().to_string()),
            commit: linked
                .head()
                .map_err(|e| error(&e))?
                .id()
                .map(|id| id.to_hex_with_len(7).to_string()),
            locked,
            prunable,
        });
    }
    records.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(records)
}

/// What removal may destroy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoveForce {
    /// Nothing: a worktree with changes, untracked files or initialized
    /// submodules, or a locked one, is refused.
    Never,
    /// Changes, untracked files and submodules; a locked worktree is refused.
    DiscardChanges,
    /// Those, and a locked worktree.
    OverrideLock,
}

/// Remove the worktree `name` of `repository`: its checkout and its
/// registration, or the registration alone when the checkout is gone. Its
/// branch is kept. The repository's worktrees directory is removed with the
/// last worktree in it.
///
/// Returns the path removed.
///
/// # Errors
///
/// `WorkspaceError::GitError` when there is no such worktree, `force` does
/// not cover what it holds, its status cannot be read (a content filter
/// that is not installed is named), or the removal fails.
pub fn remove(
    layout: &WorkspaceLayout,
    repository: &WorktreeRepository,
    name: &WorktreeDir,
    force: RemoveForce,
) -> Result<PathBuf, WorkspaceError> {
    use gix::worktree::remove::Force;
    let path = repository.worktree_path(layout, name)?;
    let force = match force {
        RemoveForce::Never => Force::Never,
        RemoveForce::DiscardChanges => Force::DiscardChanges,
        RemoveForce::OverrideLock => Force::OverrideLock,
    };
    let (repo, missing) = repository.open_for_files()?;
    repo.remove_worktree(&path, force, gix::progress::Discard)
        .map_err(|e| files_error(&missing, &path, &e))?;
    remove_empty_parent(&path)?;
    Ok(path)
}

/// Remove the worktrees directory above `worktree` when nothing is in it.
fn remove_empty_parent(worktree: &Path) -> Result<(), WorkspaceError> {
    use std::io::ErrorKind::{DirectoryNotEmpty, NotFound};
    let Some(parent) = worktree.parent() else {
        return Ok(());
    };
    match std::fs::remove_dir(parent) {
        Ok(()) => Ok(()),
        Err(e) if matches!(e.kind(), DirectoryNotEmpty | NotFound) => Ok(()),
        Err(e) => Err(WorkspaceError::io_at(parent, e)),
    }
}

fn git_error(path: &Path, error: &dyn std::fmt::Display) -> WorkspaceError {
    WorkspaceError::GitError(format!("{}: {error}", path.display()))
}

/// The failure of checking out, or reading, the files of the worktree at
/// `path`: the filter of `missing` whose stand-in failed, else its causes.
fn files_error(missing: &[MissingFilter], path: &Path, error: &gix::Error) -> WorkspaceError {
    let causes = causes(error);
    match filter::failed(missing, &causes) {
        Some(filter) => git_error(path, filter),
        None => git_error(path, &causes),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v1::git::marker::test_repos;
    use sesame_workspace_types::v1::WorkspaceUser;

    struct Fixture {
        _dir: tempfile::TempDir,
        layout: WorkspaceLayout,
        repository: WorktreeRepository,
    }

    impl Fixture {
        /// `github.com/org/app` with one commit.
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let layout =
                WorkspaceLayout::new(dir.path(), WorkspaceUser::new("user").unwrap()).unwrap();
            let path = layout.user_dir().join("github.com/org/app");
            test_repos::init(&path);
            let repository = WorktreeRepository::containing(&layout, &path).unwrap();
            Self {
                _dir: dir,
                layout,
                repository,
            }
        }

        fn git(&self) -> git2::Repository {
            git2::Repository::open(self.repository.path()).unwrap()
        }

        fn worktrees(&self) -> PathBuf {
            self.layout.user_dir().join("github.com/org/app.worktrees")
        }

        fn add(&self, checkout: Checkout<'_>) -> Result<Added, WorkspaceError> {
            add(&self.layout, &self.repository, checkout, None)
        }

        fn remove(&self, name: &str, force: RemoveForce) -> Result<PathBuf, WorkspaceError> {
            let name = WorktreeDir::parse(name).unwrap();
            remove(&self.layout, &self.repository, &name, force)
        }
    }

    fn branch(name: &str) -> Checkout<'_> {
        Checkout::Branch { name, from: None }
    }

    #[test]
    fn a_new_branch_is_checked_out_beside_the_repository() {
        let fixture = Fixture::new();
        let added = fixture.add(branch("alice/Fix-Login")).unwrap();
        assert_eq!(added.path, fixture.worktrees().join("alice-fix-login"));
        assert_eq!(
            added.head,
            AddedHead::NewBranch {
                name: "alice/Fix-Login".into(),
                start: "HEAD".into(),
                tracks: false
            }
        );
        let head = git2::Repository::open(&added.path).unwrap();
        assert_eq!(head.head().unwrap().shorthand().unwrap(), "alice/Fix-Login");
    }

    #[test]
    fn a_branch_of_origin_is_tracked_and_the_default_branch_is_the_start() {
        let fixture = Fixture::new();
        let git = fixture.git();
        git.remote("origin", "https://example.invalid/org/app")
            .unwrap();
        let tip = git.head().unwrap().target().unwrap();
        for reference in ["refs/remotes/origin/main", "refs/remotes/origin/topic"] {
            git.reference(reference, tip, true, "test").unwrap();
        }
        git.reference_symbolic(
            "refs/remotes/origin/HEAD",
            "refs/remotes/origin/main",
            true,
            "test",
        )
        .unwrap();

        let tracked = fixture.add(branch("topic")).unwrap();
        assert!(matches!(
            tracked.head,
            AddedHead::NewBranch { tracks: true, ref start, .. } if start == "origin/topic"
        ));
        let local = git.find_branch("topic", git2::BranchType::Local).unwrap();
        assert_eq!(local.upstream().unwrap().name().unwrap(), "origin/topic");

        let new = fixture.add(branch("new")).unwrap();
        assert!(matches!(
            new.head,
            AddedHead::NewBranch { tracks: false, ref start, .. } if start == "origin/HEAD"
        ));
        let refused = fixture.add(branch("origin/topic")).unwrap_err();
        assert!(refused.to_string().contains("(topic)"), "{refused}");
    }

    #[test]
    fn a_detached_worktree_is_on_no_branch() {
        let fixture = Fixture::new();
        let added = fixture
            .add(Checkout::Detached { revision: "HEAD" })
            .unwrap();
        assert_eq!(added.path, fixture.worktrees().join("head"));
        assert!(
            git2::Repository::open(&added.path)
                .unwrap()
                .head_detached()
                .unwrap()
        );
    }

    #[test]
    fn a_taken_directory_is_refused_and_another_name_is_accepted() {
        let fixture = Fixture::new();
        fixture.add(branch("a/b")).unwrap();
        let refused = fixture.add(branch("a-b")).unwrap_err();
        assert!(refused.to_string().contains("--name"), "{refused}");
        assert!(
            fixture
                .git()
                .find_branch("a-b", git2::BranchType::Local)
                .is_err()
        );
        let added = add(
            &fixture.layout,
            &fixture.repository,
            branch("a-b"),
            Some(WorktreeDir::parse("other").unwrap()),
        )
        .unwrap();
        assert_eq!(added.path, fixture.worktrees().join("other"));
    }

    #[test]
    fn a_failure_leaves_nothing() {
        let fixture = Fixture::new();
        let current = fixture
            .git()
            .head()
            .unwrap()
            .shorthand()
            .unwrap()
            .to_owned();
        assert!(
            fixture.add(branch(&current)).is_err(),
            "checked out already"
        );
        assert!(
            fixture
                .add(Checkout::Branch {
                    name: "new",
                    from: Some("absent")
                })
                .is_err()
        );
        assert!(
            fixture
                .git()
                .find_branch("new", git2::BranchType::Local)
                .is_err()
        );
        assert!(!fixture.worktrees().exists());
    }

    #[test]
    fn a_missing_filter_program_is_named_only_when_it_is_the_cause() {
        let fixture = Fixture::new();
        let git = fixture.git();
        let mut config = git.config().unwrap();
        // The program's name is in the repository's path, `org/app`.
        config.set_str("filter.absent.process", "org run").unwrap();
        config.set_bool("filter.absent.required", true).unwrap();
        let current = git.head().unwrap().shorthand().unwrap().to_owned();
        let refused = fixture.add(branch(&current)).unwrap_err().to_string();
        assert!(refused.contains("is checked out in"), "{refused}");

        let root = fixture.repository.path();
        std::fs::write(root.join(".gitattributes"), "*.bin filter=absent\n").unwrap();
        std::fs::write(root.join("data.bin"), "content\n").unwrap();
        let mut builder = git.treebuilder(None).unwrap();
        for name in [".gitattributes", "data.bin"] {
            let blob = git.blob_path(&root.join(name)).unwrap();
            builder.insert(name, blob, 0o100_644).unwrap();
        }
        let tree = git.find_tree(builder.write().unwrap()).unwrap();
        let author = git2::Signature::now("alice", "alice@example.invalid").unwrap();
        let parent = git.head().unwrap().peel_to_commit().unwrap();
        git.commit(Some("HEAD"), &author, &author, "bin", &tree, &[&parent])
            .unwrap();

        let failed = fixture.add(branch("fix")).unwrap_err().to_string();
        assert!(
            failed.ends_with("org (content filter 'absent') is not installed"),
            "{failed}"
        );
        assert!(git.find_branch("fix", git2::BranchType::Local).is_err());
        assert!(!fixture.worktrees().exists());
    }

    #[test]
    fn a_start_is_for_a_new_branch_only() {
        let fixture = Fixture::new();
        let git = fixture.git();
        let commit = git.head().unwrap().peel_to_commit().unwrap();
        git.branch("old", &commit, false).unwrap();
        let refused = fixture
            .add(Checkout::Branch {
                name: "old",
                from: Some("HEAD"),
            })
            .unwrap_err();
        assert!(refused.to_string().contains("--from"), "{refused}");
        assert_eq!(
            fixture.add(branch("old")).unwrap().head,
            AddedHead::ExistingBranch { name: "old".into() }
        );
    }

    #[test]
    fn removal_refuses_changes_and_keeps_the_branch() {
        let fixture = Fixture::new();
        let added = fixture.add(branch("fix")).unwrap();
        std::fs::write(added.path.join("work.txt"), "unsaved").unwrap();
        assert!(fixture.remove("fix", RemoveForce::Never).is_err());
        assert!(added.path.join("work.txt").is_file());

        assert_eq!(
            fixture.remove("fix", RemoveForce::DiscardChanges).unwrap(),
            added.path
        );
        assert!(!fixture.worktrees().exists(), "the last one was removed");
        fixture
            .git()
            .find_branch("fix", git2::BranchType::Local)
            .unwrap();
        assert!(fixture.remove("fix", RemoveForce::Never).is_err());
    }

    #[test]
    fn a_locked_worktree_takes_the_override() {
        let fixture = Fixture::new();
        fixture.add(branch("fix")).unwrap();
        fixture
            .git()
            .find_worktree("fix")
            .unwrap()
            .lock(Some("in use"))
            .unwrap();
        assert!(fixture.remove("fix", RemoveForce::DiscardChanges).is_err());
        fixture.remove("fix", RemoveForce::OverrideLock).unwrap();
    }

    #[test]
    fn worktrees_elsewhere_and_missing_checkouts_are_listed() {
        let fixture = Fixture::new();
        let placed = fixture.add(branch("fix")).unwrap();
        let elsewhere = fixture.layout.user_dir().join("elsewhere");
        test_repos::add_worktree(&fixture.git(), "elsewhere", &elsewhere);
        std::fs::remove_dir_all(&placed.path).unwrap();

        let records = list(&fixture.layout, &fixture.repository).unwrap();
        assert_eq!(records.len(), 2, "{records:?}");
        let find = |path: &Path| {
            records
                .iter()
                .find(|record| Path::new(&record.path) == path)
                .unwrap()
        };
        assert_eq!(
            find(&placed.path).name.as_ref().map(WorktreeDir::as_str),
            Some("fix")
        );
        assert!(find(&placed.path).prunable);
        assert_eq!(find(&placed.path).branch.as_deref(), Some("fix"));
        assert!(find(&elsewhere).name.is_none());
        assert!(!find(&elsewhere).prunable);
        fixture.remove("fix", RemoveForce::Never).unwrap();
    }

    #[test]
    fn a_repository_is_named_by_path_worktree_or_remote() {
        let fixture = Fixture::new();
        let added = fixture.add(branch("fix")).unwrap();
        let inside = added.path.join("src");
        std::fs::create_dir(&inside).unwrap();
        let config = WorkspaceConfig::default();
        for argument in [
            inside.to_str().unwrap(),
            "org/app",
            "github.com/org/app",
            "https://github.com/Org/App.git",
        ] {
            let named = WorktreeRepository::named(&fixture.layout, &config, argument).unwrap();
            assert_eq!(named.path(), fixture.repository.path(), "{argument}");
        }
        for argument in ["org/absent", "org/workspace", "https://github.com/org"] {
            assert!(
                WorktreeRepository::named(&fixture.layout, &config, argument).is_err(),
                "{argument}"
            );
        }
    }
}
