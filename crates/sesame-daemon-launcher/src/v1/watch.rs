//! Watching what the catalog is read from: a change to an applications
//! directory (an application installed, removed or updated, an entry
//! edited) or to a directory a `TryExec` program is looked for in (one
//! installed or removed) is a reason to rescan.
//!
//! Each applications directory is watched with its subdirectories, each
//! program directory by itself. Two things stand in for a path that
//! cannot be watched as it is:
//!
//! - A directory that does not exist is watched through its nearest
//!   existing ancestor, whose entries announce its creation
//!   (`sesame_config::v1::watch_target`).
//! - A watch is on the directory a path leads to. Where the path passes
//!   through a symbolic link (a Nix profile's `share`), the link's own
//!   directory is watched too, and that of each link its target passes
//!   through: retargeting any of them is a change (`links`).
//!
//! Such a stand-in directory holds unrelated files; only an event naming
//! a watched path, something inside one, or something a watched path lies
//! under counts. Reads and access-time updates are not changes
//! (`sesame_config::v1::is_content_event`). The watches are renewed before every
//! rescan, so a directory created since is watched itself and a change
//! during the scan is not lost.
//!
//! A change is held until it is taken: [`CatalogWatch::changed`] may be
//! dropped at any await and called again without losing one.

use sesame_config::v1::notify::{self, RecommendedWatcher, RecursiveMode, Watcher};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::time::Instant;

/// How long changes settle before one rescan covers them all: an install
/// writes many files.
const SETTLE: Duration = Duration::from_millis(500);

/// The most symbolic links followed from one watched path (the kernel's
/// own limit for one path resolution).
const MAX_LINKS: usize = 40;

/// What a catalog scan reads, to watch.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Watched {
    /// The applications directories, watched with their subdirectories.
    pub trees: Vec<PathBuf>,
    /// The directories programs are looked for in, each watched by itself.
    pub dirs: Vec<PathBuf>,
}

/// A watch of the catalog's sources.
pub struct CatalogWatch {
    watcher: Option<RecommendedWatcher>,
    /// The paths whose events count (see the module documentation).
    relevant: Arc<Mutex<BTreeSet<PathBuf>>>,
    changes: tokio::sync::mpsc::Receiver<()>,
    /// When the changes seen so far have settled; `None` with none seen.
    settles_at: Option<Instant>,
}

impl std::fmt::Debug for CatalogWatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CatalogWatch")
            .field("native", &self.watcher.is_some())
            .field("settles_at", &self.settles_at)
            .finish_non_exhaustive()
    }
}

/// The symbolic links the resolution of `path` passes through, each as
/// the path it is found at: those among `path`'s own components, and
/// those among the components of each one's target, up to [`MAX_LINKS`].
fn links(path: &Path) -> Vec<PathBuf> {
    let mut found: Vec<PathBuf> = Vec::new();
    let mut pending = vec![path.to_path_buf()];
    while let Some(path) = pending.pop() {
        let mut prefix = PathBuf::new();
        for component in path.components() {
            prefix.push(component);
            if found.len() >= MAX_LINKS || found.contains(&prefix) {
                continue;
            }
            if let Ok(target) = std::fs::read_link(&prefix) {
                // A relative target is relative to the link's directory.
                pending.push(
                    prefix
                        .parent()
                        .map_or(target.clone(), |dir| dir.join(target)),
                );
                found.push(prefix.clone());
            }
        }
    }
    found
}

/// Whether an event naming `paths` is a change to one of `relevant`: a
/// path is one, inside one, or one lies under it. An event naming no path
/// (the backend lost events) is a change.
fn concerns(paths: &[PathBuf], relevant: &BTreeSet<PathBuf>) -> bool {
    paths.is_empty()
        || paths.iter().any(|path| {
            relevant
                .iter()
                .any(|wanted| path.starts_with(wanted) || wanted.starts_with(path))
        })
}

impl CatalogWatch {
    /// Watch `sources` (see the module documentation). A directory whose
    /// watch cannot be added is logged; without any native watcher the
    /// catalog is scanned once and not again.
    ///
    /// # Panics
    ///
    /// Panics if the watched-path mutex was poisoned by an earlier panic.
    #[must_use]
    pub fn new(sources: &Watched) -> Self {
        let (tx, changes) = tokio::sync::mpsc::channel(1);
        let relevant: Arc<Mutex<BTreeSet<PathBuf>>> = Arc::default();
        let events = Arc::clone(&relevant);
        let created = notify::recommended_watcher(move |event: notify::Result<notify::Event>| {
            match event {
                Ok(event) if !sesame_config::v1::is_content_event(&event) => return,
                Ok(event) => {
                    let relevant = events.lock().expect("lock poisoned");
                    if !event.need_rescan() && !concerns(&event.paths, &relevant) {
                        return;
                    }
                }
                Err(e) => tracing::warn!(error = %e, "catalog watcher error"),
            }
            // A full channel already holds a change covering this one.
            let _ = tx.try_send(());
        });
        let watcher = match created {
            Ok(watcher) => Some(watcher),
            Err(e) => {
                tracing::warn!(error = %e, "no catalog watcher: the catalog is not rescanned");
                None
            }
        };
        let mut watch = Self {
            watcher,
            relevant,
            changes,
            settles_at: None,
        };
        watch.add(&sources.trees, true);
        watch.add(&sources.dirs, false);
        watch
    }

    /// Watch the program directories `dirs` too, each by itself.
    pub fn also(&mut self, dirs: &[PathBuf]) {
        self.add(dirs, false);
    }

    /// Watch each of `dirs` (with its subdirectories for `whole_trees`),
    /// its stand-in while it does not exist, and the directory of each
    /// link its path passes through.
    fn add(&mut self, dirs: &[PathBuf], whole_trees: bool) {
        let Some(watcher) = &mut self.watcher else {
            return;
        };
        let mut paths: BTreeSet<(PathBuf, bool)> = BTreeSet::new();
        let mut relevant = self.relevant.lock().expect("lock poisoned");
        for dir in dirs {
            if !relevant.insert(dir.clone()) {
                continue;
            }
            if let Some(existing) = sesame_config::v1::watch_target(dir) {
                // An ancestor standing in for a missing directory is
                // watched for that directory's creation only.
                let whole_tree = whole_trees && &existing == dir;
                paths.insert((existing, whole_tree));
            }
            for link in links(dir) {
                if let Some(parent) = link.parent() {
                    paths.insert((parent.to_path_buf(), false));
                }
                relevant.insert(link);
            }
        }
        drop(relevant);
        for (path, whole_tree) in paths {
            let mode = if whole_tree {
                RecursiveMode::Recursive
            } else {
                RecursiveMode::NonRecursive
            };
            if let Err(e) = watcher.watch(&path, mode) {
                tracing::warn!(path = %path.display(), error = %e, "directory not watched");
            }
        }
    }

    /// Wait for a change, then for changes to settle. Cancel-safe: a
    /// change seen before the future is dropped is still pending, with its
    /// settle time, for the next call.
    pub async fn changed(&mut self) {
        loop {
            let Some(settles_at) = self.settles_at else {
                if self.changes.recv().await.is_none() {
                    return std::future::pending().await;
                }
                self.settles_at = Some(Instant::now() + SETTLE);
                continue;
            };
            tokio::select! {
                () = tokio::time::sleep_until(settles_at) => {
                    self.settles_at = None;
                    return;
                }
                more = self.changes.recv() => {
                    if more.is_none() {
                        self.settles_at = None;
                        return;
                    }
                    self.settles_at = Some(Instant::now() + SETTLE);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn trees(dir: &Path) -> Watched {
        Watched {
            trees: vec![dir.to_path_buf()],
            dirs: Vec::new(),
        }
    }

    /// Whether `watch` reports a change within `within`.
    async fn changes(watch: &mut CatalogWatch, within: Duration) -> bool {
        tokio::time::timeout(within, watch.changed()).await.is_ok()
    }

    #[tokio::test]
    async fn a_new_entry_wakes_the_watch_once_settled() {
        let root = tempfile::tempdir().unwrap();
        let apps = root.path().join("share/applications");
        let mut watch = CatalogWatch::new(&trees(&apps));
        std::fs::create_dir_all(&apps).unwrap();
        assert!(
            changes(&mut watch, Duration::from_secs(5)).await,
            "the creation of a missing directory is a change"
        );
        let mut watch = CatalogWatch::new(&trees(&apps));
        std::fs::write(apps.join("a.desktop"), "[Desktop Entry]\n").unwrap();
        assert!(
            changes(&mut watch, Duration::from_secs(5)).await,
            "a new entry is a change"
        );
    }

    /// The ancestor standing in for a missing directory holds other
    /// files: writing one of them is no change, creating the directory's
    /// own path is.
    #[tokio::test]
    async fn unrelated_files_beside_a_missing_directory_are_not_changes() {
        let root = tempfile::tempdir().unwrap();
        let apps = root.path().join("flatpak/exports/share/applications");
        let mut watch = CatalogWatch::new(&trees(&apps));
        std::fs::write(root.path().join("recently-used.xbel"), "x").unwrap();
        std::fs::create_dir(root.path().join("unrelated")).unwrap();
        assert!(
            !changes(&mut watch, SETTLE * 3).await,
            "neither is on the way to the applications directory"
        );
        std::fs::create_dir(root.path().join("flatpak")).unwrap();
        assert!(
            changes(&mut watch, Duration::from_secs(5)).await,
            "the first component of the missing path appeared"
        );
    }

    /// A program appearing in a program directory is a change: an entry's
    /// `TryExec` may now be installed. A directory added later is watched
    /// like one given at first.
    #[tokio::test]
    async fn a_new_program_wakes_the_watch() {
        let (bin, opt) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let mut watch = CatalogWatch::new(&Watched {
            trees: Vec::new(),
            dirs: vec![bin.path().to_path_buf()],
        });
        std::fs::write(bin.path().join("tool"), "").unwrap();
        assert!(changes(&mut watch, Duration::from_secs(5)).await);
        std::fs::write(opt.path().join("tool"), "").unwrap();
        assert!(
            !changes(&mut watch, SETTLE * 3).await,
            "a directory nothing is looked for in"
        );
        watch.also(&[opt.path().to_path_buf()]);
        std::fs::write(opt.path().join("other"), "").unwrap();
        assert!(changes(&mut watch, Duration::from_secs(5)).await);
    }

    /// An applications directory reached through a chain of links (a Nix
    /// profile): retargeting a link of the chain is a change, though
    /// nothing in the directory watched before changed; an unrelated file
    /// beside the link is none.
    #[tokio::test]
    async fn retargeting_a_link_on_the_path_is_a_change() {
        use std::os::unix::fs::symlink;
        let root = tempfile::tempdir().unwrap();
        let root = root.path().canonicalize().unwrap();
        for generation in ["gen-1", "gen-2"] {
            std::fs::create_dir_all(root.join(generation).join("share/applications")).unwrap();
        }
        let profiles = root.join("profiles");
        std::fs::create_dir(&profiles).unwrap();
        symlink(root.join("gen-1"), profiles.join("profile")).unwrap();
        // A relative link to a link, as `~/.nix-profile` is.
        symlink("profiles/profile", root.join("current")).unwrap();
        let apps = root.join("current/share/applications");
        assert_eq!(
            links(&apps),
            [root.join("current"), profiles.join("profile")],
            "every link of the chain"
        );
        let mut watch = CatalogWatch::new(&trees(&apps));
        std::fs::write(profiles.join("lock"), "").unwrap();
        assert!(!changes(&mut watch, SETTLE * 3).await, "beside the link");
        symlink(root.join("gen-2"), profiles.join("profile.new")).unwrap();
        std::fs::rename(profiles.join("profile.new"), profiles.join("profile")).unwrap();
        assert!(
            changes(&mut watch, Duration::from_secs(5)).await,
            "the profile now leads to another generation"
        );
    }

    /// The wait is dropped while the change settles (another event won the
    /// daemon's select); the next wait still reports the change.
    #[tokio::test]
    async fn a_change_survives_a_dropped_wait() {
        let apps = tempfile::tempdir().unwrap();
        let mut watch = CatalogWatch::new(&trees(apps.path()));
        std::fs::write(apps.path().join("a.desktop"), "[Desktop Entry]\n").unwrap();
        // Long enough for the event to arrive, shorter than the settling.
        assert!(
            !changes(&mut watch, SETTLE / 2).await,
            "the change is still settling"
        );
        assert!(
            changes(&mut watch, Duration::from_secs(5)).await,
            "the change seen by the dropped wait is still reported"
        );
        assert!(!changes(&mut watch, SETTLE * 2).await, "and reported once");
    }
}
