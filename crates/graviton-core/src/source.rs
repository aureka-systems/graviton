//! What to back up.

use std::{io, path::PathBuf, sync::Arc};

/// Input of a backup.
#[derive(Clone)]
pub enum BackupSource {
    /// Files and folders of the local file system.
    Paths(Vec<PathBuf>),
    /// Files that are not reachable as paths, e.g. behind Android's Storage
    /// Access Framework.
    Tree(Arc<dyn SourceTree>),
}

/// A virtual directory tree supplied by the caller.
pub trait SourceTree: Send + Sync {
    /// Name under which the tree appears in snapshots, e.g. `Photos`. Backups
    /// with the same name continue each other. Must not contain `/`.
    fn name(&self) -> String;

    /// All files. Folders follow from the paths. Order does not matter.
    fn files(&self) -> io::Result<Vec<SourceFile>>;

    /// Open one of the files returned by [`Self::files`]. Called from worker
    /// threads, and only for files that are new or changed.
    fn open(&self, path: &str) -> io::Result<Box<dyn io::Read + Send>>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceFile {
    /// Relative path with `/` as separator, e.g. `2026/beach.jpg`.
    pub path: String,
    pub size: u64,
    /// Modification time in Unix milliseconds. Together with the size it
    /// decides whether a file is read again.
    pub modified_ms: i64,
}
