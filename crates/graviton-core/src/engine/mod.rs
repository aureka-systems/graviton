//! The boundary around the backup core (docs/core-layers.md section 2).
//!
//! No type of the backup core crosses [`BackupEngine`]. Replacing rustic means
//! writing another implementation of this trait.

pub mod rustic;

use std::{io::Write, path::Path, sync::Arc};

use zeroize::Zeroizing;

use crate::{Result, progress::Progress, source::BackupSource, store::ObjectStore};

/// 32-byte identifier of the engine. For rustic these are restic's SHA-256 ids.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EngineId(pub [u8; 32]);

impl std::fmt::Display for EngineId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&hex::encode(self.0))
    }
}

impl std::fmt::Debug for EngineId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&hex::encode(&self.0[..6]))
    }
}

/// Snapshot plus the root of its tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SnapshotRef {
    pub snapshot: EngineId,
    pub tree: EngineId,
}

/// Secret that opens an engine repository. For rustic the 64-byte master key.
pub type EngineSecret = Zeroizing<Vec<u8>>;

#[derive(Debug, Clone, Default)]
pub struct BackupOptions {
    /// Shown with the snapshot, usually the device name.
    pub host: String,
    /// Glob patterns of files to leave out. Only for path sources.
    pub exclude: Vec<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BackupStats {
    pub files_new: u64,
    pub files_changed: u64,
    pub files_unchanged: u64,
    /// Size of all files in the snapshot.
    pub total_bytes: u64,
    /// Bytes added after deduplication and compression, before erasure coding.
    pub added_bytes: u64,
    /// Files that could not be read and are missing in the snapshot.
    pub unreadable_files: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotInfo {
    pub id: SnapshotRef,
    pub time_ms: i64,
    pub host: String,
    pub paths: Vec<String>,
    pub stats: BackupStats,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    File,
    Dir,
    Symlink,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirEntry {
    pub name: String,
    pub kind: EntryKind,
    pub size: u64,
    pub modified_ms: Option<i64>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RestoreStats {
    pub files_restored: u64,
    /// Files that were already there with the right content.
    pub files_unchanged: u64,
    pub bytes_restored: u64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PruneStats {
    pub snapshots_removed: u64,
}

/// A content-addressed backup core working on an [`ObjectStore`].
///
/// Paths inside a snapshot are strings with `/` as separator. The empty string
/// is the root.
pub trait BackupEngine: Send + Sync {
    /// Back up `source`. Files that did not change since the newest snapshot of
    /// the same source and host are not read again.
    fn backup(
        &self,
        source: &BackupSource,
        options: &BackupOptions,
        progress: &Arc<dyn Progress>,
    ) -> Result<SnapshotInfo>;

    fn snapshots(&self) -> Result<Vec<SnapshotInfo>>;

    /// List one directory of a snapshot.
    fn list_dir(&self, snapshot: &SnapshotRef, path: &str) -> Result<Vec<DirEntry>>;

    /// Restore into the directory `target`. Each selected file or folder is
    /// placed directly in `target` under its own name. An empty `selection`
    /// restores the whole tree with its full paths. Existing files with other
    /// content are overwritten, additional files in `target` stay.
    fn restore(
        &self,
        snapshot: &SnapshotRef,
        selection: &[String],
        target: &Path,
        progress: &Arc<dyn Progress>,
    ) -> Result<RestoreStats>;

    /// Write the content of a single file to `out`.
    fn read_file(&self, snapshot: &SnapshotRef, path: &str, out: &mut dyn Write) -> Result<()>;

    /// Forget all snapshots except `keep` and drop data nobody needs. Removal
    /// ends up as [`ObjectStore::tombstone`], never as an immediate delete.
    fn prune(&self, keep: &[SnapshotRef], progress: &Arc<dyn Progress>) -> Result<PruneStats>;

    /// Consistency check of the engine's own structures. With `read_data` all
    /// content is fetched and verified. Returns descriptions of the problems.
    fn check(&self, read_data: bool, progress: &Arc<dyn Progress>) -> Result<Vec<String>>;
}

/// Creates and opens engine repositories.
pub trait EngineFactory: Send + Sync {
    /// Create a repository in `store`. `escape_hatch` is the password with which
    /// stock tools can open it (key-hierarchy.md section 4).
    fn init(
        &self,
        store: Arc<dyn ObjectStore>,
        escape_hatch: &str,
    ) -> Result<(Box<dyn BackupEngine>, EngineSecret)>;

    fn open(
        &self,
        store: Arc<dyn ObjectStore>,
        secret: &EngineSecret,
    ) -> Result<Box<dyn BackupEngine>>;
}
