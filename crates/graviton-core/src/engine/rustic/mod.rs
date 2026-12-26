//! [`BackupEngine`] on top of rustic_core. The only module that uses it.

mod backend;
mod source;

use std::{
    collections::HashSet,
    io::Write,
    panic::{AssertUnwindSafe, catch_unwind},
    path::{Path, PathBuf},
    sync::Arc,
};

use rustic_core::{
    CheckOptions, ConfigOptions, Credentials, Id, KeyOptions, LocalDestination, LsOptions,
    OpenStatus, PathList, PruneOptions, RepairIndexOptions, Repository, RepositoryBackends,
    RepositoryOptions, RestoreOptions, RusticError, SnapshotOptions, WriteBackend,
    repofile::{MasterKey, Node, NodeType, SnapshotFile},
};

use self::backend::{Adapter, ProgressAdapter};
use super::{
    BackupEngine, BackupOptions, BackupStats, DirEntry, EngineFactory, EngineId, EngineSecret,
    EntryKind, PruneStats, RestoreStats, SnapshotInfo, SnapshotRef,
};
use crate::{
    Error, Result,
    progress::{NoProgress, Phase, Progress},
    source::BackupSource,
    store::ObjectStore,
};

/// Length of the engine secret: 32 bytes AES key, 16 + 16 bytes Poly1305 key.
const SECRET_LEN: usize = 64;

pub struct RusticFactory {
    cache_dir: Option<PathBuf>,
}

impl RusticFactory {
    /// Index and snapshot files are cached (encrypted) in `cache_dir`.
    pub fn new(cache_dir: Option<PathBuf>) -> Self {
        Self { cache_dir }
    }
}

impl EngineFactory for RusticFactory {
    fn init(
        &self,
        store: Arc<dyn ObjectStore>,
        escape_hatch: &str,
    ) -> Result<(Box<dyn BackupEngine>, EngineSecret)> {
        let op = Operation::new(&store, Phase::Preparing, Arc::new(NoProgress));
        let repo = op.repository(self.cache_dir.as_deref())?;
        let repo = op.check(repo.init(
            &Credentials::password(escape_hatch),
            &KeyOptions::default(),
            &ConfigOptions::default(),
        ))?;
        let key = repo.key();
        let secret: EngineSecret = [&key.encrypt[..], &key.mac.k, &key.mac.r].concat().into();
        if secret.len() != SECRET_LEN {
            return Err(Error::Engine("unexpected master key length".into()));
        }
        Ok((self.open(store, &secret)?, secret))
    }

    fn open(
        &self,
        store: Arc<dyn ObjectStore>,
        secret: &EngineSecret,
    ) -> Result<Box<dyn BackupEngine>> {
        if secret.len() != SECRET_LEN {
            return Err(Error::Engine("engine secret has the wrong length".into()));
        }
        Ok(Box::new(RusticEngine {
            store,
            secret: secret.clone(),
            cache_dir: self.cache_dir.clone(),
        }))
    }
}

struct RusticEngine {
    store: Arc<dyn ObjectStore>,
    secret: EngineSecret,
    cache_dir: Option<PathBuf>,
}

/// One call into rustic: carries progress and cancellation, and keeps our own
/// error when rustic only passes on its text.
struct Operation {
    adapter: Arc<Adapter>,
    progress: ProgressAdapter,
}

impl Operation {
    fn new(store: &Arc<dyn ObjectStore>, phase: Phase, progress: Arc<dyn Progress>) -> Self {
        Self {
            adapter: Arc::new(Adapter::new(store.clone(), progress.clone())),
            progress: ProgressAdapter { phase, target: progress },
        }
    }

    fn repository(&self, cache_dir: Option<&Path>) -> Result<Repository<()>> {
        let mut options = RepositoryOptions::default();
        options.no_cache = cache_dir.is_none();
        options.cache_dir = cache_dir.map(Path::to_owned);
        let backend: Arc<dyn WriteBackend> = self.adapter.clone();
        let backends = RepositoryBackends::new(backend, None);
        self.check(Repository::new_with_progress(&options, &backends, self.progress.clone()))
    }

    fn check<T>(&self, result: std::result::Result<T, Box<RusticError>>) -> Result<T> {
        result
            .map_err(|e| self.adapter.take_error().unwrap_or_else(|| Error::Engine(e.to_string())))
    }
}

impl RusticEngine {
    fn open(
        &self,
        phase: Phase,
        progress: &Arc<dyn Progress>,
    ) -> Result<(Operation, Repository<OpenStatus>)> {
        let op = Operation::new(&self.store, phase, progress.clone());
        let mut key = MasterKey { encrypt: self.secret[..32].to_vec(), ..Default::default() };
        key.mac.k = self.secret[32..48].to_vec();
        key.mac.r = self.secret[48..].to_vec();
        let repo = op.repository(self.cache_dir.as_deref())?;
        let repo = op.check(repo.open(&Credentials::Masterkey(key)))?;
        Ok((op, repo))
    }

    /// Open the repository and run `f` on it.
    ///
    /// rustic 0.14 panics in some worker threads when the backend or the local
    /// disk fails (restore.rs: "TODO: error handling!"). That must not take
    /// the application down, so panics become errors here. This needs the
    /// default `panic = "unwind"` in every program that links this crate.
    fn run<T>(
        &self,
        phase: Phase,
        progress: &Arc<dyn Progress>,
        f: impl FnOnce(&Operation, Repository<OpenStatus>) -> Result<T>,
    ) -> Result<T> {
        let (op, repo) = self.open(phase, progress)?;
        catch_unwind(AssertUnwindSafe(|| f(&op, repo))).unwrap_or_else(|panic| {
            Err(op.adapter.take_error().unwrap_or_else(|| {
                let text = panic
                    .downcast_ref::<String>()
                    .map(String::as_str)
                    .or_else(|| panic.downcast_ref::<&str>().copied())
                    .unwrap_or("unknown cause");
                Error::Engine(format!("aborted: {text}"))
            }))
        })
    }

    fn quiet() -> Arc<dyn Progress> {
        Arc::new(NoProgress)
    }
}

fn info(s: &SnapshotFile) -> SnapshotInfo {
    let stats = s.summary.as_ref().map_or_else(BackupStats::default, |x| BackupStats {
        files_new: x.files_new,
        files_changed: x.files_changed,
        files_unchanged: x.files_unmodified,
        total_bytes: x.total_bytes_processed,
        added_bytes: x.data_added_packed,
        unreadable_files: x.error_count,
    });
    SnapshotInfo {
        id: SnapshotRef { snapshot: engine_id(&s.id), tree: engine_id(&s.tree) },
        time_ms: s.time.timestamp().as_millisecond(),
        host: s.hostname.clone(),
        paths: s.paths.iter().cloned().collect(),
        stats,
    }
}

fn engine_id(id: &Id) -> EngineId {
    let mut out = [0u8; 32];
    hex::decode_to_slice(id.to_hex().as_str(), &mut out).expect("rustic ids are 32 bytes");
    EngineId(out)
}

fn entry(node: &Node) -> DirEntry {
    DirEntry {
        name: node.name().to_string_lossy().into_owned(),
        kind: match node.node_type {
            NodeType::File => EntryKind::File,
            NodeType::Dir => EntryKind::Dir,
            NodeType::Symlink { .. } => EntryKind::Symlink,
            _ => EntryKind::Other,
        },
        size: node.meta.size,
        modified_ms: node.meta.mtime.map(|t| t.as_millisecond()),
    }
}

/// Snapshot paths use `/`. Empty and dot components would reach rustic as
/// something else than the user sees.
fn check_path(path: &str) -> Result<&str> {
    let trimmed = path.trim_matches('/');
    if !trimmed.is_empty() && trimmed.split('/').any(|c| matches!(c, "" | "." | "..")) {
        return Err(Error::InvalidInput(format!("invalid path in snapshot: {path}")));
    }
    Ok(trimmed)
}

impl BackupEngine for RusticEngine {
    fn backup(
        &self,
        source: &BackupSource,
        options: &BackupOptions,
        progress: &Arc<dyn Progress>,
    ) -> Result<SnapshotInfo> {
        self.run(Phase::BackingUp, progress, |op, repo| {
            // An interrupted run leaves packs that no index mentions, because
            // rustic writes the index only every few minutes. Index them, so that
            // this run finds their content instead of uploading it again. Reads
            // the headers of such packs only, and nothing if there are none.
            op.check(repo.repair_index(&RepairIndexOptions::default(), false))?;
            let repo = op.check(repo.to_indexed_ids())?;
            // Without `command` rustic would record our command line.
            let snapshot = SnapshotOptions::default()
                .host(options.host.clone())
                .command("graviton".to_owned())
                .to_snapshot();
            let snapshot = op.check(snapshot)?;
            let mut opts = rustic_core::BackupOptions::default();
            // Without explicit parents rustic takes the newest snapshot with the
            // same host and paths.
            let result = match source {
                BackupSource::Paths(paths) => {
                    if paths.is_empty() {
                        return Err(Error::InvalidInput("nothing to back up".into()));
                    }
                    for path in paths {
                        // A missing source must not produce an empty snapshot.
                        std::fs::symlink_metadata(path).map_err(|e| {
                            Error::InvalidInput(format!("cannot back up {}: {e}", path.display()))
                        })?;
                    }
                    let list = paths
                        .iter()
                        .map(std::path::absolute)
                        .collect::<std::io::Result<PathList>>()?
                        .merge();
                    opts.excludes.globs = options.exclude.iter().map(|g| format!("!{g}")).collect();
                    repo.backup(&opts, &list, snapshot)
                }
                BackupSource::Tree(tree) => {
                    let source = source::TreeSource::new(tree.clone())?;
                    let root = source.root();
                    repo.archive(&opts, &source, snapshot, &[root])
                }
            };
            op.check(result).map(|s| info(&s))
        })
    }

    fn snapshots(&self) -> Result<Vec<SnapshotInfo>> {
        self.run(Phase::Preparing, &Self::quiet(), |op, repo| {
            Ok(op.check(repo.get_all_snapshots())?.iter().map(info).collect())
        })
    }

    fn list_dir(&self, snapshot: &SnapshotRef, path: &str) -> Result<Vec<DirEntry>> {
        let path = check_path(path)?;
        self.run(Phase::Preparing, &Self::quiet(), |op, repo| {
            let repo = op.check(repo.to_indexed())?;
            let node = op.check(repo.node_from_snapshot_path(&at(snapshot, path), |_| true))?;
            let Some(tree) = node.subtree else {
                return Err(Error::InvalidInput(format!("{path} is not a directory")));
            };
            Ok(op.check(repo.get_tree(&tree))?.nodes.iter().map(entry).collect())
        })
    }

    fn restore(
        &self,
        snapshot: &SnapshotRef,
        selection: &[String],
        target: &Path,
        progress: &Arc<dyn Progress>,
    ) -> Result<RestoreStats> {
        let selection: Vec<&str> = if selection.is_empty() {
            vec![""]
        } else {
            selection.iter().map(|p| check_path(p)).collect::<Result<_>>()?
        };
        let mut names = HashSet::new();
        for path in &selection {
            if !names.insert(path.rsplit('/').next()) {
                return Err(Error::InvalidInput(format!(
                    "two selected items have the same name as {path}"
                )));
            }
        }

        self.run(Phase::Restoring, progress, |op, repo| {
            let repo = op.check(repo.to_indexed())?;
            let mut stats = RestoreStats::default();
            for path in selection {
                let node = op.check(repo.node_from_snapshot_path(&at(snapshot, path), |_| true))?;
                let mut to = target.to_owned();
                if let Some(name) = path.rsplit('/').next().filter(|n| !n.is_empty()) {
                    to.push(name);
                }
                let to = to.to_str().ok_or_else(|| {
                    Error::InvalidInput("target path is not valid Unicode".into())
                })?;
                // The trailing slash tells rustic that the target is a directory.
                let to = if node.is_dir() { format!("{to}/") } else { to.to_owned() };
                let dest = op.check(LocalDestination::new(&to, true, !node.is_dir()))?;
                let opts = RestoreOptions::default();
                let list = op.check(repo.ls(&node, &LsOptions::default()))?;
                let plan = op.check(repo.prepare_restore(&opts, list.clone(), &dest, false))?;
                stats.files_restored += plan.stats.files.restore + plan.stats.files.modify;
                stats.files_unchanged += plan.stats.files.unchanged + plan.stats.files.verified;
                stats.bytes_restored += plan.restore_size;
                op.check(repo.restore(plan, &opts, list, &dest))?;
            }
            Ok(stats)
        })
    }

    fn read_file(&self, snapshot: &SnapshotRef, path: &str, out: &mut dyn Write) -> Result<()> {
        let path = check_path(path)?;
        self.run(Phase::Restoring, &Self::quiet(), |op, repo| {
            let repo = op.check(repo.to_indexed())?;
            let node = op.check(repo.node_from_snapshot_path(&at(snapshot, path), |_| true))?;
            let mut out = out;
            op.check(repo.dump(&node, &mut out))
        })
    }

    fn prune(&self, keep: &[SnapshotRef], progress: &Arc<dyn Progress>) -> Result<PruneStats> {
        self.run(Phase::Pruning, progress, |op, repo| {
            let keep: HashSet<EngineId> = keep.iter().map(|s| s.snapshot).collect();
            let forget: Vec<_> = op
                .check(repo.get_all_snapshots())?
                .into_iter()
                .map(|s| s.id)
                .filter(|id| !keep.contains(&engine_id(id)))
                .collect();
            op.check(repo.delete_snapshots(&forget))?;
            // rustic's default: unused packs are first marked and removed by a later
            // run, at the earliest after 23 hours.
            let opts = PruneOptions::default();
            let plan = op.check(repo.prune_plan(&opts))?;
            op.check(repo.prune(&opts, plan))?;
            Ok(PruneStats { snapshots_removed: forget.len() as u64 })
        })
    }

    fn check(&self, read_data: bool, progress: &Arc<dyn Progress>) -> Result<Vec<String>> {
        self.run(Phase::Checking, progress, |op, repo| {
            let mut opts = CheckOptions::default();
            opts.read_data = read_data;
            let results = op.check(repo.check(opts))?;
            Ok(results.0.iter().map(|(level, e)| format!("{level:?}: {e}")).collect())
        })
    }
}

/// rustic's `SNAPSHOT:PATH` syntax.
fn at(snapshot: &SnapshotRef, path: &str) -> String {
    format!("{}:{path}", snapshot.snapshot)
}
