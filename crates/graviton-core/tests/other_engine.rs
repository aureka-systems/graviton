//! The library layer with a trivial engine instead of rustic. If the layer
//! ever needs a rustic detail, this stops compiling or working
//! (docs/core-layers.md section 6).

mod common;

use std::{
    io::Write,
    path::Path,
    sync::{Arc, Mutex},
};

use bytes::Bytes;
use common::{Setup, options, quiet};
use graviton_core::{
    Error, Protection, Result, SecurityLevel,
    engine::{
        BackupEngine, BackupOptions, BackupStats, DirEntry, EngineFactory, EngineId, EngineSecret,
        EntryKind, PruneStats, RestoreStats, SnapshotInfo, SnapshotRef,
    },
    progress::Progress,
    source::{BackupSource, SourceFile, SourceTree},
    store::{FileKind, ObjectName, ObjectStore},
};

/// Every snapshot is one file: the content of a single source file.
struct OneFileEngine {
    store: Arc<dyn ObjectStore>,
    list: Mutex<Vec<SnapshotInfo>>,
}

struct Factory;

impl EngineFactory for Factory {
    fn init(
        &self,
        store: Arc<dyn ObjectStore>,
        _: &str,
    ) -> Result<(Box<dyn BackupEngine>, EngineSecret)> {
        store.put(&ObjectName { kind: FileKind::Config, id: [0; 32] }, Bytes::from_static(b"1"))?;
        let secret = EngineSecret::new(vec![1]);
        Ok((self.open(store, &secret)?, secret))
    }

    fn open(&self, store: Arc<dyn ObjectStore>, _: &EngineSecret) -> Result<Box<dyn BackupEngine>> {
        Ok(Box::new(OneFileEngine { store, list: Mutex::default() }))
    }
}

impl BackupEngine for OneFileEngine {
    fn backup(
        &self,
        source: &BackupSource,
        options: &BackupOptions,
        _: &Arc<dyn Progress>,
    ) -> Result<SnapshotInfo> {
        let BackupSource::Tree(tree) = source else {
            return Err(Error::InvalidInput("trees only".into()));
        };
        let mut data = Vec::new();
        tree.open(&tree.files()?[0].path)?.read_to_end(&mut data)?;
        let id = *blake3::hash(&data).as_bytes();
        self.store.put(&ObjectName { kind: FileKind::Snapshot, id }, data.into())?;
        let info = SnapshotInfo {
            id: SnapshotRef { snapshot: EngineId(id), tree: EngineId(id) },
            time_ms: 0,
            host: options.host.clone(),
            paths: vec![tree.name()],
            stats: BackupStats::default(),
        };
        self.list.lock().unwrap().push(info.clone());
        Ok(info)
    }

    fn snapshots(&self) -> Result<Vec<SnapshotInfo>> {
        Ok(self.list.lock().unwrap().clone())
    }

    fn list_dir(&self, _: &SnapshotRef, _: &str) -> Result<Vec<DirEntry>> {
        Ok(vec![DirEntry { name: "f".into(), kind: EntryKind::File, size: 0, modified_ms: None }])
    }

    fn restore(
        &self,
        _: &SnapshotRef,
        _: &[String],
        _: &Path,
        _: &Arc<dyn Progress>,
    ) -> Result<RestoreStats> {
        Ok(RestoreStats::default())
    }

    fn read_file(&self, s: &SnapshotRef, _: &str, out: &mut dyn Write) -> Result<()> {
        let name = ObjectName { kind: FileKind::Snapshot, id: s.snapshot.0 };
        Ok(out.write_all(&self.store.get(&name)?)?)
    }

    fn prune(&self, keep: &[SnapshotRef], _: &Arc<dyn Progress>) -> Result<PruneStats> {
        let mut list = self.list.lock().unwrap();
        let before = list.len();
        for s in list.iter().filter(|s| !keep.contains(&s.id)) {
            let name = ObjectName { kind: FileKind::Snapshot, id: s.id.snapshot.0 };
            self.store.tombstone(&name)?;
        }
        list.retain(|s| keep.contains(&s.id));
        Ok(PruneStats { snapshots_removed: (before - list.len()) as u64 })
    }

    fn check(&self, _: bool, _: &Arc<dyn Progress>) -> Result<Vec<String>> {
        Ok(vec![])
    }
}

struct Hello;

impl SourceTree for Hello {
    fn name(&self) -> String {
        "hello".into()
    }
    fn files(&self) -> std::io::Result<Vec<SourceFile>> {
        Ok(vec![SourceFile { path: "f".into(), size: 5, modified_ms: 0 }])
    }
    fn open(&self, _: &str) -> std::io::Result<Box<dyn std::io::Read + Send>> {
        Ok(Box::new(&b"hello"[..]))
    }
}

#[test]
fn library_layer_works_without_rustic() {
    let setup = Setup::new(4);
    let mut config = setup.config("laptop");
    config.engine = Arc::new(Factory);
    let client = setup.client_with(config);
    let library = client.create_library("x", SecurityLevel::Strict).unwrap();
    let source = BackupSource::Tree(Arc::new(Hello));
    let snapshot = library.backup(&source, &options(), quiet()).unwrap();
    assert_eq!(library.snapshots().unwrap(), std::slice::from_ref(&snapshot));
    let mut out = Vec::new();
    library.read_file(&snapshot.id, "f", &mut out).unwrap();
    assert_eq!(out, b"hello");
    assert_eq!(library.status().unwrap().protection, Protection::Protected);
    assert!(library.check(false, quiet()).unwrap().shards_failed.is_empty());
    library.forget(&[snapshot.id], quiet()).unwrap();
    assert!(library.snapshots().unwrap().is_empty());
}
