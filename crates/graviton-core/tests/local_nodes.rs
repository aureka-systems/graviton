//! Backup and restore against four local nodes, including failures.

mod common;

use std::{
    collections::BTreeMap,
    fs, io,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};

use common::{Setup, dataset, files, in_snapshot, options, paths, quiet, random};
use graviton_core::{
    Error, Library, Protection, SecurityLevel, Snapshot,
    progress::{Progress, ProgressUpdate},
    source::{BackupSource, SourceFile, SourceTree},
};

fn restore_folder(library: &Library, snapshot: &Snapshot, target: &Path) {
    let folder = in_snapshot(library, snapshot);
    library.restore(&snapshot.id, &[folder], target, quiet()).unwrap();
}

#[test]
fn restores_with_any_two_nodes_offline() {
    let mut setup = Setup::new(4);
    let source = setup.path("source");
    dataset(&source);
    let client = setup.client("laptop");
    let library = client.create_library("docs", SecurityLevel::Standard).unwrap();
    assert_eq!(library.status().unwrap().unreadable_objects, 0);

    let snapshot = library.backup(&paths(&source), &options(), quiet()).unwrap();
    assert_eq!(snapshot.stats.files_new, 45);
    assert_eq!(snapshot.signed_by, Some(client.device_id()));
    let status = library.status().unwrap();
    assert_eq!((status.protection, status.tolerated_failures), (Protection::Protected, 2));
    assert_eq!(status.nodes.len(), 4);
    assert!(status.nodes.iter().all(|n| n.shards >= 2 && n.stored_bytes > 1 << 20));

    let expected = files(&source);
    for a in 0..4 {
        for b in a + 1..4 {
            setup.nodes[a].stop();
            setup.nodes[b].stop();
            client.check_nodes().unwrap();
            let status = library.status().unwrap();
            assert_eq!((status.protection, status.tolerated_failures), (Protection::Degraded, 0));

            let before = client.traffic();
            let target = setup.path(&format!("restore-{a}{b}"));
            restore_folder(&library, &snapshot, &target);
            for (i, n) in setup.nodes.iter().enumerate() {
                let id = n.node.id();
                let new = client.traffic()[&id].received_bytes - before[&id].received_bytes;
                assert_eq!(new > 1 << 20, i != a && i != b, "node {i} delivered {new} bytes");
            }
            assert_eq!(files(&target.join("source")), expected, "nodes {a} and {b} offline");
            setup.nodes[a].start();
            setup.nodes[b].start();
        }
    }

    // Three nodes offline: an error, not wrong data.
    for n in &mut setup.nodes[..3] {
        n.stop();
    }
    client.check_nodes().unwrap();
    assert_eq!(library.status().unwrap().protection, Protection::AtRisk);
    let target = setup.path("restore-none");
    let result = library.restore(&snapshot.id, &[], &target, quiet());
    assert!(matches!(result, Err(Error::Unreadable { .. })), "{result:?}");
}

#[test]
fn nodes_failing_without_notice_are_replaced_while_reading() {
    let mut setup = Setup::new(4);
    let source = setup.path("source");
    dataset(&source);
    let client = setup.client("laptop");
    let library = client.create_library("docs", SecurityLevel::Standard).unwrap();
    let snapshot = library.backup(&paths(&source), &options(), quiet()).unwrap();
    // The client still believes that all nodes are online.
    setup.nodes[0].stop();
    setup.nodes[2].stop();
    let target = setup.path("restore");
    restore_folder(&library, &snapshot, &target);
    assert_eq!(files(&target.join("source")), files(&source));
}

#[test]
fn security_level_decides_about_missing_nodes() {
    let mut setup = Setup::new(4);
    let source = setup.path("source");
    dataset(&source);
    let client = setup.client("laptop");
    let standard = client.create_library("standard", SecurityLevel::Standard).unwrap();
    let strict = client.create_library("strict", SecurityLevel::Strict).unwrap();

    setup.nodes[1].stop();
    client.check_nodes().unwrap();
    let snapshot = standard.backup(&paths(&source), &options(), quiet()).unwrap();
    assert_eq!(standard.status().unwrap().protection, Protection::Degraded);
    let result = strict.backup(&paths(&source), &options(), quiet());
    assert!(matches!(result, Err(Error::NotEnoughNodes { .. })), "{result:?}");
    assert!(strict.snapshots().unwrap().is_empty());

    // With two nodes gone even the standard level refuses new data.
    setup.nodes[2].stop();
    client.check_nodes().unwrap();
    fs::write(source.join("new.bin"), random(5, 1 << 20)).unwrap();
    let result = standard.backup(&paths(&source), &options(), quiet());
    assert!(matches!(result, Err(Error::NotEnoughNodes { .. })), "{result:?}");
    // What was backed up before is still there.
    let target = setup.path("restore");
    restore_folder(&standard, &snapshot, &target);

    // Everybody is back: both work.
    setup.nodes[1].start();
    setup.nodes[2].start();
    client.check_nodes().unwrap();
    let snapshot = strict.backup(&paths(&source), &options(), quiet()).unwrap();
    assert_eq!(strict.status().unwrap().protection, Protection::Protected);
    let target = setup.path("restore-strict");
    restore_folder(&strict, &snapshot, &target);
    assert_eq!(files(&target.join("source")), files(&source));
}

#[test]
fn damaged_shards_are_detected_and_attributed() {
    let setup = Setup::new(4);
    let source = setup.path("source");
    dataset(&source);
    let client = setup.client("laptop");
    let library = client.create_library("docs", SecurityLevel::Standard).unwrap();
    let snapshot = library.backup(&paths(&source), &options(), quiet()).unwrap();
    let report = library.check(false, quiet()).unwrap();
    assert!(report.shards_ok > 0);
    assert!(report.shards_failed.is_empty() && report.engine_problems.is_empty());

    // One node flips a bit in every 16 KiB of every shard, another loses all.
    let shards = setup.nodes[0].shards();
    for path in &shards {
        let mut data = fs::read(path).unwrap();
        for byte in data.iter_mut().step_by(16 << 10) {
            *byte ^= 1;
        }
        fs::write(path, data).unwrap();
    }
    let lost = setup.nodes[3].shards();
    for path in &lost {
        fs::remove_file(path).unwrap();
    }

    let target = setup.path("restore");
    restore_folder(&library, &snapshot, &target);
    assert_eq!(files(&target.join("source")), files(&source));

    let report = library.check(true, quiet()).unwrap();
    let failed: BTreeMap<_, _> = report.shards_failed.into_iter().collect();
    // Catalog segments and manifests are stored on the nodes as well, but are
    // not part of the catalog that is checked.
    let ids = [setup.nodes[0].node.id(), setup.nodes[3].node.id()];
    assert_eq!(failed.keys().copied().collect::<Vec<_>>(), {
        let mut ids = ids.to_vec();
        ids.sort();
        ids
    });
    assert!(failed[&ids[0]] <= shards.len() as u64 && failed[&ids[1]] <= lost.len() as u64);
    assert!(report.engine_problems.is_empty(), "{:?}", report.engine_problems);
    let status = library.status().unwrap();
    assert_eq!((status.protection, status.tolerated_failures), (Protection::Degraded, 0));
}

#[test]
fn library_survives_the_loss_of_local_state() {
    let mut setup = Setup::new(4);
    let source = setup.path("source");
    dataset(&source);
    let client = setup.client("laptop");
    let library = client.create_library("docs", SecurityLevel::Standard).unwrap();
    library.backup(&paths(&source), &options(), quiet()).unwrap();
    fs::write(source.join("second.txt"), "second").unwrap();
    library.backup(&paths(&source), &options(), quiet()).unwrap();
    let id = library.info().id;
    drop((library, client));

    // Only the keys are left, and two nodes are gone.
    fs::remove_dir_all(setup.path("laptop/state")).unwrap();
    fs::remove_dir_all(setup.path("laptop/cache")).unwrap();
    fs::remove_file(setup.path(&format!("laptop/keys/library-{id}-vault"))).unwrap();
    setup.nodes[0].stop();
    setup.nodes[3].stop();

    let client = setup.client("laptop");
    let library = client.rebuild_library(id, "docs", SecurityLevel::Standard).unwrap();
    let snapshots = library.snapshots().unwrap();
    assert_eq!(snapshots.len(), 2);
    assert!(snapshots.iter().all(|s| s.signed_by == Some(client.device_id())));
    let target = setup.path("restore");
    restore_folder(&library, &snapshots[0], &target);
    assert_eq!(files(&target.join("source")), files(&source));

    // The device continues its history instead of starting a second one.
    setup.nodes[0].start();
    setup.nodes[3].start();
    client.check_nodes().unwrap();
    library.backup(&paths(&source), &options(), quiet()).unwrap();
    assert_eq!(library.snapshots().unwrap().iter().filter(|s| s.signed_by.is_some()).count(), 3);
}

#[test]
fn a_node_that_was_away_catches_up() {
    let mut setup = Setup::new(4);
    let source = setup.path("source");
    dataset(&source);
    let client = setup.client("laptop");
    setup.nodes[2].stop();
    // The node misses even the creation of the library.
    let library = client.create_library("docs", SecurityLevel::Standard).unwrap();
    library.backup(&paths(&source), &options(), quiet()).unwrap();
    setup.nodes[2].start();
    client.check_nodes().unwrap();
    fs::write(source.join("more.bin"), random(77, 2 << 20)).unwrap();
    let snapshot = library.backup(&paths(&source), &options(), quiet()).unwrap();
    assert!(!setup.nodes[2].shards().is_empty());

    // Now only the late node and one other are left. It must know the newest
    // references.
    setup.nodes[0].stop();
    setup.nodes[1].stop();
    client.check_nodes().unwrap();
    let newest = library.snapshots().unwrap();
    assert_eq!(newest.len(), 2);
    assert_eq!((newest[0].id, newest[0].signed_by), (snapshot.id, snapshot.signed_by));
}

#[derive(Default)]
struct MemoryTree {
    files: Mutex<BTreeMap<String, (i64, Vec<u8>)>>,
    opened: AtomicUsize,
}

impl MemoryTree {
    fn write(&self, path: &str, modified_ms: i64, data: &[u8]) {
        self.files.lock().unwrap().insert(path.into(), (modified_ms, data.to_vec()));
    }
}

impl SourceTree for MemoryTree {
    fn name(&self) -> String {
        "Photos".into()
    }

    fn files(&self) -> io::Result<Vec<SourceFile>> {
        let files = self.files.lock().unwrap();
        Ok(files
            .iter()
            .map(|(path, (modified_ms, data))| SourceFile {
                path: path.clone(),
                size: data.len() as u64,
                modified_ms: *modified_ms,
            })
            .collect())
    }

    fn open(&self, path: &str) -> io::Result<Box<dyn io::Read + Send>> {
        self.opened.fetch_add(1, Ordering::SeqCst);
        let data = self.files.lock().unwrap()[path].1.clone();
        Ok(Box::new(io::Cursor::new(data)))
    }
}

/// The way an Android client works: no paths, neither for reading nor writing.
#[test]
fn virtual_source_and_streamed_restore() {
    let setup = Setup::new(4);
    let client = setup.client("phone");
    let library = client.create_library("photos", SecurityLevel::Standard).unwrap();
    let tree = Arc::new(MemoryTree::default());
    let beach = random(1, 2_500_000);
    tree.write("2026/beach.jpg", 1_000, &beach);
    tree.write("2026-old/a.jpg", 1_000, b"a");
    tree.write("2026/sub/b.jpg", 1_000, b"b");
    tree.write("root.jpg", 1_000, b"root");
    let source = BackupSource::Tree(tree.clone());
    let first = library.backup(&source, &options(), quiet()).unwrap();
    assert_eq!((first.stats.files_new, tree.opened.load(Ordering::SeqCst)), (4, 4));

    // Unchanged files are not opened again.
    tree.write("root.jpg", 2_000, b"ROOT");
    let second = library.backup(&source, &options(), quiet()).unwrap();
    assert_eq!((second.stats.files_changed, second.stats.files_unchanged), (1, 3));
    assert_eq!(tree.opened.load(Ordering::SeqCst), 5);

    let names = |path: &str| -> Vec<String> {
        library.list_dir(&second.id, path).unwrap().into_iter().map(|e| e.name).collect()
    };
    assert_eq!(names(""), ["Photos"]);
    assert_eq!(names("Photos"), ["2026", "2026-old", "root.jpg"]);
    assert_eq!(names("Photos/2026"), ["beach.jpg", "sub"]);
    let read = |s: &Snapshot, path: &str| {
        let mut out = Vec::new();
        library.read_file(&s.id, path, &mut out).unwrap();
        out
    };
    assert_eq!(read(&second, "Photos/2026/beach.jpg"), beach);
    assert_eq!(read(&first, "Photos/root.jpg"), b"root");
    assert_eq!(read(&second, "Photos/root.jpg"), b"ROOT");
    assert!(library.list_dir(&second.id, "Photos/../x").is_err());
}

#[test]
fn restores_selected_items() {
    let setup = Setup::new(4);
    let source = setup.path("source");
    dataset(&source);
    let client = setup.client("laptop");
    let library = client.create_library("docs", SecurityLevel::Standard).unwrap();
    let snapshot = library.backup(&paths(&source), &options(), quiet()).unwrap();
    let root = in_snapshot(&library, &snapshot);
    let target = setup.path("restore");
    fs::create_dir_all(&target).unwrap();
    fs::write(target.join("mine.txt"), "stays").unwrap();
    let selection = [format!("{root}/media/video.raw"), format!("{root}/docs/sub folder")];
    let stats = library.restore(&snapshot.id, &selection, &target, quiet()).unwrap();
    assert_eq!(stats.files_restored, 2);
    let got = files(&target);
    assert_eq!(
        got.keys().collect::<Vec<_>>(),
        ["mine.txt", "sub folder/Übersicht.txt", "video.raw"]
    );
    assert_eq!(got["video.raw"], files(&source)["media/video.raw"]);
}

#[derive(Default)]
struct CancelAfterFirstBytes(AtomicBool);

impl Progress for CancelAfterFirstBytes {
    fn update(&self, u: ProgressUpdate) {
        if u.done > 0 {
            self.0.store(true, Ordering::SeqCst);
        }
    }
    fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

#[test]
fn cancelled_backup_leaves_the_library_usable() {
    let setup = Setup::new(4);
    let source = setup.path("source");
    dataset(&source);
    let client = setup.client("laptop");
    let library = client.create_library("docs", SecurityLevel::Standard).unwrap();
    let cancel = Arc::new(CancelAfterFirstBytes::default());
    let result = library.backup(&paths(&source), &options(), cancel);
    assert!(matches!(result, Err(Error::Cancelled)), "{result:?}");
    assert!(library.snapshots().unwrap().is_empty());
    let snapshot = library.backup(&paths(&source), &options(), quiet()).unwrap();
    let target = setup.path("restore");
    restore_folder(&library, &snapshot, &target);
    assert_eq!(files(&target.join("source")), files(&source));
}

/// Cancels as soon as the nodes have received a number of bytes.
struct CancelAfterStored {
    nodes: Vec<PathBuf>,
    bytes: u64,
}

fn stored_bytes(nodes: &[PathBuf]) -> u64 {
    fn size(dir: &Path) -> u64 {
        // Files may vanish while a running node renames them.
        let entries = fs::read_dir(dir).into_iter().flatten().flatten();
        entries
            .map(|e| match e.metadata() {
                Ok(m) if m.is_dir() => size(&e.path()),
                Ok(m) => m.len(),
                Err(_) => 0,
            })
            .sum()
    }
    nodes.iter().map(|n| size(&n.join("shards"))).sum()
}

impl Progress for CancelAfterStored {
    fn is_cancelled(&self) -> bool {
        stored_bytes(&self.nodes) >= self.bytes
    }
}

#[test]
fn interrupted_backup_continues_with_what_is_stored() {
    const MIB: u64 = 1 << 20;
    let setup = Setup::new(4);
    let source = setup.path("source");
    fs::create_dir_all(&source).unwrap();
    for i in 0..5 {
        fs::write(source.join(format!("{i}.raw")), random(i + 1, 32 << 20)).unwrap();
    }
    let nodes: Vec<_> = setup.nodes.iter().map(|n| n.dir.clone()).collect();
    let client = setup.client("laptop");
    let library = client.create_library("docs", SecurityLevel::Standard).unwrap();
    // 160 MiB become 320 MiB of shards, in packs of about 64 MiB.
    let cancel = Arc::new(CancelAfterStored { nodes: nodes.clone(), bytes: 130 * MIB });
    let result = library.backup(&paths(&source), &options(), cancel);
    assert!(matches!(result, Err(Error::Cancelled)), "{result:?}");

    let sent = || client.traffic().values().map(|t| t.sent_bytes).sum::<u64>();
    let before = sent();
    let snapshot = library.backup(&paths(&source), &options(), quiet()).unwrap();
    let sent = (sent() - before) / MIB;
    assert!(sent < 320 - 60, "the second run sent {sent} MiB");

    let target = setup.path("restore");
    restore_folder(&library, &snapshot, &target);
    assert_eq!(files(&target.join("source")), files(&source));
    assert!(library.check(true, quiet()).unwrap().engine_problems.is_empty());
}

#[test]
fn forgotten_data_is_removed_only_after_the_grace_period() {
    let setup = Setup::new(4);
    let source = setup.path("source");
    dataset(&source);
    let client = setup.client("laptop");
    let library = client.create_library("docs", SecurityLevel::Standard).unwrap();
    let first = library.backup(&paths(&source), &options(), quiet()).unwrap();
    fs::write(source.join("new.txt"), "new").unwrap();
    let second = library.backup(&paths(&source), &options(), quiet()).unwrap();

    let count = || setup.nodes.iter().map(|n| n.shards().len()).sum::<usize>();
    let stats = library.forget(&[first.id], quiet()).unwrap();
    assert_eq!(stats.snapshots_removed, 1);
    let ids: Vec<_> = library.snapshots().unwrap().iter().map(|s| s.id).collect();
    assert_eq!(ids, [second.id]);

    let before = count();
    let now = graviton_proto::unix_now();
    for n in &setup.nodes {
        assert_eq!(n.node.sweep(now + common::GRACE.as_secs() - 60).unwrap(), 0);
    }
    assert_eq!(count(), before);
    let removed: u64 =
        setup.nodes.iter().map(|n| n.node.sweep(now + common::GRACE.as_secs() + 60).unwrap()).sum();
    assert!(removed >= 3, "at least the three copies of the snapshot file");
    assert_eq!(count(), before - removed as usize);

    let target = setup.path("restore");
    restore_folder(&library, &second, &target);
    assert_eq!(files(&target.join("source")), files(&source));
    assert!(library.check(true, quiet()).unwrap().engine_problems.is_empty());
}

#[test]
fn nodes_see_neither_names_nor_content() {
    let setup = Setup::new(4);
    let source = setup.path("source");
    dataset(&source);
    let client = setup.client("laptop");
    let library = client.create_library("docs", SecurityLevel::Standard).unwrap();
    library.backup(&paths(&source), &options(), quiet()).unwrap();
    let contains = |hay: &[u8], needle: &[u8]| hay.windows(needle.len()).any(|w| w == needle);
    for n in &setup.nodes {
        for name in files(&n.dir).keys() {
            let data = fs::read(n.dir.join(name)).unwrap();
            for word in ["TOP-SECRET-MARKER", "bersicht", "photo.raw", "restic", "snapshot"] {
                assert!(!contains(&data, word.as_bytes()), "{word} found in {name}");
            }
        }
    }
}

/// Escape hatch (rule D7). Needs a stock restic binary, set `RESTIC` to its
/// path. CI does.
#[test]
fn stock_restic_reads_an_exported_library() {
    let Ok(restic) = std::env::var("RESTIC") else {
        eprintln!("skipped: RESTIC is not set");
        return;
    };
    let mut setup = Setup::new(4);
    let source = setup.path("source");
    dataset(&source);
    let client = setup.client("laptop");
    let library = client.create_library("docs", SecurityLevel::Standard).unwrap();
    library.backup(&paths(&source), &options(), quiet()).unwrap();
    setup.nodes[1].stop();
    setup.nodes[2].stop();
    let repo = setup.path("export");
    library.export(&repo).unwrap();

    let run = |args: &[&str]| {
        let out = std::process::Command::new(&restic)
            .args(["--no-cache", "-r", repo.to_str().unwrap()])
            .args(args)
            .env("RESTIC_PASSWORD", library.escape_hatch_password().as_str())
            .output()
            .unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    };
    run(&["check", "--read-data"]);
    let target = setup.path("restic-restore");
    run(&["restore", "latest", "--target", target.to_str().unwrap()]);
    let restored = files(&target);
    let expected = files(&source);
    assert_eq!(restored.len(), expected.len());
    for (name, hash) in restored {
        let name = name.split_once("source/").unwrap().1;
        assert_eq!(expected[name], hash, "{name}");
    }
}
