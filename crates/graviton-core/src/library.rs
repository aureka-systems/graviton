//! A library: one encrypted, distributed repository with its keys and history.

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    io::Write,
    path::Path,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

use graviton_proto::{
    LibraryId, ObjectId, PublicKey, bao, from_cbor,
    members::{Member, MemberList, Role},
    refs::{self as ref_names, SignedRef, Target},
    sign::{KeyPair, Purpose, Signed, SignedPayload},
    to_cbor, unix_now,
};
use minicbor::{Decode, Encode};

use crate::{
    Error, Result, SecurityLevel,
    catalog::{Entry, Manifest, Segment, SegmentRef, ShardLost},
    client::{Context, OnlineNode},
    crypto::{self, CatalogKeys, Key, LibraryKeys, ObjectKind, Vault, random_key},
    engine::{
        BackupEngine, BackupOptions, BackupStats, DirEntry, EngineId, PruneStats, RestoreStats,
        SnapshotInfo, SnapshotRef,
    },
    net::NodeError,
    progress::{Phase, Progress, ProgressUpdate},
    refs,
    source::BackupSource,
    state::LibraryRow,
    store::{
        FileKind, ObjectName, ObjectStore,
        distributed::{DistributedStore, shard_file_len},
        local_dir::LocalDirStore,
    },
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LibraryInfo {
    pub id: LibraryId,
    pub name: String,
    pub level: SecurityLevel,
}

/// One backup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snapshot {
    pub id: SnapshotRef,
    pub time_ms: i64,
    pub host: String,
    /// The folders that were backed up.
    pub paths: Vec<String>,
    pub stats: BackupStats,
    /// Device whose signed commit vouches for this snapshot. `None` means the
    /// snapshot exists but nobody signed it, which a user should be warned
    /// about.
    pub signed_by: Option<PublicKey>,
}

/// Overall state of a library, as shown to the user.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protection {
    /// No data yet.
    Empty,
    /// Every shard is stored and every node is online.
    Protected,
    /// Everything can be restored, but some shards are missing or offline.
    Degraded,
    /// Some data cannot be restored with the nodes that are online.
    AtRisk,
}

/// What one node stores of a library.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NodeUsage {
    pub node: PublicKey,
    pub shards: u64,
    pub stored_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LibraryStatus {
    pub protection: Protection,
    pub objects: u64,
    /// Encrypted size before erasure coding.
    pub stored_bytes: u64,
    /// Objects with shards missing or on nodes that are offline.
    pub degraded_objects: u64,
    /// Objects with fewer than k shards online.
    pub unreadable_objects: u64,
    /// How many of the nodes now online may fail, whichever they are, before
    /// data becomes unreadable.
    pub tolerated_failures: u32,
    /// Per node, whether online or not, ordered by node id.
    pub nodes: Vec<NodeUsage>,
}

/// Result of [`Library::check`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CheckReport {
    pub shards_ok: u64,
    /// Shards whose node was offline. Not counted as lost.
    pub shards_unreachable: u64,
    /// Shards that failed their proof, per node. They no longer count as stored.
    pub shards_failed: Vec<(PublicKey, u64)>,
    /// Problems the backup engine found in its own structures.
    pub engine_problems: Vec<String>,
}

/// Commit object (protocol-shards.md section 10.2).
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
struct Commit {
    #[n(0)]
    lib: LibraryId,
    #[n(1)]
    device: PublicKey,
    /// Counter of the head ref that publishes this commit.
    #[n(2)]
    counter: u64,
    #[n(3)]
    parents: Vec<Target>,
    #[n(4)]
    engine: String,
    #[cbor(n(5), with = "minicbor::bytes")]
    snapshot: [u8; 32],
    #[cbor(n(6), with = "minicbor::bytes")]
    tree: [u8; 32],
    #[n(7)]
    time: u64,
}

impl SignedPayload for Commit {
    const PURPOSE: Purpose = Purpose::Commit;
    fn signer(&self) -> PublicKey {
        self.device
    }
}

/// Entries per catalog segment, which keeps a segment around 1 MiB.
const SEGMENT_ENTRIES: usize = 8_000;
/// Groups a node has to prove per shard and check.
const CHALLENGE_GROUPS: usize = 4;
const CHECK_THREADS_PER_NODE: usize = 4;

/// An open library. All methods block. Operations that change the library run
/// one after the other, reading works in parallel.
pub struct Library {
    ctx: Arc<Context>,
    store: Arc<DistributedStore>,
    catalog_keys: CatalogKeys,
    engine: Box<dyn BackupEngine>,
    members: Mutex<(Signed, MemberList)>,
    name: String,
    write: Mutex<()>,
    /// Verified commits, by object id.
    commits: Mutex<HashMap<ObjectId, Commit>>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn secret_name(lib: LibraryId, what: &str) -> String {
    format!("library-{lib}-{what}")
}

const SECRET: &str = "secret";
const ADMIN: &str = "admin";
const VAULT_CACHE: &str = "vault";

fn read_key(ctx: &Context, name: &str) -> Result<Key> {
    let bytes = ctx.secret(name)?;
    let key: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| Error::InvalidInput(format!("stored secret {name} is damaged")))?;
    Ok(Key::new(key))
}

pub(crate) fn create(ctx: &Arc<Context>, name: &str, level: SecurityLevel) -> Result<Library> {
    let admin = KeyPair::generate();
    let lib = LibraryId::from_genesis_admin(&admin.public());
    let secret = random_key();
    let k2 = random_key();
    let keys = LibraryKeys::derive(&secret);

    let list = MemberList {
        lib,
        counter: 1,
        admin: admin.public(),
        admin_chain: vec![],
        members: vec![Member { key: ctx.device.public(), role: Role::Writer, added: unix_now() }],
    };
    let signed = Signed::new(&list, &admin);

    let secrets = &ctx.config.secrets;
    secrets.set(&secret_name(lib, SECRET), &*secret)?;
    secrets.set(&secret_name(lib, ADMIN), &admin.seed())?;
    ctx.state.put_library(&LibraryRow { lib, name: name.to_owned(), level })?;
    ctx.state.put_members(lib, &signed)?;

    let build = || -> Result<Library> {
        ctx.probe(true)?;
        for node in ctx.online_nodes()? {
            register(ctx, lib, &node, &signed, list.counter)?;
        }
        let store = Arc::new(DistributedStore { ctx: ctx.clone(), lib, keys: keys.clone(), level });
        let (engine, engine_secret) = ctx.config.engine.init(store.clone(), &keys.escape_hatch)?;
        let vault = Vault { engine_secret: engine_secret.to_vec(), k2: *k2 };
        let plain = zeroize::Zeroizing::new(to_cbor(&vault));
        secrets.set(&secret_name(lib, VAULT_CACHE), &plain)?;
        let (target, hints) = store.put_graviton(ObjectKind::Vault, &keys.vault, &plain)?;
        let vault_ref = ref_names::VAULT.to_owned();
        refs::publish(ctx, lib, vault_ref, target, hints, &admin, level)?;
        let library = Library {
            ctx: ctx.clone(),
            store,
            catalog_keys: CatalogKeys::new(k2.clone()),
            engine,
            members: Mutex::new((signed.clone(), list.clone())),
            name: name.to_owned(),
            write: Mutex::default(),
            commits: Mutex::default(),
        };
        library.publish_catalog()?;
        Ok(library)
    };
    build().inspect_err(|_| {
        // Nobody can use a half-created library.
        let _ = ctx.state.forget_library(lib);
        for what in [SECRET, ADMIN, VAULT_CACHE] {
            let _ = secrets.delete(&secret_name(lib, what));
        }
    })
}

/// Make sure a node knows the current member list.
fn register(
    ctx: &Context,
    lib: LibraryId,
    node: &OnlineNode,
    signed: &Signed,
    counter: u64,
) -> Result<()> {
    let id = node.client.id;
    let known = match ctx.note(&id, node.client.members(lib)) {
        Ok(s) => MemberList::verify(&s, lib)?.counter,
        Err(NodeError::Unreachable(_)) => return Ok(()),
        // Unknown library, or a node whose list does not contain us yet.
        Err(_) => 0,
    };
    if known < counter {
        match ctx.note(&id, node.client.put_members(lib, signed)) {
            Ok(()) | Err(NodeError::Unreachable(_)) => {}
            Err(e) => return Err(Error::Node { node: id, message: e.to_string() }),
        }
    }
    Ok(())
}

pub(crate) fn open(ctx: &Arc<Context>, lib: LibraryId) -> Result<Library> {
    let row = ctx
        .state
        .libraries()?
        .into_iter()
        .find(|r| r.lib == lib)
        .ok_or_else(|| Error::NotFound(format!("library {lib}")))?;
    let signed = ctx
        .state
        .members(lib)?
        .ok_or_else(|| Error::NotFound(format!("member list of library {lib}")))?;
    let list = MemberList::verify(&signed, lib)?;
    let keys = LibraryKeys::derive(&*read_key(ctx, &secret_name(lib, SECRET))?);
    let store = Arc::new(DistributedStore { ctx: ctx.clone(), lib, keys, level: row.level });

    let cache = secret_name(lib, VAULT_CACHE);
    let plain = match ctx.config.secrets.get(&cache)? {
        Some(p) => p,
        None => {
            let r = refs::fetch(ctx, lib, ref_names::VAULT, &list)?
                .ok_or_else(|| Error::NotFound("key vault of the library".into()))?;
            let bytes = store.get_by_target(&r.target, &r.hints)?;
            let plain = crypto::open_object(&store.keys.vault, ObjectKind::Vault, &lib, &bytes)?;
            ctx.config.secrets.set(&cache, &plain)?;
            plain.into()
        }
    };
    let vault: Vault = from_cbor(&plain)?;
    let engine = ctx.config.engine.open(store.clone(), &vault.engine_secret.clone().into())?;
    Ok(Library {
        ctx: ctx.clone(),
        store,
        catalog_keys: CatalogKeys::new(Key::new(vault.k2)),
        engine,
        members: Mutex::new((signed, list)),
        name: row.name,
        write: Mutex::default(),
        commits: Mutex::default(),
    })
}

pub(crate) fn rebuild(
    ctx: &Arc<Context>,
    lib: LibraryId,
    name: &str,
    level: SecurityLevel,
) -> Result<Library> {
    if ctx.state.libraries()?.iter().any(|r| r.lib == lib) {
        return Err(Error::InvalidInput("the library is already known".into()));
    }
    ctx.probe(true)?;
    let mut newest: Option<(Signed, MemberList)> = None;
    for node in ctx.online_nodes()? {
        let Ok(signed) = ctx.note(&node.client.id, node.client.members(lib)) else { continue };
        match MemberList::verify(&signed, lib) {
            Ok(l) if newest.as_ref().is_none_or(|(_, n)| l.counter > n.counter) => {
                newest = Some((signed, l));
            }
            Ok(_) => {}
            Err(e) => log::warn!("node {:?} serves a bad member list: {e}", node.client.id),
        }
    }
    let (signed, _) =
        newest.ok_or_else(|| Error::NotFound(format!("no reachable node knows library {lib}")))?;
    ctx.state.put_library(&LibraryRow { lib, name: name.to_owned(), level })?;
    ctx.state.put_members(lib, &signed)?;
    let build = || {
        let library = open(ctx, lib)?;
        library.sync()?;
        Ok(library)
    };
    build().inspect_err(|_| {
        let _ = ctx.state.forget_library(lib);
    })
}

impl Library {
    pub fn info(&self) -> LibraryInfo {
        LibraryInfo { id: self.store.lib, name: self.name.clone(), level: self.store.level }
    }

    fn lib(&self) -> LibraryId {
        self.store.lib
    }

    // ---- synchronisation with the nodes

    /// Bring nodes up to date and read what other devices have published.
    ///
    /// Called by the operations that need it. Frontends may call it at start.
    pub fn sync(&self) -> Result<()> {
        let _guard = lock(&self.write);
        self.sync_locked()
    }

    fn sync_locked(&self) -> Result<()> {
        let (signed, list) = lock(&self.members).clone();
        for node in self.ctx.online_nodes()? {
            if let Err(e) = register(&self.ctx, self.lib(), &node, &signed, list.counter) {
                log::warn!("node {:?} does not accept the library: {e}", node.client.id);
                continue;
            }
            refs::push_known(&self.ctx, self.lib(), &node)?;
        }
        self.pull_catalog(&list)?;
        self.store.send_tombstones()
    }

    fn pull_catalog(&self, members: &MemberList) -> Result<()> {
        for member in &members.members {
            let name = ref_names::catalog_name(&member.key);
            let Some(r) = refs::fetch(&self.ctx, self.lib(), &name, members)? else { continue };
            // The manifest is remembered like a segment to skip known ones.
            if self.ctx.state.has_segment(self.lib(), &r.target.object)? {
                continue;
            }
            let manifest = self.read_manifest(&r)?;
            for s in &manifest.segments {
                if self.ctx.state.has_segment(self.lib(), &s.target.object)? {
                    continue;
                }
                let bytes = self.store.get_by_target(&s.target, &s.hints)?;
                let segment: Segment = from_cbor(&crypto::open_object(
                    &self.catalog_keys.k2,
                    ObjectKind::CatalogSegment,
                    &self.lib(),
                    &bytes,
                )?)?;
                self.ctx.state.apply(
                    self.lib(),
                    &segment.entries,
                    Some(&s.target.object),
                    false,
                    |o, n| self.store.open_name(o, n),
                )?;
            }
            self.ctx.state.add_segments(self.lib(), &[r.target.object])?;
        }
        Ok(())
    }

    fn read_manifest(&self, r: &SignedRef) -> Result<Manifest> {
        let bytes = self.store.get_by_target(&r.target, &r.hints)?;
        let plain = crypto::open_object(
            &self.catalog_keys.k2,
            ObjectKind::CatalogManifest,
            &self.lib(),
            &bytes,
        )?;
        Ok(from_cbor(&plain)?)
    }

    fn put_catalog_object(
        &self,
        kind: ObjectKind,
        plain: &[u8],
    ) -> Result<(Target, Vec<PublicKey>)> {
        let bytes = crypto::seal_object(&self.catalog_keys.k2, kind, &self.lib(), plain);
        let id = self.catalog_keys.object_id(&self.ctx.device.public(), &bytes);
        self.store.put_unlisted(id, &bytes)
    }

    /// Write local catalog changes as new segments and publish them.
    fn publish_catalog(&self) -> Result<()> {
        let (entries, last) = self.ctx.state.pending(self.lib())?;
        if entries.is_empty() {
            return Ok(());
        }
        let name = ref_names::catalog_name(&self.ctx.device.public());
        let mut manifest = match self.ctx.state.get_ref(self.lib(), &name)? {
            Some((_, r)) => self.read_manifest(&r)?,
            None => Manifest::default(),
        };
        let mut known = Vec::new();
        for chunk in entries.chunks(SEGMENT_ENTRIES) {
            let plain = to_cbor(&Segment { entries: chunk.to_vec() });
            let (target, hints) = self.put_catalog_object(ObjectKind::CatalogSegment, &plain)?;
            known.push(target.object);
            manifest.segments.push(SegmentRef { target, hints });
        }
        let (target, hints) =
            self.put_catalog_object(ObjectKind::CatalogManifest, &to_cbor(&manifest))?;
        known.push(target.object);
        let level = self.store.level;
        refs::publish(&self.ctx, self.lib(), name, target, hints, &self.ctx.device, level)?;
        self.ctx.state.add_segments(self.lib(), &known)?;
        self.ctx.state.clear_pending(self.lib(), last)
    }

    // ---- backup

    /// Back up `source` as a new snapshot.
    ///
    /// After an error or cancellation the library is unchanged for all
    /// readers. The next backup uses what was already uploaded and indexed.
    pub fn backup(
        &self,
        source: &BackupSource,
        options: &BackupOptions,
        progress: Arc<dyn Progress>,
    ) -> Result<Snapshot> {
        let _guard = lock(&self.write);
        progress.update(ProgressUpdate { phase: Phase::Preparing, done: 0, total: None });
        self.sync_locked()?;
        let info = self.engine.backup(source, options, &progress)?;
        progress.update(ProgressUpdate { phase: Phase::Publishing, done: 0, total: None });
        if let Err(e) = self.commit(&info) {
            // Without a commit nobody vouches for the snapshot. Do not leave it
            // around looking like something suspicious.
            let name = ObjectName { kind: FileKind::Snapshot, id: info.id.snapshot.0 };
            if let Err(e) = self.store.tombstone(&name) {
                log::warn!("unfinished snapshot not withdrawn: {e}");
            }
            return Err(e);
        }
        Ok(snapshot(info, Some(self.ctx.device.public())))
    }

    /// Order matters: a crash may leave objects nobody refers to, but never a
    /// reference to something that is not there.
    fn commit(&self, info: &SnapshotInfo) -> Result<()> {
        let device = self.ctx.device.public();
        let name = ref_names::head_name(&device);
        let head = self.ctx.state.get_ref(self.lib(), &name)?.map(|(_, r)| r);
        let commit = Commit {
            lib: self.lib(),
            device,
            counter: head.as_ref().map_or(1, |h| h.counter + 1),
            parents: head.iter().map(|h| h.target).collect(),
            engine: "restic".into(),
            snapshot: info.id.snapshot.0,
            tree: info.id.tree.0,
            time: unix_now(),
        };
        let signed = Signed::new(&commit, &self.ctx.device).to_bytes();
        let (target, hints) =
            self.store.put_graviton(ObjectKind::Commit, &self.store.keys.content, &signed)?;
        self.publish_catalog()?;
        let level = self.store.level;
        refs::publish(&self.ctx, self.lib(), name, target, hints, &self.ctx.device, level)?;
        lock(&self.commits).insert(target.object, commit);
        Ok(())
    }

    // ---- snapshots

    fn read_commit(&self, target: &Target, hints: &[PublicKey]) -> Result<Commit> {
        if let Some(c) = lock(&self.commits).get(&target.object) {
            return Ok(c.clone());
        }
        let bytes = match self.ctx.state.object(self.lib(), &target.object)? {
            Some(meta) if meta.hash == target.object_hash => self.store.read_object(&meta)?,
            _ => self.store.get_by_target(target, hints)?,
        };
        let plain =
            crypto::open_object(&self.store.keys.content, ObjectKind::Commit, &self.lib(), &bytes)?;
        let commit: Commit = Signed::from_bytes(&plain)?.verify()?;
        if commit.lib != self.lib() || commit.engine != "restic" {
            return Err(Error::Integrity("commit does not belong to this library".into()));
        }
        lock(&self.commits).insert(target.object, commit.clone());
        Ok(commit)
    }

    /// Snapshots vouched for by a signed commit, with the signing device.
    fn signed_snapshots(&self) -> Result<HashMap<SnapshotRef, PublicKey>> {
        let members = lock(&self.members).1.clone();
        let mut out = HashMap::new();
        for member in members.members.iter().filter(|m| members.is_writer(&m.key)) {
            let name = ref_names::head_name(&member.key);
            let Some(head) = refs::fetch(&self.ctx, self.lib(), &name, &members)? else {
                continue;
            };
            let mut next = Some((head.target, head.hints));
            let mut newer = u64::MAX;
            while let Some((target, hints)) = next.take() {
                let commit = self.read_commit(&target, &hints)?;
                // A head's history is a chain of this device with falling counters.
                if commit.device != member.key || commit.counter >= newer {
                    return Err(Error::Integrity("commit history is inconsistent".into()));
                }
                newer = commit.counter;
                let id = SnapshotRef {
                    snapshot: EngineId(commit.snapshot),
                    tree: EngineId(commit.tree),
                };
                out.insert(id, member.key);
                next = commit.parents.first().map(|p| (*p, Vec::new()));
            }
        }
        Ok(out)
    }

    /// All snapshots, newest first.
    pub fn snapshots(&self) -> Result<Vec<Snapshot>> {
        let signed = self.signed_snapshots()?;
        let mut out: Vec<Snapshot> = self
            .engine
            .snapshots()?
            .into_iter()
            .map(|i| {
                let by = signed.get(&i.id).copied();
                snapshot(i, by)
            })
            .collect();
        out.sort_by_key(|s| std::cmp::Reverse(s.time_ms));
        Ok(out)
    }

    /// List a directory of a snapshot. Paths use `/`, the root is `""`.
    pub fn list_dir(&self, snapshot: &SnapshotRef, path: &str) -> Result<Vec<DirEntry>> {
        self.engine.list_dir(snapshot, path)
    }

    /// Restore files and folders into the directory `target`. See
    /// [`BackupEngine::restore`].
    pub fn restore(
        &self,
        snapshot: &SnapshotRef,
        selection: &[String],
        target: &Path,
        progress: Arc<dyn Progress>,
    ) -> Result<RestoreStats> {
        progress.update(ProgressUpdate { phase: Phase::Preparing, done: 0, total: None });
        self.engine.restore(snapshot, selection, target, &progress)
    }

    /// Write one file of a snapshot to `out`, for targets that are not paths.
    pub fn read_file(&self, snapshot: &SnapshotRef, path: &str, out: &mut dyn Write) -> Result<()> {
        self.engine.read_file(snapshot, path, out)
    }

    /// Remove snapshots and the data only they need. Nodes delete after their
    /// grace period.
    pub fn forget(
        &self,
        snapshots: &[SnapshotRef],
        progress: Arc<dyn Progress>,
    ) -> Result<PruneStats> {
        let _guard = lock(&self.write);
        self.sync_locked()?;
        let forget: HashSet<&SnapshotRef> = snapshots.iter().collect();
        let keep: Vec<SnapshotRef> = self
            .engine
            .snapshots()?
            .into_iter()
            .map(|i| i.id)
            .filter(|id| !forget.contains(id))
            .collect();
        let stats = self.engine.prune(&keep, &progress)?;
        // First the catalog without the objects, then their removal.
        self.publish_catalog()?;
        self.store.send_tombstones()?;
        Ok(stats)
    }

    // ---- health

    /// State of the library according to the local catalog and the nodes that
    /// are online. Does not ask for proofs, see [`Self::check`].
    pub fn status(&self) -> Result<LibraryStatus> {
        let online: HashSet<PublicKey> =
            self.ctx.online_nodes()?.iter().map(|n| n.client.id).collect();
        let mut status = LibraryStatus {
            protection: Protection::Empty,
            objects: 0,
            stored_bytes: 0,
            degraded_objects: 0,
            unreadable_objects: 0,
            tolerated_failures: 0,
            nodes: Vec::new(),
        };
        let mut nodes: BTreeMap<PublicKey, NodeUsage> = BTreeMap::new();
        let mut tolerated = u32::MAX;
        for meta in self.ctx.state.objects(self.lib())? {
            let mut by_index: HashMap<u16, HashSet<PublicKey>> = HashMap::new();
            let len = shard_file_len(&meta)?;
            for p in self.ctx.state.placements(self.lib(), &meta.object)? {
                let usage = nodes.entry(p.node).or_insert(NodeUsage {
                    node: p.node,
                    shards: 0,
                    stored_bytes: 0,
                });
                usage.shards += 1;
                usage.stored_bytes += len;
                if online.contains(&p.node) {
                    by_index.entry(p.index).or_default().insert(p.node);
                }
            }
            status.objects += 1;
            status.stored_bytes += meta.length;
            status.degraded_objects += u64::from(by_index.len() < usize::from(meta.n));
            status.unreadable_objects += u64::from(by_index.len() < usize::from(meta.k));
            tolerated = tolerated.min(tolerated_failures(&by_index, meta.k.into()));
        }
        status.nodes = nodes.into_values().collect();
        if status.objects > 0 {
            status.tolerated_failures = tolerated;
            status.protection = if status.unreadable_objects > 0 {
                Protection::AtRisk
            } else if status.degraded_objects > 0 {
                Protection::Degraded
            } else {
                Protection::Protected
            };
        }
        Ok(status)
    }

    /// Let every node prove that it still holds its shards, and check the
    /// engine's structures. With `read_data` all content is read as well.
    pub fn check(&self, read_data: bool, progress: Arc<dyn Progress>) -> Result<CheckReport> {
        let _guard = lock(&self.write);
        self.sync_locked()?;
        let mut jobs: HashMap<PublicKey, Vec<_>> = HashMap::new();
        for meta in self.ctx.state.objects(self.lib())? {
            let len = shard_file_len(&meta)?;
            for p in self.ctx.state.placements(self.lib(), &meta.object)? {
                jobs.entry(p.node).or_default().push((meta.object, p, len));
            }
        }
        let total = jobs.values().map(|j| j.len() as u64).sum();
        let done = std::sync::atomic::AtomicU64::new(0);
        let mut report = CheckReport::default();
        let mut lost = Vec::new();
        let nodes = self.ctx.online_nodes()?;

        let results: Vec<Outcome> = std::thread::scope(|s| {
            let mut threads = Vec::new();
            for (id, shards) in &jobs {
                let Some(node) = nodes.iter().find(|n| n.client.id == *id) else {
                    report.shards_unreachable += shards.len() as u64;
                    continue;
                };
                let per_thread = shards.len().div_ceil(CHECK_THREADS_PER_NODE).max(1);
                for part in shards.chunks(per_thread) {
                    let (done, progress) = (&done, &progress);
                    threads.push(s.spawn(move || {
                        let mut out = Outcome::default();
                        for (object, p, len) in part {
                            if progress.is_cancelled() {
                                break;
                            }
                            let key = crate::net::ShardKey {
                                lib: self.lib(),
                                object: *object,
                                index: p.index,
                            };
                            let groups = random_groups(bao::group_count(*len));
                            let result = node.client.challenge(&key, *len, &p.root, groups);
                            match result {
                                Ok(_) => out.ok += 1,
                                Err(e) if proves_loss(&e) => {
                                    log::warn!("{object:?}/{} on {:?}: {e}", p.index, p.node);
                                    out.lost.push(ShardLost {
                                        object: *object,
                                        index: p.index,
                                        node: p.node,
                                    });
                                }
                                Err(_) => out.unreachable += 1,
                            }
                            let done = done.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
                            progress.update(ProgressUpdate {
                                phase: Phase::Checking,
                                done,
                                total: Some(total),
                            });
                        }
                        out
                    }));
                }
            }
            threads.into_iter().map(|t| t.join().expect("check thread panicked")).collect()
        });
        if progress.is_cancelled() {
            return Err(Error::Cancelled);
        }

        let mut failed: HashMap<PublicKey, u64> = HashMap::new();
        for r in results {
            report.shards_ok += r.ok;
            report.shards_unreachable += r.unreachable;
            for l in r.lost {
                *failed.entry(l.node).or_default() += 1;
                lost.push(Entry::ShardLost(l));
            }
        }
        report.shards_failed = failed.into_iter().collect();
        report.shards_failed.sort();
        if !lost.is_empty() {
            let open = |o: &ObjectId, n: &[u8]| self.store.open_name(o, n);
            self.ctx.state.apply(self.lib(), &lost, None, true, open)?;
            self.publish_catalog()?;
        }
        report.engine_problems = self.engine.check(read_data, &progress)?;
        Ok(report)
    }

    /// Reassemble the complete repository in a directory. Stock restic can open
    /// it with [`Self::escape_hatch_password`] (rule D7).
    pub fn export(&self, dir: &Path) -> Result<()> {
        let out = LocalDirStore::new(dir)?;
        for kind in FileKind::ALL {
            for (name, _) in self.store.list(kind)? {
                out.put(&name, self.store.get(&name)?)?;
            }
        }
        Ok(())
    }

    /// Password for an exported repository. It opens everything in the library.
    pub fn escape_hatch_password(&self) -> zeroize::Zeroizing<String> {
        self.store.keys.escape_hatch.clone()
    }
}

#[derive(Default)]
struct Outcome {
    ok: u64,
    unreachable: u64,
    lost: Vec<ShardLost>,
}

/// Whether a failed challenge shows that the shard is gone or damaged, as
/// opposed to a node that is offline or refuses to talk to us.
fn proves_loss(e: &NodeError) -> bool {
    matches!(e, NodeError::BadAnswer(_)) || e.is_not_found()
}

fn random_groups(count: u64) -> Vec<u64> {
    let mut groups: Vec<u64> = (0..CHALLENGE_GROUPS)
        .map(|_| u64::from_le_bytes(graviton_proto::random_bytes()) % count)
        .collect();
    groups.sort_unstable();
    groups.dedup();
    groups
}

fn snapshot(info: SnapshotInfo, signed_by: Option<PublicKey>) -> Snapshot {
    Snapshot {
        id: info.id,
        time_ms: info.time_ms,
        host: info.host,
        paths: info.paths,
        stats: info.stats,
        signed_by,
    }
}

/// Number of nodes that may fail in the worst case with k shards remaining.
fn tolerated_failures(by_index: &HashMap<u16, HashSet<PublicKey>>, k: usize) -> u32 {
    let mut remaining = by_index.clone();
    let mut failures = 0;
    loop {
        // Taking away the node with most shards is the worst single failure.
        let mut load: HashMap<PublicKey, usize> = HashMap::new();
        for node in remaining.values().flatten() {
            *load.entry(*node).or_default() += 1;
        }
        let Some((worst, _)) = load.into_iter().max_by_key(|(_, n)| *n) else { return failures };
        for nodes in remaining.values_mut() {
            nodes.remove(&worst);
        }
        remaining.retain(|_, nodes| !nodes.is_empty());
        if remaining.len() < k {
            return failures;
        }
        failures += 1;
    }
}
