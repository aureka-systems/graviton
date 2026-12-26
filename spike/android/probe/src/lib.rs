//! Android feasibility spike: every part of the planned client stack in one
//! library, callable from Kotlin (UniFFI), from the Tauri UI and from a CLI.

mod net;
mod source;
mod store;

use std::{
    collections::BTreeMap,
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::{Arc, atomic::Ordering},
    time::Instant,
};

use anyhow::{Context, Result, anyhow, ensure};
use rustic_core::{
    BackupOptions, ConfigOptions, Credentials, KeyOptions, LocalDestination, LsOptions,
    RepositoryBackends, Repository, RepositoryOptions, RestoreOptions, RusticError, WriteBackend,
    repofile::{MasterKey, SnapshotFile},
};

pub use source::{FileProvider, SourceFile};
use source::ProviderSource;
use store::ShardStore;

uniffi::setup_scaffolding!();

#[derive(Debug, Clone, uniffi::Record)]
pub struct Step {
    pub name: String,
    pub ok: bool,
    pub detail: String,
    pub millis: u64,
}

#[derive(Debug, thiserror::Error, uniffi::Error)]
#[uniffi(flat_error)]
pub enum ProbeError {
    #[error("{0}")]
    Failed(String),
}

impl From<anyhow::Error> for ProbeError {
    fn from(e: anyhow::Error) -> Self {
        Self::Failed(format!("{e:#}"))
    }
}

fn rust_err(e: Box<RusticError>) -> anyhow::Error {
    anyhow!("{e}")
}

/// Deterministic pseudo-random bytes (xorshift64*).
pub(crate) fn pseudo_random(seed: u64, len: usize) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    let mut out = Vec::with_capacity(len + 8);
    while out.len() < len {
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        out.extend_from_slice(&x.wrapping_mul(0x2545_F491_4F6C_DD1D).to_le_bytes());
    }
    out.truncate(len);
    out
}

/// Runs every check. `work_dir` must be app-private and is wiped first.
#[uniffi::export]
pub fn run_all(work_dir: String) -> Vec<Step> {
    let work = PathBuf::from(work_dir).join("probe");
    let _ = fs::remove_dir_all(&work);
    let mut steps = Vec::new();
    let mut step = |name: &str, f: &mut dyn FnMut() -> Result<String>| {
        let t = Instant::now();
        let r = f();
        steps.push(Step {
            name: name.into(),
            ok: r.is_ok(),
            detail: r.unwrap_or_else(|e| format!("{e:#}")),
            millis: t.elapsed().as_millis() as u64,
        });
    };
    step("platform", &mut || Ok(platform()));
    step("engine + 4-of-8 shards", &mut || engine_roundtrip(&work));
    step("erasure coding speed", &mut ec_speed);
    step("BLAKE3 + bao proof", &mut bao_proof);
    step("keys (ed25519, X-Wing, XChaCha20)", &mut keys);
    step("SQLite (WAL)", &mut || sqlite(&work));
    step("iroh by node key, no VPN", &mut || runtime()?.block_on(net::loopback()));
    let _ = fs::remove_dir_all(&work);
    steps
}

/// Backs up everything `provider` offers into the shard store in `work_dir`
/// and returns a summary. Safe to call from a background worker: opens and
/// closes everything itself, and a second run continues from the first.
#[uniffi::export]
pub fn backup_provider(work_dir: String, provider: Arc<dyn FileProvider>) -> Result<String, ProbeError> {
    Ok(backup_inner(Path::new(&work_dir), provider)?)
}

/// Restores the newest snapshot and returns `path -> blake3` for comparison.
#[uniffi::export]
pub fn restore_hashes(work_dir: String) -> Result<std::collections::HashMap<String, String>, ProbeError> {
    let work = Path::new(&work_dir);
    let out = work.join("restored");
    let _ = fs::remove_dir_all(&out);
    let store = Arc::new(ShardStore::new(&work.join("shards")));
    restore(&store, &master_key(work)?, work, &out)?;
    Ok(hashes(&out)?.into_iter().collect())
}

/// Talks to a node outside the app (see `probe serve`).
#[uniffi::export]
pub fn remote_node(node_id: String, addr: String, shards: u32) -> Result<String, ProbeError> {
    let run = || -> Result<String> {
        runtime()?.block_on(net::exercise(node_id.parse()?, addr.parse()?, shards as usize))
    };
    Ok(run()?)
}

/// Runs a node and prints its key and port. Never returns.
pub fn serve_forever() -> Result<()> {
    runtime()?.block_on(async {
        let ep = net::serve().await?;
        println!("NODE {} {:?}", ep.id(), ep.bound_sockets());
        std::io::stdout().flush()?;
        std::future::pending::<()>().await;
        Ok(())
    })
}

fn runtime() -> Result<tokio::runtime::Runtime> {
    Ok(tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build()?)
}

// ------------------------------------------------------------------ engine

type Repo<S> = Repository<S>;

fn repository(store: &Arc<ShardStore>, work: &Path) -> Result<Repo<()>> {
    let be: Arc<dyn WriteBackend> = store.clone();
    // Never rely on the default cache directory, Android has no home directory.
    let mut opts = RepositoryOptions::default();
    opts.cache_dir = Some(work.join("cache"));
    Repository::new(&opts, &RepositoryBackends::new(be, None)).map_err(rust_err)
}

fn open(store: &Arc<ShardStore>, key: &MasterKey, work: &Path) -> Result<Repo<rustic_core::OpenStatus>> {
    let creds = Credentials::Masterkey(key.clone());
    if store.shard_dir(0).join("config").exists() || (0..8).any(|i| has_config(store, i)) {
        return repository(store, work)?.open(&creds).map_err(rust_err);
    }
    repository(store, work)?
        .init(&creds, &KeyOptions::default(), &ConfigOptions::default())
        .map_err(rust_err)
}

fn has_config(store: &ShardStore, shard: usize) -> bool {
    fs::read_dir(store.shard_dir(shard))
        .into_iter()
        .flatten()
        .flatten()
        .any(|d| d.path().join("config").exists())
}

/// Raw 64-byte engine key. The real client wraps it with an Android Keystore key.
fn master_key(work: &Path) -> Result<MasterKey> {
    let path = work.join("engine.key");
    if let Ok(raw) = fs::read(&path) {
        return Ok(serde_json::from_slice(&raw)?);
    }
    fs::create_dir_all(work)?;
    let key = MasterKey::new();
    fs::write(path, serde_json::to_vec(&key)?)?;
    Ok(key)
}

fn backup_inner(work: &Path, provider: Arc<dyn FileProvider>) -> Result<String> {
    let store = Arc::new(ShardStore::new(&work.join("shards")));
    let repo = open(&store, &master_key(work)?, work)?.to_indexed_ids().map_err(rust_err)?;
    let snap = repo
        .archive(
            &BackupOptions::default(),
            &ProviderSource::new(provider),
            SnapshotFile::default(),
            &[PathBuf::from("/library")],
        )
        .map_err(rust_err)?;
    let s = snap.summary.unwrap_or_default();
    Ok(format!(
        "snapshot {}: {} new, {} changed, {} unmodified files, {} KiB new data, {} KiB of shards written",
        &snap.id.to_string()[..8],
        s.files_new,
        s.files_changed,
        s.files_unmodified,
        s.data_added >> 10,
        store.written.load(Ordering::Relaxed) >> 10,
    ))
}

fn restore(store: &Arc<ShardStore>, key: &MasterKey, work: &Path, out: &Path) -> Result<()> {
    let repo = open(store, key, work)?.to_indexed().map_err(rust_err)?;
    let node = repo.node_from_snapshot_path("latest", |_| true).map_err(rust_err)?;
    let ls = repo.ls(&node, &LsOptions::default()).map_err(rust_err)?;
    let dest = LocalDestination::new(&format!("{}/", out.display()), true, false).map_err(rust_err)?;
    // SELinux forbids changing the owner of app files.
    let opts = RestoreOptions::default().no_ownership(true);
    let plan = repo.prepare_restore(&opts, ls.clone(), &dest, false).map_err(rust_err)?;
    repo.restore(plan, &opts, ls, &dest).map_err(rust_err)
}

fn hashes(dir: &Path) -> Result<BTreeMap<String, String>> {
    let mut out = BTreeMap::new();
    let mut todo = vec![dir.to_path_buf()];
    while let Some(d) = todo.pop() {
        for e in fs::read_dir(&d)? {
            let p = e?.path();
            if p.is_dir() {
                todo.push(p);
            } else {
                let mut data = Vec::new();
                fs::File::open(&p)?.read_to_end(&mut data)?;
                let rel = p.strip_prefix(dir)?.to_string_lossy();
                let rel = rel.strip_prefix("library/").unwrap_or(&rel).to_string();
                out.insert(rel, blake3::hash(&data).to_hex().to_string());
            }
        }
    }
    Ok(out)
}

/// Plain directory as `FileProvider` (what Kotlin does with content URIs).
pub struct DirProvider {
    pub root: PathBuf,
    /// Kill the whole process when this many files were opened.
    pub abort_after: Option<usize>,
    pub opened: std::sync::atomic::AtomicUsize,
}

impl DirProvider {
    pub fn new(root: &Path) -> Self {
        Self { root: root.into(), abort_after: None, opened: Default::default() }
    }
}

impl FileProvider for DirProvider {
    fn files(&self) -> Vec<SourceFile> {
        let mut out = Vec::new();
        let mut todo = vec![self.root.clone()];
        while let Some(d) = todo.pop() {
            for e in fs::read_dir(&d).into_iter().flatten().flatten() {
                let (p, m) = (e.path(), e.metadata().unwrap());
                if m.is_dir() {
                    todo.push(p);
                    continue;
                }
                let modified = m.modified().unwrap().duration_since(std::time::UNIX_EPOCH).unwrap();
                out.push(SourceFile {
                    path: p.strip_prefix(&self.root).unwrap().to_string_lossy().into(),
                    size: m.len(),
                    modified_ms: modified.as_millis() as i64,
                });
            }
        }
        out
    }

    fn open(&self, path: String) -> i32 {
        use std::os::fd::IntoRawFd;
        if Some(self.opened.fetch_add(1, Ordering::Relaxed)) == self.abort_after {
            std::process::abort();
        }
        fs::File::open(self.root.join(path)).map_or(-1, |f| f.into_raw_fd())
    }
}

/// `count` files of `kib` KiB plus one 8 MiB file.
pub fn write_dataset(dir: &Path, count: u64, kib: usize) -> Result<()> {
    for i in 0..count {
        let p = dir.join(format!("album{}/img-{i:04}.jpg", i % 5));
        fs::create_dir_all(p.parent().context("no parent")?)?;
        fs::write(p, pseudo_random(i + 1, kib << 10))?;
    }
    Ok(fs::write(dir.join("video.mp4"), pseudo_random(7, 8 << 20))?)
}

fn engine_roundtrip(work: &Path) -> Result<String> {
    let src = work.join("src");
    write_dataset(&src, 40, 512)?;
    let expected = hashes(&src)?;
    let first = backup_inner(work, Arc::new(DirProvider::new(&src)))?;
    let second = backup_inner(work, Arc::new(DirProvider::new(&src)))?;
    ensure!(second.contains("0 KiB new data"), "second run stored data again: {second}");

    // Two of four nodes gone, one shard on a third node damaged would leave 3
    // good shards, so damage first and check detection with all nodes present.
    let store = Arc::new(ShardStore::new(&work.join("shards")));
    let victim = fs::read_dir(store.shard_dir(0).join("data"))?.next().context("no pack")??.path();
    let mut raw = fs::read(&victim)?;
    let mid = raw.len() / 2;
    raw[mid] ^= 1;
    fs::write(&victim, raw)?;
    let key = master_key(work)?;
    restore(&store, &key, work, &work.join("out1"))?;
    ensure!(hashes(&work.join("out1"))? == expected, "restore with a damaged shard differs");
    let damaged = store.bad_shards.load(Ordering::Relaxed);
    ensure!(damaged > 0, "damage was not noticed");

    // nodes 0 and 1 (shards 0-3, all data shards) offline, no local cache
    fs::remove_dir_all(work.join("shards/node0"))?;
    fs::remove_dir_all(work.join("shards/node1"))?;
    fs::remove_dir_all(work.join("cache"))?;
    let store = Arc::new(ShardStore::new(&work.join("shards")));
    restore(&store, &key, work, &work.join("out2"))?;
    ensure!(hashes(&work.join("out2"))? == expected, "restore from parity shards differs");
    Ok(format!("{first}; damaged shard detected; {} files restored with 2 of 4 nodes gone", expected.len()))
}

// ------------------------------------------------------------------- pieces

fn platform() -> String {
    let cores = std::thread::available_parallelism().map_or(0, |n| n.get());
    let page = fs::read_to_string("/proc/self/smaps")
        .ok()
        .and_then(|s| s.lines().find(|l| l.starts_with("KernelPageSize")).map(|l| l.split_whitespace().skip(1).collect::<Vec<_>>().join(" ")))
        .unwrap_or_else(|| "?".into());
    format!("{} {}, {cores} cores, page size {page}", std::env::consts::OS, std::env::consts::ARCH)
}

fn mib_per_s(bytes: usize, t: Instant) -> f64 {
    bytes as f64 / 1048576.0 / t.elapsed().as_secs_f64()
}

fn ec_speed() -> Result<String> {
    let data = pseudo_random(3, 16 << 20);
    let t = Instant::now();
    let shards = store::encode(&data)?;
    let enc = mib_per_s(data.len(), t);
    let t = Instant::now();
    let (back, _) = store::decode(shards.into_iter().enumerate().skip(4).map(|(i, s)| (i, Some(s))))?;
    let dec = mib_per_s(data.len(), t);
    ensure!(back == data, "decode differs");
    let t = Instant::now();
    std::hint::black_box(blake3::hash(&data));
    Ok(format!("encode {enc:.0} MiB/s, decode from parity {dec:.0} MiB/s, BLAKE3 {:.0} MiB/s (one thread)", mib_per_s(data.len(), t)))
}

fn bao_proof() -> Result<String> {
    use bao_tree::{BlockSize, ByteRanges, io::{outboard::PreOrderOutboard, round_up_to_chunks, sync::{CreateOutboard, decode_ranges, encode_ranges_validated}}};
    let shard = pseudo_random(5, 2 << 20);
    let ob = PreOrderOutboard::<Vec<u8>>::create(std::io::Cursor::new(&shard), BlockSize::from_chunk_log(4))?;
    ensure!(ob.root == blake3::hash(&shard), "root is not the BLAKE3 hash");
    let ranges = round_up_to_chunks(&ByteRanges::from(700_000..708_192));
    let mut proof = Vec::new();
    encode_ranges_validated(&shard[..], &ob, &ranges, &mut proof)?;
    let check = |proof: &[u8]| {
        let mut out = Vec::new();
        let mut empty = PreOrderOutboard { tree: ob.tree, root: ob.root, data: vec![] };
        decode_ranges(proof, &ranges, &mut out, &mut empty).is_ok()
    };
    ensure!(check(&proof), "valid proof refused");
    let size = proof.len();
    proof[size / 2] ^= 1;
    ensure!(!check(&proof), "forged proof accepted");
    Ok(format!("8 KiB of a 2 MiB shard proven with {size} bytes, forged proof refused"))
}

fn keys() -> Result<String> {
    use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce, aead::Aead};
    use ed25519_dalek::{Signer, SigningKey, Verifier};
    use x_wing::{Decapsulate, Encapsulate, Generate, KeyExport, XWingKem, Kem};

    let seed: [u8; 32] = iroh::SecretKey::generate().to_bytes();
    let signing = SigningKey::from_bytes(&seed);
    let sig = signing.sign(b"tombstone");
    signing.verifying_key().verify(b"tombstone", &sig)?;
    ensure!(signing.verifying_key().verify(b"other", &sig).is_err(), "bad signature accepted");

    let (dk, ek) = XWingKem::generate_keypair();
    let (ct, sender) = ek.encapsulate();
    let receiver = dk.decapsulate(&ct);
    ensure!(sender == receiver, "X-Wing secrets differ");
    let _ = (x_wing::DecapsulationKey::generate(), ek.to_bytes());

    let aead = XChaCha20Poly1305::new_from_slice(&receiver)?;
    let nonce = XNonce::from([7u8; 24]);
    let boxed = aead.encrypt(&nonce, &b"library secret"[..]).map_err(|e| anyhow!("{e}"))?;
    ensure!(aead.decrypt(&nonce, &boxed[..]).map_err(|e| anyhow!("{e}"))? == b"library secret");
    Ok("sign, wrap and open work".into())
}

fn sqlite(work: &Path) -> Result<String> {
    fs::create_dir_all(work)?;
    let mut db = rusqlite::Connection::open(work.join("state.db"))?;
    let mode: String = db.query_row("PRAGMA journal_mode=WAL", [], |r| r.get(0))?;
    db.execute("CREATE TABLE job(id INTEGER PRIMARY KEY, object BLOB, done INTEGER)", [])?;
    let tx = db.transaction()?;
    for i in 0..1000 {
        tx.execute("INSERT INTO job(object, done) VALUES (?1, ?2)", (vec![i as u8; 32], i % 2))?;
    }
    tx.commit()?;
    let open: i64 = db.query_row("SELECT count(*) FROM job WHERE done = 0", [], |r| r.get(0))?;
    ensure!(open == 500 && mode == "wal", "mode {mode}, open {open}");
    Ok(format!("SQLite {}, journal {mode}", rusqlite::version()))
}
