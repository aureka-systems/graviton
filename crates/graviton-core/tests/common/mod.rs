//! Real storage nodes on local ports, run inside the test process.
#![allow(dead_code)]

use std::{
    collections::BTreeMap,
    fs,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use graviton_core::{
    Client, ClientConfig, NodeEntry, Tier,
    engine::BackupOptions,
    net::HttpTransport,
    progress::{NoProgress, Progress},
    secrets::FileSecretStore,
    source::BackupSource,
};
use graviton_node::{Node, NodeConfig};

pub const GRACE: Duration = Duration::from_secs(3600);

pub struct TestNode {
    pub name: String,
    pub dir: PathBuf,
    pub node: Node,
    pub address: Option<SocketAddr>,
    runtime: Option<tokio::runtime::Runtime>,
}

impl TestNode {
    pub fn new(root: &Path, name: &str) -> Self {
        let dir = root.join(name);
        let node = Node::open(Self::config(&dir)).unwrap();
        let mut node = Self { name: name.into(), dir, node, address: None, runtime: None };
        node.start();
        node
    }

    fn config(dir: &Path) -> NodeConfig {
        let mut config = NodeConfig::new(dir);
        config.grace = GRACE;
        config
    }

    pub fn start(&mut self) {
        assert!(self.runtime.is_none());
        self.node = Node::open(Self::config(&self.dir)).unwrap();
        let runtime =
            tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build();
        let runtime = runtime.unwrap();
        let address = self.address.unwrap_or_else(|| ([127, 0, 0, 1], 0).into());
        let listener = runtime.block_on(tokio::net::TcpListener::bind(address)).unwrap();
        self.address = Some(listener.local_addr().unwrap());
        runtime.spawn(self.node.clone().serve(listener, std::future::pending()));
        self.runtime = Some(runtime);
    }

    /// Drop all connections and stop answering.
    pub fn stop(&mut self) {
        if let Some(runtime) = self.runtime.take() {
            runtime.shutdown_timeout(Duration::from_secs(5));
        }
    }

    /// Paths of all shard files.
    pub fn shards(&self) -> Vec<PathBuf> {
        files(&self.dir.join("shards"))
            .into_keys()
            .filter(|p| !p.ends_with(".bao"))
            .map(|p| self.dir.join("shards").join(p))
            .collect()
    }
}

pub struct Setup {
    pub dir: tempfile::TempDir,
    pub nodes: Vec<TestNode>,
}

impl Setup {
    pub fn new(nodes: usize) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let nodes = (0..nodes).map(|i| TestNode::new(dir.path(), &format!("node-{i}"))).collect();
        Self { dir, nodes }
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    pub fn config(&self, name: &str) -> ClientConfig {
        let home = self.path(name);
        let secrets = Arc::new(FileSecretStore::new(home.join("keys")).unwrap());
        let mut config = ClientConfig::new(home.join("state"), home.join("cache"), secrets);
        config.transport =
            Arc::new(HttpTransport::new(Duration::from_secs(1), Duration::from_secs(20)));
        config
    }

    /// Open a client that knows all nodes and is allowed on them.
    pub fn client(&self, name: &str) -> Client {
        self.client_with(self.config(name))
    }

    pub fn client_with(&self, config: ClientConfig) -> Client {
        let client = Client::open(config).unwrap();
        for n in &self.nodes {
            n.node.allow(&client.device_id(), "test").unwrap();
            client
                .add_node(&NodeEntry {
                    id: n.node.id(),
                    name: n.name.clone(),
                    address: n.address.unwrap().to_string(),
                    tier: Tier::Friends,
                })
                .unwrap();
        }
        client
    }
}

pub fn quiet() -> Arc<dyn Progress> {
    Arc::new(NoProgress)
}

pub fn options() -> BackupOptions {
    BackupOptions { host: "test".into(), exclude: vec![] }
}

pub fn paths(path: &Path) -> BackupSource {
    BackupSource::Paths(vec![path.to_owned()])
}

pub fn random(seed: u64, len: usize) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    let mut v = Vec::with_capacity(len + 8);
    while v.len() < len {
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        v.extend_from_slice(&x.wrapping_mul(0x2545_F491_4F6C_DD1D).to_le_bytes());
    }
    v.truncate(len);
    v
}

/// Small, medium and larger files, a duplicate, an empty file and names with
/// spaces and umlauts.
pub fn dataset(dir: &Path) {
    fs::create_dir_all(dir.join("docs/sub folder")).unwrap();
    fs::create_dir_all(dir.join("media")).unwrap();
    fs::create_dir_all(dir.join("empty dir")).unwrap();
    for i in 0..40u64 {
        let data = random(i + 1, 100 + (i as usize * 977) % 40_000);
        fs::write(dir.join(format!("docs/doc-{i:02}.bin")), data).unwrap();
    }
    fs::write(dir.join("docs/sub folder/Übersicht.txt"), "TOP-SECRET-MARKER contents\n").unwrap();
    fs::write(dir.join("docs/empty.txt"), "").unwrap();
    let photo = random(1000, 3 << 20);
    fs::write(dir.join("media/photo.raw"), &photo).unwrap();
    fs::write(dir.join("media/photo-copy.raw"), &photo).unwrap();
    fs::write(dir.join("media/video.raw"), random(1001, 7_654_321)).unwrap();
}

/// Relative path to content hash of every file below `dir`.
pub fn files(dir: &Path) -> BTreeMap<String, String> {
    fn walk(base: &Path, dir: &Path, out: &mut BTreeMap<String, String>) {
        for e in fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                walk(base, &p, out);
            } else {
                let name = p.strip_prefix(base).unwrap().to_string_lossy().replace('\\', "/");
                out.insert(name, blake3::hash(&fs::read(&p).unwrap()).to_string());
            }
        }
    }
    let mut out = BTreeMap::new();
    if dir.exists() {
        walk(dir, dir, &mut out);
    }
    out
}

/// The path of a backed-up directory inside its snapshot.
pub fn in_snapshot(library: &graviton_core::Library, snapshot: &graviton_core::Snapshot) -> String {
    let mut path = String::new();
    loop {
        let entries = library.list_dir(&snapshot.id, &path).unwrap();
        if entries.len() != 1 {
            return path;
        }
        path = format!("{path}/{}", entries[0].name).trim_start_matches('/').to_owned();
    }
}
