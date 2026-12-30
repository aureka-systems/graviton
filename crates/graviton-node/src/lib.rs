//! Graviton storage node.
//!
//! Stores shards it cannot read, answers storage challenges and never deletes
//! on request (docs/protocol-shards.md section 7). Runs on Windows and Linux.

mod error;
mod server;
mod storage;

use std::{
    fs,
    future::Future,
    io,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use graviton_proto::{PublicKey, sign::KeyPair, unix_now};

pub use storage::Peer;
use storage::Storage;

#[derive(Debug, Clone)]
pub struct NodeConfig {
    /// Holds the node key, the index and all shards.
    pub data_dir: PathBuf,
    /// Bytes this node offers to all libraries together.
    pub capacity: u64,
    /// Bytes a single library may use.
    pub quota_per_library: u64,
    /// Delay between a tombstone and the removal. Clients cannot shorten it.
    pub grace: Duration,
}

impl NodeConfig {
    pub fn new(data_dir: impl Into<PathBuf>) -> Self {
        Self {
            data_dir: data_dir.into(),
            capacity: 100 << 30,
            quota_per_library: 100 << 30,
            grace: Duration::from_secs(7 * 24 * 3600),
        }
    }
}

/// An open storage node.
#[derive(Clone)]
pub struct Node {
    key: Arc<KeyPair>,
    storage: Arc<Storage>,
}

const SWEEP_INTERVAL: Duration = Duration::from_secs(60);

impl Node {
    /// Open the data directory. Creates it and a new node key on first use.
    pub fn open(config: NodeConfig) -> anyhow::Result<Self> {
        fs::create_dir_all(&config.data_dir)?;
        let key = load_key(&config.data_dir.join("node.key"))?;
        let storage = Storage::open(&config)?;
        Ok(Self { key: Arc::new(key), storage: Arc::new(storage) })
    }

    pub fn id(&self) -> PublicKey {
        self.key.public()
    }

    /// Put a device on the allow-list. It may then create libraries here.
    pub fn allow(&self, key: &PublicKey, label: &str) -> anyhow::Result<()> {
        Ok(self.storage.allow(key, label)?)
    }

    /// Take a device off the allow-list. Libraries it belongs to stay, their
    /// members keep access to them.
    pub fn deny(&self, key: &PublicKey) -> anyhow::Result<bool> {
        Ok(self.storage.deny(key)?)
    }

    pub fn peers(&self) -> anyhow::Result<Vec<Peer>> {
        Ok(self.storage.peers()?)
    }

    /// Execute all tombstones that are due at `now`. Returns the number of
    /// removed shards. [`Self::serve`] does this regularly.
    pub fn sweep(&self, now: u64) -> anyhow::Result<u64> {
        Ok(self.storage.sweep(now)?)
    }

    /// Serve requests until `shutdown` completes.
    pub async fn serve(
        self,
        listener: tokio::net::TcpListener,
        shutdown: impl Future<Output = ()> + Send + 'static,
    ) -> io::Result<()> {
        let storage = self.storage.clone();
        let sweeper = tokio::spawn(async move {
            let mut interval = tokio::time::interval(SWEEP_INTERVAL);
            loop {
                interval.tick().await;
                let storage = storage.clone();
                match tokio::task::spawn_blocking(move || storage.sweep(unix_now())).await {
                    Ok(Ok(0)) => {}
                    Ok(Ok(n)) => log::info!("removed {n} shards after their grace period"),
                    Ok(Err(e)) => log::error!("removing shards failed: {e}"),
                    Err(e) => log::error!("removing shards failed: {e}"),
                }
            }
        });
        let app = server::router(self.key, self.storage);
        let result = axum::serve(listener, app).with_graceful_shutdown(shutdown).await;
        sweeper.abort();
        result
    }
}

fn load_key(path: &Path) -> anyhow::Result<KeyPair> {
    use anyhow::Context;
    match fs::read_to_string(path) {
        Ok(text) => {
            let mut seed = [0u8; 32];
            hex::decode_to_slice(text.trim(), &mut seed)
                .with_context(|| format!("{} is damaged", path.display()))?;
            Ok(KeyPair::from_seed(&seed))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            use std::io::Write;
            let key = KeyPair::generate();
            let mut options = fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let mut file = options.open(path)?;
            file.write_all(hex::encode(key.seed()).as_bytes())?;
            file.sync_all()?;
            Ok(key)
        }
        Err(e) => Err(e).with_context(|| format!("cannot read {}", path.display())),
    }
}
