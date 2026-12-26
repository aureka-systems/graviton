//! One device: its keys, its address book and its libraries.

use std::{
    collections::HashMap,
    fs::{self, File},
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use graviton_proto::{LibraryId, PublicKey, sign::KeyPair};

use crate::{
    Error, Library, LibraryInfo, Result, SecurityLevel,
    engine::{EngineFactory, rustic::RusticFactory},
    library,
    net::{HttpTransport, NodeClient, NodeError, Transport},
    secrets::{SecretBytes, SecretStore},
    state::State,
    store::distributed::StoragePolicy,
};

/// Who runs a node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Tier {
    Friends,
    Peoples,
    Cloud,
}

impl Tier {
    pub(crate) fn code(self) -> i64 {
        match self {
            Self::Friends => 1,
            Self::Peoples => 2,
            Self::Cloud => 3,
        }
    }

    pub(crate) fn from_code(code: i64) -> Self {
        match code {
            2 => Self::Peoples,
            3 => Self::Cloud,
            _ => Self::Friends,
        }
    }
}

/// An entry of the address book.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeEntry {
    pub id: PublicKey,
    /// Shown to the user, e.g. `Anna`.
    pub name: String,
    /// Interpreted by the [`Transport`]. For HTTP: `host:port`.
    pub address: String,
    pub tier: Tier,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeStatus {
    pub node: NodeEntry,
    pub online: bool,
    /// Space the node still offers. `None` while it is offline.
    pub free_bytes: Option<u64>,
    /// Why the node counts as offline.
    pub problem: Option<String>,
}

/// Shard data exchanged with a node since the [`Client`] was opened.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Traffic {
    pub sent_bytes: u64,
    pub received_bytes: u64,
}

/// Everything the core needs from its environment.
pub struct ClientConfig {
    /// Private to this client. Holds the state database.
    pub state_dir: PathBuf,
    /// May be deleted at any time. Holds encrypted index files only.
    pub cache_dir: PathBuf,
    pub secrets: Arc<dyn SecretStore>,
    pub transport: Arc<dyn Transport>,
    pub engine: Arc<dyn EngineFactory>,
    pub policy: StoragePolicy,
}

impl ClientConfig {
    /// HTTP transport, rustic engine, default storage policy.
    pub fn new(
        state_dir: impl Into<PathBuf>,
        cache_dir: impl Into<PathBuf>,
        secrets: Arc<dyn SecretStore>,
    ) -> Self {
        let cache_dir = cache_dir.into();
        Self {
            state_dir: state_dir.into(),
            engine: Arc::new(RusticFactory::new(Some(cache_dir.clone()))),
            cache_dir,
            secrets,
            transport: Arc::new(HttpTransport::default()),
            policy: StoragePolicy::default(),
        }
    }
}

const DEVICE_KEY: &str = "device-signing-key";

pub(crate) struct Context {
    pub config: ClientConfig,
    pub state: State,
    pub device: Arc<KeyPair>,
    health: Mutex<HashMap<PublicKey, Health>>,
    traffic: Mutex<HashMap<PublicKey, Traffic>>,
    _lock: File,
}

struct Health {
    checked: Instant,
    /// Free bytes, or why the node is considered offline.
    result: std::result::Result<u64, String>,
}

/// How long a node is assumed to stay as it was last seen.
const ONLINE_TTL: Duration = Duration::from_secs(60);
const OFFLINE_TTL: Duration = Duration::from_secs(20);

/// A node that answered its last handshake.
#[derive(Clone)]
pub(crate) struct OnlineNode {
    pub client: NodeClient,
    pub tier: Tier,
    pub free_bytes: u64,
}

impl Context {
    pub fn node_client(&self, entry: &NodeEntry) -> NodeClient {
        NodeClient::new(
            entry.id,
            entry.address.clone(),
            self.device.clone(),
            self.config.transport.clone(),
        )
    }

    fn health(&self) -> std::sync::MutexGuard<'_, HashMap<PublicKey, Health>> {
        self.health.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Treat a node as offline for a while after a broken connection.
    pub fn mark_offline(&self, node: &PublicKey, reason: String) {
        log::warn!("node {node:?} is offline: {reason}");
        self.health().insert(*node, Health { checked: Instant::now(), result: Err(reason) });
    }

    /// Handshake with every node whose last check is too old, in parallel.
    pub fn probe(&self, force: bool) -> Result<Vec<NodeStatus>> {
        let nodes = self.state.nodes()?;
        let stale: Vec<&NodeEntry> = {
            let health = self.health();
            nodes
                .iter()
                .filter(|n| {
                    force
                        || health.get(&n.id).is_none_or(|h| {
                            let ttl = if h.result.is_ok() { ONLINE_TTL } else { OFFLINE_TTL };
                            h.checked.elapsed() > ttl
                        })
                })
                .collect()
        };
        std::thread::scope(|s| {
            for node in stale {
                s.spawn(|| {
                    let result = self.node_client(node).hello();
                    let result = result.map(|h| h.free_bytes).map_err(|e| e.to_string());
                    self.health().insert(node.id, Health { checked: Instant::now(), result });
                });
            }
        });
        let health = self.health();
        Ok(nodes
            .into_iter()
            .map(|node| {
                let result = health.get(&node.id).map(|h| h.result.clone());
                let (free_bytes, problem) = match result {
                    Some(Ok(free)) => (Some(free), None),
                    Some(Err(e)) => (None, Some(e)),
                    None => (None, Some("not checked".to_owned())),
                };
                NodeStatus { node, online: free_bytes.is_some(), free_bytes, problem }
            })
            .collect())
    }

    pub fn online_nodes(&self) -> Result<Vec<OnlineNode>> {
        Ok(self
            .probe(false)?
            .into_iter()
            .filter_map(|s| {
                Some(OnlineNode {
                    client: self.node_client(&s.node),
                    tier: s.node.tier,
                    free_bytes: s.free_bytes?,
                })
            })
            .collect())
    }

    /// Remember broken connections, pass the error on.
    pub fn note<T>(
        &self,
        node: &PublicKey,
        result: std::result::Result<T, NodeError>,
    ) -> std::result::Result<T, NodeError> {
        if let Err(NodeError::Unreachable(e)) = &result {
            self.mark_offline(node, e.to_string());
        }
        result
    }

    pub fn count_traffic(&self, node: &PublicKey, sent: u64, received: u64) {
        let mut map = self.traffic.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let t = map.entry(*node).or_default();
        t.sent_bytes += sent;
        t.received_bytes += received;
    }

    pub fn secret(&self, name: &str) -> Result<SecretBytes> {
        self.config.secrets.get(name)?.ok_or_else(|| Error::NotFound(format!("secret {name}")))
    }
}

/// Entry point of the crate: one device and everything it has access to.
///
/// Only one `Client` can use a state directory at a time. It is cheap to
/// clone and can be shared between threads.
#[derive(Clone)]
pub struct Client {
    ctx: Arc<Context>,
}

impl Client {
    /// Open the state directory. Creates it and a new device key on first use.
    pub fn open(config: ClientConfig) -> Result<Self> {
        fs::create_dir_all(&config.state_dir)?;
        fs::create_dir_all(&config.cache_dir)?;
        let lock = File::create(config.state_dir.join("lock"))?;
        lock.try_lock().map_err(|_| {
            Error::InvalidInput("the state directory is in use by another process".into())
        })?;
        let state = State::open(&config.state_dir.join("state.db"))?;
        let device = match config.secrets.get(DEVICE_KEY)? {
            Some(seed) => seed
                .as_slice()
                .try_into()
                .map(KeyPair::from_seed)
                .map_err(|_| Error::InvalidInput("stored device key is damaged".into()))?,
            None => {
                let key = KeyPair::generate();
                config.secrets.set(DEVICE_KEY, &key.seed())?;
                key
            }
        };
        Ok(Self {
            ctx: Arc::new(Context {
                config,
                state,
                device: Arc::new(device),
                health: Mutex::default(),
                traffic: Mutex::default(),
                _lock: lock,
            }),
        })
    }

    #[cfg(test)]
    pub(crate) fn context(&self) -> Arc<Context> {
        self.ctx.clone()
    }

    /// Public key of this device. Node owners put it on their allow-list.
    pub fn device_id(&self) -> PublicKey {
        self.ctx.device.public()
    }

    /// Add a node, or change the name, address or tier of a known one.
    pub fn add_node(&self, node: &NodeEntry) -> Result<()> {
        self.ctx.state.put_node(node)?;
        self.ctx.health().remove(&node.id);
        Ok(())
    }

    /// Remove a node from the address book. Refused while it holds shards.
    pub fn remove_node(&self, id: &PublicKey) -> Result<()> {
        if self.ctx.state.node_has_shards(id)? {
            return Err(Error::InvalidInput("the node still holds shards".into()));
        }
        if !self.ctx.state.remove_node(id)? {
            return Err(Error::NotFound(format!("node {}", id.to_node_string())));
        }
        self.ctx.health().remove(id);
        Ok(())
    }

    pub fn nodes(&self) -> Result<Vec<NodeEntry>> {
        self.ctx.state.nodes()
    }

    /// Contact all nodes now.
    pub fn check_nodes(&self) -> Result<Vec<NodeStatus>> {
        self.ctx.probe(true)
    }

    /// Shard data exchanged with each node since this client was opened. Grows
    /// while operations run, so a frontend can show who delivers what.
    pub fn traffic(&self) -> HashMap<PublicKey, Traffic> {
        self.ctx.traffic.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone()
    }

    /// Create an empty library on the nodes of the address book.
    pub fn create_library(&self, name: &str, level: SecurityLevel) -> Result<Library> {
        library::create(&self.ctx, name, level)
    }

    pub fn libraries(&self) -> Result<Vec<LibraryInfo>> {
        let rows = self.ctx.state.libraries()?;
        Ok(rows
            .into_iter()
            .map(|r| LibraryInfo { id: r.lib, name: r.name, level: r.level })
            .collect())
    }

    /// Open a library this device knows. Works while nodes are offline.
    pub fn open_library(&self, id: LibraryId) -> Result<Library> {
        library::open(&self.ctx, id)
    }

    /// Bring back a library whose local state was lost. Needs the library's
    /// secrets in the [`SecretStore`] and its nodes in the address book.
    /// Everything else is read from the nodes and verified.
    pub fn rebuild_library(
        &self,
        id: LibraryId,
        name: &str,
        level: SecurityLevel,
    ) -> Result<Library> {
        library::rebuild(&self.ctx, id, name, level)
    }
}
