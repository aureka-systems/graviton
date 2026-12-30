//! Where finished repository files go (docs/core-layers.md section 3, rule D1).

pub mod distributed;
pub mod ec;
pub mod layout;
pub mod local_dir;
pub mod placement;

use bytes::Bytes;

use crate::Result;

/// File types of the backup engine. The names are part of object ids.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FileKind {
    Config,
    Key,
    Snapshot,
    Index,
    Pack,
}

impl FileKind {
    pub const ALL: [Self; 5] = [Self::Config, Self::Key, Self::Snapshot, Self::Index, Self::Pack];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Config => "config",
            Self::Key => "key",
            Self::Snapshot => "snapshot",
            Self::Index => "index",
            Self::Pack => "pack",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.as_str() == name)
    }
}

/// Name of an engine file. Nodes never see it, only an opaque object id.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ObjectName {
    pub kind: FileKind,
    /// All zero for the single config file.
    pub id: [u8; 32],
}

impl std::fmt::Debug for ObjectName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.kind.as_str(), &hex::encode(self.id)[..12])
    }
}

/// Named, immutable, opaque files. Implementations never parse the content.
///
/// Called from several threads at once.
pub trait ObjectStore: Send + Sync {
    /// Store a file. Repeating a call with the same bytes succeeds.
    fn put(&self, name: &ObjectName, bytes: Bytes) -> Result<()>;

    fn get(&self, name: &ObjectName) -> Result<Bytes>;

    fn get_range(&self, name: &ObjectName, offset: u64, len: u64) -> Result<Bytes>;

    /// All files of one kind with their sizes.
    fn list(&self, kind: FileKind) -> Result<Vec<(ObjectName, u64)>>;

    /// Request removal. The file disappears from [`Self::list`] at once, nodes
    /// delete their shards only after a grace period.
    fn tombstone(&self, name: &ObjectName) -> Result<()>;
}

/// How many shards must be stored before a write counts as done
/// (protocol-shards.md section 7.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SecurityLevel {
    /// k + 2 shards, or 2 of 3 copies. A backup completes with one node down.
    #[default]
    Standard,
    /// All shards. A backup fails while a node is missing.
    Strict,
}
