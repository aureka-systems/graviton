use graviton_proto::{FormatError, PublicKey, members::MemberListError, sign::SignatureError};

pub type Result<T, E = Error> = std::result::Result<T, E>;

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    #[error("not found: {0}")]
    NotFound(String),

    #[error("invalid input: {0}")]
    InvalidInput(String),

    /// Too few nodes took their shards. Nothing is lost, the operation can be
    /// repeated once more nodes are reachable.
    #[error("only {stored} of {required} required shards could be stored; too few nodes reachable")]
    NotEnoughNodes { stored: usize, required: usize },

    /// Fewer than k good shards could be read.
    #[error("object {object} is unreadable right now: {available} of {required} shards available")]
    Unreadable { object: String, available: usize, required: usize },

    #[error("node {node:?}: {message}")]
    Node { node: PublicKey, message: String },

    /// All reachable nodes serve an older state than this device has seen.
    #[error("nodes serve an outdated version of {name}: {found}, already seen {seen}")]
    Rollback { name: String, found: u64, seen: u64 },

    #[error("data failed an integrity check: {0}")]
    Integrity(String),

    #[error("backup engine: {0}")]
    Engine(String),

    #[error("cancelled")]
    Cancelled,

    #[error("input or output: {0}")]
    Io(#[from] std::io::Error),

    #[error("local state database: {0}")]
    State(#[from] rusqlite::Error),

    #[error(transparent)]
    Format(#[from] FormatError),

    #[error(transparent)]
    Signature(#[from] SignatureError),

    #[error(transparent)]
    Members(#[from] MemberListError),
}
