//! Progress reports and cancellation.

/// What an operation is currently doing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    /// Finding out what there is to do. No meaningful total yet.
    Preparing,
    /// Reading, encrypting and uploading source data.
    BackingUp,
    /// Fetching and writing files.
    Restoring,
    /// Asking nodes to prove that they hold their shards.
    Checking,
    /// Finding and marking data no snapshot needs.
    Pruning,
    /// Writing commit, catalog and references.
    Publishing,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProgressUpdate {
    pub phase: Phase,
    /// Bytes for backup and restore, items otherwise.
    pub done: u64,
    /// Unknown until the operation has found out.
    pub total: Option<u64>,
}

/// Called from worker threads, so implementations must be quick and must not
/// call back into the library.
pub trait Progress: Send + Sync {
    fn update(&self, _update: ProgressUpdate) {}

    /// Polled regularly. Once it returns true the operation stops with
    /// [`crate::Error::Cancelled`]. Data uploaded so far stays valid.
    fn is_cancelled(&self) -> bool {
        false
    }
}

/// Reports nothing and never cancels.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoProgress;

impl Progress for NoProgress {}
