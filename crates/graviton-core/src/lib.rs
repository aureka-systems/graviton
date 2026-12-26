//! Graviton client library.
//!
//! The layers follow `docs/core-layers.md`:
//!
//! - [`Client`] and [`Library`] are the public API for frontends (CLI, agent,
//!   Android app). Their types are plain Rust types of this crate.
//! - [`engine::BackupEngine`] is what the library layer asks of a backup core.
//!   `engine::rustic` implements it and is the only module that uses rustic.
//! - [`store::ObjectStore`] is where the engine's finished files go. The
//!   distributed store names, encodes, places and uploads them.
//!
//! # Rules for frontends
//!
//! - **All calls block.** Run them on a worker thread. The crate starts no
//!   async runtime and no background work of its own.
//! - **Nothing is assumed about the platform.** The caller supplies the
//!   directories, the [`secrets::SecretStore`] and, where files are not plain
//!   paths (Android), a [`source::SourceTree`].
//! - **Build with `panic = "unwind"`** (the default). Panics inside rustic are
//!   turned into errors.
//! - **Progress and cancellation** go through [`progress::Progress`].

pub mod client;
pub mod engine;
pub mod error;
pub mod library;
pub mod net;
pub mod progress;
pub mod secrets;
pub mod source;
pub mod store;

mod catalog;
mod crypto;
mod refs;
mod state;

pub use client::{Client, ClientConfig, NodeEntry, NodeStatus, Tier, Traffic};
pub use error::{Error, Result};
pub use library::{Library, LibraryInfo, LibraryStatus, NodeUsage, Protection, Snapshot};
pub use store::SecurityLevel;

pub use graviton_proto::{LibraryId, PublicKey, ids::PairingString};
