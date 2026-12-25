//! Request and response bodies of the node protocol (section 7).

use minicbor::{Decode, Encode};

use crate::{
    LibraryId, NonceId, ObjectId, PublicKey, TombstoneId,
    sign::{Purpose, Signed, SignedPayload},
};

/// Announces the bao root of an uploaded shard.
pub const HEADER_BAO_ROOT: &str = "graviton-bao-root";

pub const CAPABILITIES: &[&str] = &["shards", "challenge-bao", "tombstones", "refs"];

/// At most this many groups per challenge.
pub const MAX_CHALLENGE_GROUPS: usize = 16;

pub mod error_code {
    //! `code` values in JSON error bodies.
    pub const MALFORMED: &str = "malformed";
    pub const UNAUTHENTICATED: &str = "unauthenticated";
    pub const FORBIDDEN: &str = "forbidden";
    pub const NOT_FOUND: &str = "not_found";
    pub const CONFLICT: &str = "conflict";
    pub const QUOTA: &str = "quota";
    pub const ROOT_MISMATCH: &str = "root_mismatch";
    pub const VERSION: &str = "version";
    pub const INTERNAL: &str = "internal";
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct HelloRequest {
    #[n(0)]
    pub versions: Vec<u32>,
    #[n(1)]
    pub capabilities: Vec<String>,
    #[n(2)]
    pub nonce: NonceId,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct Hello {
    #[n(0)]
    pub version: u32,
    #[n(1)]
    pub capabilities: Vec<String>,
    #[n(2)]
    pub node_id: PublicKey,
    #[n(3)]
    pub nonce: NonceId,
    #[n(4)]
    pub time: u64,
    /// Bytes this node still accepts.
    #[n(5)]
    pub free_bytes: u64,
}

impl SignedPayload for Hello {
    const PURPOSE: Purpose = Purpose::Hello;
    fn signer(&self) -> PublicKey {
        self.node_id
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct Status {
    /// Release of the node software.
    #[n(0)]
    pub software: String,
    #[n(1)]
    pub free_bytes: u64,
    #[n(2)]
    pub libraries: Vec<LibraryUsage>,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct LibraryUsage {
    #[n(0)]
    pub lib: LibraryId,
    #[n(1)]
    pub used_bytes: u64,
    #[n(2)]
    pub shards: u64,
    #[n(3)]
    pub quota_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct ShardInfo {
    #[n(0)]
    pub object: ObjectId,
    #[n(1)]
    pub index: u16,
    /// Size of the shard file, header included.
    #[n(2)]
    pub size: u64,
    #[cbor(n(3), with = "minicbor::bytes")]
    pub root: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct ShardList {
    #[n(0)]
    pub shards: Vec<ShardInfo>,
    /// Pass as `after` to get the next page. Absent on the last page.
    #[n(1)]
    pub next: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct ChallengeRequest {
    #[n(0)]
    pub lib: LibraryId,
    #[n(1)]
    pub object: ObjectId,
    #[n(2)]
    pub index: u16,
    /// 16 KiB groups chosen at random by the verifier.
    #[n(3)]
    pub groups: Vec<u64>,
    #[n(4)]
    pub nonce: NonceId,
    #[n(5)]
    pub deadline_ms: u64,
}

/// The part of a challenge answer that the node signs.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct ChallengeProof {
    #[n(0)]
    pub lib: LibraryId,
    #[n(1)]
    pub object: ObjectId,
    #[n(2)]
    pub index: u16,
    #[cbor(n(3), with = "minicbor::bytes")]
    pub root: [u8; 32],
    #[n(4)]
    pub groups: Vec<u64>,
    #[n(5)]
    pub nonce: NonceId,
    #[cbor(n(6), with = "minicbor::bytes")]
    pub slice_hash: [u8; 32],
    #[n(7)]
    pub time: u64,
    #[n(8)]
    pub node_id: PublicKey,
}

impl SignedPayload for ChallengeProof {
    const PURPOSE: Purpose = Purpose::Challenge;
    fn signer(&self) -> PublicKey {
        self.node_id
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct ChallengeResponse {
    #[n(0)]
    pub proof: Signed,
    #[cbor(n(1), with = "minicbor::bytes")]
    pub slice: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct PendingTombstone {
    #[n(0)]
    pub id: TombstoneId,
    #[n(1)]
    pub tombstone: Signed,
    /// When the node will remove the data.
    #[n(2)]
    pub execute_at: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct TombstoneList {
    #[n(0)]
    pub pending: Vec<PendingTombstone>,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct RefInfo {
    #[n(0)]
    pub name: String,
    #[n(1)]
    pub counter: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct RefList {
    #[n(0)]
    pub refs: Vec<RefInfo>,
}
