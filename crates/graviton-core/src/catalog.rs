//! Catalog entries and segments (protocol-shards.md section 9).

use graviton_proto::{ObjectId, PublicKey, TombstoneId, refs::Target};
use minicbor::{Decode, Encode};

/// One fact about the library. Writers only add facts.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
pub enum Entry {
    #[n(1)]
    ObjectAdded(#[n(0)] ObjectAdded),
    #[n(2)]
    ShardPlaced(#[n(0)] ShardPlaced),
    #[n(3)]
    ShardLost(#[n(0)] ShardLost),
    #[n(4)]
    ObjectRemoved(#[n(0)] ObjectRemoved),
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct ObjectAdded {
    #[n(0)]
    pub object: ObjectId,
    #[n(1)]
    pub class: u8,
    #[n(2)]
    pub codec: u8,
    #[n(3)]
    pub k: u16,
    #[n(4)]
    pub n: u16,
    #[n(5)]
    pub stripe_size: u32,
    #[n(6)]
    pub length: u64,
    #[cbor(n(7), with = "minicbor::bytes")]
    pub object_hash: [u8; 32],
    /// [`EntryName`], encrypted with the content key. The repair agent sees
    /// only this ciphertext.
    #[cbor(n(8), with = "minicbor::bytes")]
    pub name_ct: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct ShardPlaced {
    #[n(0)]
    pub object: ObjectId,
    #[n(1)]
    pub index: u16,
    #[n(2)]
    pub node: PublicKey,
    #[cbor(n(3), with = "minicbor::bytes")]
    pub root: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct ShardLost {
    #[n(0)]
    pub object: ObjectId,
    #[n(1)]
    pub index: u16,
    #[n(2)]
    pub node: PublicKey,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct ObjectRemoved {
    #[n(0)]
    pub object: ObjectId,
    #[n(1)]
    pub tombstone: TombstoneId,
}

/// Plaintext of [`ObjectAdded::name_ct`].
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct EntryName {
    /// `restic` for engine files, `graviton` for our own objects.
    #[n(0)]
    pub origin: String,
    /// File kind of the engine, or kind of the Graviton object.
    #[n(1)]
    pub kind: String,
    #[cbor(n(2), with = "minicbor::bytes")]
    pub id: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct Segment {
    #[n(0)]
    pub entries: Vec<Entry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct SegmentRef {
    #[n(0)]
    pub target: Target,
    /// Nodes that hold copies. Segments are not listed in the catalog itself.
    #[n(1)]
    pub hints: Vec<PublicKey>,
}

/// All segments of one writer, oldest first.
#[derive(Debug, Clone, Default, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct Manifest {
    #[n(0)]
    pub segments: Vec<SegmentRef>,
}
