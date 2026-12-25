//! Delayed removal (protocol-shards.md section 7.6). Nodes never delete on
//! request.

use minicbor::{Decode, Encode};

use crate::{
    LibraryId, ObjectId, PublicKey, TombstoneId,
    members::{MemberList, Role},
    sign::{Purpose, Signed, SignedPayload},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Encode, Decode)]
#[cbor(index_only)]
pub enum Reason {
    #[n(1)]
    Prune,
    #[n(2)]
    RepairReplaced,
    #[n(3)]
    LibraryDelete,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct Tombstone {
    #[n(0)]
    pub lib: LibraryId,
    #[n(1)]
    pub object: ObjectId,
    /// Only this shard. Absent: all shards of the object.
    #[n(2)]
    pub index: Option<u16>,
    #[n(3)]
    pub reason: Reason,
    #[n(4)]
    pub created: u64,
    #[n(5)]
    pub not_before: u64,
    #[n(6)]
    pub signer: PublicKey,
}

impl SignedPayload for Tombstone {
    const PURPOSE: Purpose = Purpose::Tombstone;
    fn signer(&self) -> PublicKey {
        self.signer
    }
}

impl Tombstone {
    /// Whole objects need a writer, single shards a writer or repair agent.
    pub fn allowed(&self, members: &MemberList) -> bool {
        members.is_writer(&self.signer)
            || (self.index.is_some() && members.role(&self.signer) == Some(Role::Repair))
    }
}

/// Id of a tombstone: hash of its signed payload.
pub fn tombstone_id(signed: &Signed) -> TombstoneId {
    TombstoneId(*blake3::hash(&signed.payload).as_bytes())
}
