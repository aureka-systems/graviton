//! Signed mutable references (protocol-shards.md section 8, rule D4).

use minicbor::{Decode, Encode};

use crate::{
    LibraryId, ObjectId, PublicKey,
    members::{MemberList, Role},
    sign::{Purpose, SignedPayload},
};

/// What a ref points to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct Target {
    #[n(0)]
    pub object: ObjectId,
    /// BLAKE3 of the object bytes.
    #[cbor(n(1), with = "minicbor::bytes")]
    pub object_hash: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct SignedRef {
    #[n(0)]
    pub lib: LibraryId,
    #[n(2)]
    pub name: String,
    #[n(3)]
    pub counter: u64,
    #[n(4)]
    pub target: Target,
    /// Nodes that hold copies of the target.
    #[n(5)]
    pub hints: Vec<PublicKey>,
    #[n(6)]
    pub time: u64,
    #[n(7)]
    pub signer: PublicKey,
}

impl SignedPayload for SignedRef {
    const PURPOSE: Purpose = Purpose::Ref;
    fn signer(&self) -> PublicKey {
        self.signer
    }
}

pub const VAULT: &str = "vault";
pub const KEYSET: &str = "keyset";

pub fn head_name(device: &PublicKey) -> String {
    format!("head/{device}")
}

pub fn catalog_name(writer: &PublicKey) -> String {
    format!("catalog/{writer}")
}

/// Every ref has exactly one writer. This decides whether `signer` is the one.
pub fn may_write(members: &MemberList, name: &str, signer: &PublicKey) -> bool {
    match name.split_once('/') {
        Some(("head", id)) => id == signer.to_string() && members.is_writer(signer),
        Some(("catalog", id)) => {
            id == signer.to_string()
                && (members.is_writer(signer) || members.role(signer) == Some(Role::Repair))
        }
        None if name == VAULT || name == KEYSET => *signer == members.admin,
        _ => false,
    }
}
