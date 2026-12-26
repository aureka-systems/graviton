//! Library member lists: who may write (key-hierarchy.md section 6, rule K4).

use minicbor::{Decode, Encode};

use crate::{
    LibraryId, PublicKey, from_cbor, kdf,
    sign::{KeyPair, Purpose, SignatureError, Signed, SignedPayload, verify},
    to_cbor,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Encode, Decode)]
#[cbor(index_only)]
pub enum Role {
    /// A device: shards, objects, its own refs, object tombstones.
    #[n(1)]
    Writer,
    /// A repair agent: shards, its own catalog ref, shard tombstones.
    #[n(2)]
    Repair,
    /// The account key, used during recovery. Same rights as a writer.
    #[n(3)]
    Account,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct Member {
    #[n(0)]
    pub key: PublicKey,
    #[n(1)]
    pub role: Role,
    #[n(2)]
    pub added: u64,
}

/// One admin key handing over to the next.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct AdminRotation {
    #[n(0)]
    pub old: PublicKey,
    #[n(1)]
    pub new: PublicKey,
    /// By `old`, purpose `admin-rotation`, over CBOR `[library id, old, new]`.
    #[cbor(n(2), with = "minicbor::bytes")]
    pub signature: Vec<u8>,
}

impl AdminRotation {
    pub fn new(lib: LibraryId, old: &KeyPair, new: PublicKey) -> Self {
        let msg = to_cbor(&(lib, old.public(), new));
        Self { old: old.public(), new, signature: old.sign(Purpose::AdminRotation, &msg).to_vec() }
    }

    fn verify(&self, lib: LibraryId) -> Result<(), SignatureError> {
        let msg = to_cbor(&(lib, self.old, self.new));
        verify(&self.old, Purpose::AdminRotation, &msg, &self.signature)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct MemberList {
    #[n(0)]
    pub lib: LibraryId,
    #[n(1)]
    pub counter: u64,
    /// The current admin key. Signs this list.
    #[n(2)]
    pub admin: PublicKey,
    /// Handovers since the genesis admin, oldest first.
    #[n(3)]
    pub admin_chain: Vec<AdminRotation>,
    #[n(4)]
    pub members: Vec<Member>,
}

impl SignedPayload for MemberList {
    const PURPOSE: Purpose = Purpose::Members;
    fn signer(&self) -> PublicKey {
        self.admin
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MemberListError {
    #[error(transparent)]
    Signature(#[from] SignatureError),
    #[error("member list belongs to another library")]
    WrongLibrary,
    #[error("admin chain does not lead from the library id to the signing admin")]
    BrokenChain,
}

impl MemberList {
    /// Verify signature, library id and admin chain. No trust on first use:
    /// the genesis admin key must hash to the library id.
    pub fn verify(signed: &Signed, lib: LibraryId) -> Result<Self, MemberListError> {
        let list: Self = signed.verify()?;
        if list.lib != lib {
            return Err(MemberListError::WrongLibrary);
        }
        let genesis = list.admin_chain.first().map_or(list.admin, |r| r.old);
        if kdf("library id", &genesis.0) != lib.0 {
            return Err(MemberListError::BrokenChain);
        }
        let mut current = genesis;
        for r in &list.admin_chain {
            if r.old != current {
                return Err(MemberListError::BrokenChain);
            }
            r.verify(lib)?;
            current = r.new;
        }
        if current != list.admin {
            return Err(MemberListError::BrokenChain);
        }
        Ok(list)
    }

    /// Decode a list that was verified before it was stored.
    pub fn from_verified(signed: &Signed) -> Result<Self, crate::FormatError> {
        from_cbor(&signed.payload)
    }

    pub fn role(&self, key: &PublicKey) -> Option<Role> {
        self.members.iter().find(|m| m.key == *key).map(|m| m.role)
    }

    /// May add data, publish its own head and catalog and tombstone objects.
    pub fn is_writer(&self, key: &PublicKey) -> bool {
        matches!(self.role(key), Some(Role::Writer | Role::Account))
    }

    /// The admin or any listed member.
    pub fn is_member(&self, key: &PublicKey) -> bool {
        *key == self.admin || self.role(key).is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(lib: LibraryId, admin: &KeyPair, chain: Vec<AdminRotation>) -> Signed {
        let l = MemberList {
            lib,
            counter: 1,
            admin: admin.public(),
            admin_chain: chain,
            members: vec![],
        };
        Signed::new(&l, admin)
    }

    #[test]
    fn genesis_and_rotation() {
        let (a, b, evil) = (KeyPair::generate(), KeyPair::generate(), KeyPair::generate());
        let lib = LibraryId::from_genesis_admin(&a.public());
        assert!(MemberList::verify(&list(lib, &a, vec![]), lib).is_ok());
        assert_eq!(
            MemberList::verify(&list(lib, &evil, vec![]), lib),
            Err(MemberListError::BrokenChain)
        );

        let good = AdminRotation::new(lib, &a, b.public());
        assert!(MemberList::verify(&list(lib, &b, vec![good.clone()]), lib).is_ok());
        // The old admin can no longer sign once it has handed over.
        assert!(MemberList::verify(&list(lib, &a, vec![good]), lib).is_err());

        let mut forged = AdminRotation::new(lib, &evil, evil.public());
        forged.old = a.public();
        assert!(MemberList::verify(&list(lib, &evil, vec![forged]), lib).is_err());
    }
}
