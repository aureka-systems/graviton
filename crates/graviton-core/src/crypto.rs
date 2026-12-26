//! Key derivation and encryption of Graviton's own objects
//! (key-hierarchy.md section 4, protocol-shards.md section 10.1).

use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305, XNonce,
    aead::{Aead, Payload},
};
use graviton_proto::{LibraryId, ObjectId, PublicKey, kdf, random_bytes};
use minicbor::{Decode, Encode};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{Error, Result, store::ObjectName};

pub type Key = zeroize::Zeroizing<[u8; 32]>;

pub fn random_key() -> Key {
    Key::new(random_bytes())
}

const NONCE_LEN: usize = 24;

/// XChaCha20-Poly1305 with a random nonce in front of the ciphertext.
pub fn seal(key: &[u8; 32], aad: &[u8], plain: &[u8]) -> Vec<u8> {
    let nonce: [u8; NONCE_LEN] = random_bytes();
    let cipher = XChaCha20Poly1305::new(key.into());
    let ct = cipher
        .encrypt(&XNonce::from(nonce), Payload { msg: plain, aad })
        .expect("encryption of small buffers cannot fail");
    [&nonce[..], &ct].concat()
}

pub fn open(key: &[u8; 32], aad: &[u8], sealed: &[u8]) -> Result<Vec<u8>> {
    let fail = || Error::Integrity("decryption failed".into());
    let (nonce, ct) = sealed.split_first_chunk::<NONCE_LEN>().ok_or_else(fail)?;
    XChaCha20Poly1305::new(key.into())
        .decrypt(&XNonce::from(*nonce), Payload { msg: ct, aad })
        .map_err(|_| fail())
}

/// Kinds of Graviton objects. The numbers are part of the format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObjectKind {
    Commit = 1,
    CatalogSegment = 2,
    CatalogManifest = 3,
    Vault = 4,
}

impl ObjectKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Commit => "commit",
            Self::CatalogSegment => "catalog-segment",
            Self::CatalogManifest => "catalog-manifest",
            Self::Vault => "vault",
        }
    }
}

const OBJECT_MAGIC: &[u8; 4] = b"GRVO";
const OBJECT_VERSION: u16 = 1;

fn object_aad(kind: ObjectKind, lib: &LibraryId) -> Vec<u8> {
    [b"graviton/v1/object".as_slice(), &(kind as u16).to_le_bytes(), &lib.0].concat()
}

pub fn seal_object(key: &[u8; 32], kind: ObjectKind, lib: &LibraryId, plain: &[u8]) -> Vec<u8> {
    let sealed = seal(key, &object_aad(kind, lib), plain);
    [OBJECT_MAGIC.as_slice(), &OBJECT_VERSION.to_le_bytes(), &(kind as u16).to_le_bytes(), &sealed]
        .concat()
}

pub fn open_object(
    key: &[u8; 32],
    kind: ObjectKind,
    lib: &LibraryId,
    bytes: &[u8],
) -> Result<Vec<u8>> {
    let (head, sealed) = bytes
        .split_first_chunk::<8>()
        .ok_or_else(|| Error::Integrity("Graviton object is too short".into()))?;
    let version = u16::from_le_bytes([head[4], head[5]]);
    let found = u16::from_le_bytes([head[6], head[7]]);
    if &head[..4] != OBJECT_MAGIC || version != OBJECT_VERSION || found != kind as u16 {
        return Err(Error::Integrity(format!("not a version 1 {} object", kind.as_str())));
    }
    open(key, &object_aad(kind, lib), sealed)
}

/// Keys derived from the library secret.
#[derive(Clone)]
pub struct LibraryKeys {
    naming: Key,
    pub content: Key,
    pub vault: Key,
    /// Password of the stock restic key file (rule D7).
    pub escape_hatch: zeroize::Zeroizing<String>,
}

impl LibraryKeys {
    pub fn derive(library_secret: &[u8; 32]) -> Self {
        let derive = |purpose| Key::new(kdf(purpose, library_secret));
        let password = data_encoding::BASE32_NOPAD.encode(&*derive("restic password"));
        Self {
            naming: derive("object naming"),
            content: derive("content"),
            vault: derive("vault"),
            escape_hatch: password.to_lowercase().into(),
        }
    }

    pub fn engine_object_id(&self, engine: &str, name: &ObjectName) -> ObjectId {
        keyed(
            &self.naming,
            &[b"engine", engine.as_bytes(), name.kind.as_str().as_bytes()],
            &name.id,
        )
    }

    pub fn graviton_object_id(&self, kind: ObjectKind, ciphertext: &[u8]) -> ObjectId {
        let hash = blake3::hash(ciphertext);
        keyed(&self.naming, &[b"graviton", kind.as_str().as_bytes()], hash.as_bytes())
    }
}

/// The repair/verify capability K2 (key-hierarchy.md section 5).
#[derive(Clone)]
pub struct CatalogKeys {
    pub k2: Key,
    naming: Key,
}

impl CatalogKeys {
    pub fn new(k2: Key) -> Self {
        let naming = Key::new(kdf("catalog naming", &*k2));
        Self { k2, naming }
    }

    pub fn object_id(&self, writer: &PublicKey, ciphertext: &[u8]) -> ObjectId {
        let hash = blake3::hash(ciphertext);
        keyed(&self.naming, &[b"catalog", &hex::encode(writer.0).into_bytes()], hash.as_bytes())
    }
}

/// Keyed BLAKE3 over the labels, each followed by a zero byte, and a 32-byte id.
fn keyed(key: &[u8; 32], labels: &[&[u8]], id: &[u8; 32]) -> ObjectId {
    let mut h = blake3::Hasher::new_keyed(key);
    for label in labels {
        h.update(label).update(&[0]);
    }
    ObjectId(*h.update(id).finalize().as_bytes())
}

/// Random keys of a library, stored encrypted next to its data.
///
/// The admin key is deliberately not in here: every enrolled device can read
/// the vault, but only primary devices may change the member list.
#[derive(Encode, Decode, Zeroize, ZeroizeOnDrop)]
#[cbor(map)]
pub struct Vault {
    /// For rustic: the 64-byte restic master key.
    #[cbor(n(0), with = "minicbor::bytes")]
    pub engine_secret: Vec<u8>,
    #[cbor(n(1), with = "minicbor::bytes")]
    pub k2: [u8; 32],
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::FileKind;

    #[test]
    fn objects_are_bound_to_kind_and_library() {
        let (key, lib) = (random_key(), LibraryId([1; 32]));
        let mut o = seal_object(&key, ObjectKind::Commit, &lib, b"hello");
        assert_eq!(open_object(&key, ObjectKind::Commit, &lib, &o).unwrap(), b"hello");
        assert!(open_object(&key, ObjectKind::Vault, &lib, &o).is_err());
        assert!(open_object(&key, ObjectKind::Commit, &LibraryId([2; 32]), &o).is_err());
        *o.last_mut().unwrap() ^= 1;
        assert!(open_object(&key, ObjectKind::Commit, &lib, &o).is_err());
    }

    /// Pins the derivations. If this fails, existing libraries become unreadable.
    #[test]
    fn derivations_are_pinned() {
        let keys = LibraryKeys::derive(&[7; 32]);
        let id = keys.engine_object_id("restic", &ObjectName { kind: FileKind::Pack, id: [9; 32] });
        let mut h = blake3::Hasher::new();
        h.update(&id.0).update(&*keys.content).update(&*keys.vault);
        h.update(keys.escape_hatch.as_bytes());
        h.update(&CatalogKeys::new(Key::new([5; 32])).object_id(&PublicKey([3; 32]), b"x").0);
        assert_eq!(
            h.finalize().to_hex().as_str(),
            "3f84ea5c665dc7ffe3f044c4047c07db7eb38532e775afc5d55270b8af70e9c7"
        );
    }
}
