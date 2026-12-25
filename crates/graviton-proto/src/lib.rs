//! Graviton wire and storage formats.
//!
//! Everything here is specified in `docs/protocol-shards.md` and is shared by
//! clients (`graviton-core`) and storage nodes (`graviton-node`). The crate
//! does no networking and no file access, and knows nothing about rustic.

pub mod api;
pub mod auth;
pub mod bao;
pub mod header;
pub mod ids;
pub mod members;
pub mod refs;
pub mod sign;
pub mod tombstone;

pub use ids::{LibraryId, NonceId, ObjectId, PublicKey, TombstoneId};

/// Version of the node protocol spoken by this crate (`/v1/`).
pub const PROTOCOL_VERSION: u32 = 1;

/// BLAKE3 key derivation with Graviton's domain separation
/// (protocol-shards.md section 1).
pub fn kdf(purpose: &str, key: &[u8]) -> [u8; 32] {
    blake3::derive_key(&format!("aureka graviton 2026-12 {purpose}"), key)
}

/// Fill an array from the operating system's random number generator.
///
/// # Panics
///
/// Panics if the operating system cannot provide randomness. There is no safe
/// way to continue without it.
pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut buf = [0u8; N];
    getrandom::fill(&mut buf).expect("operating system random number generator failed");
    buf
}

/// Current time in Unix seconds.
pub fn unix_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// Encode a value as deterministic CBOR (integer map keys in ascending order,
/// definite lengths, shortest integers).
pub fn to_cbor<T: minicbor::Encode<()>>(value: &T) -> Vec<u8> {
    minicbor::to_vec(value).expect("encoding to memory cannot fail")
}

/// Decode a CBOR value. Unknown map keys are ignored (rule D5), trailing bytes
/// are rejected.
pub fn from_cbor<'b, T: minicbor::Decode<'b, ()>>(bytes: &'b [u8]) -> Result<T, FormatError> {
    let mut d = minicbor::Decoder::new(bytes);
    let value = d.decode().map_err(|e| FormatError(e.to_string()))?;
    if d.position() != bytes.len() {
        return Err(FormatError("trailing bytes after CBOR value".into()));
    }
    Ok(value)
}

/// Input that does not follow the format.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("malformed data: {0}")]
pub struct FormatError(pub String);
