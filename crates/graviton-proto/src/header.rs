//! The 128-byte shard header (protocol-shards.md section 4, rule D2).

use crate::{FormatError, LibraryId, ObjectId};

pub const HEADER_LEN: usize = 128;
const MAGIC: &[u8; 4] = b"GRVS";
const VERSION: u16 = 1;

/// Hash algorithm id 1: BLAKE3 bao.
pub const HASH_BLAKE3_BAO: u8 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StorageClass {
    /// Every shard is a full copy.
    Replicated,
    /// Any k of n shards are enough.
    ErasureCoded,
}

impl StorageClass {
    pub fn code(self) -> u8 {
        match self {
            Self::Replicated => 1,
            Self::ErasureCoded => 2,
        }
    }

    pub fn from_code(code: u8) -> Result<Self, FormatError> {
        match code {
            1 => Ok(Self::Replicated),
            2 => Ok(Self::ErasureCoded),
            c => Err(FormatError(format!("unknown storage class {c}"))),
        }
    }
}

/// Codec id 0: no coding, replicated class only.
pub const CODEC_NONE: u8 = 0;
/// Codec id 1: Reed-Solomon over GF(2^16) as in `reed-solomon-simd` 3.x.
pub const CODEC_RS16: u8 = 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShardHeader {
    pub library: LibraryId,
    pub object: ObjectId,
    pub class: StorageClass,
    pub codec: u8,
    pub k: u16,
    pub n: u16,
    pub index: u16,
    /// 0 for replicated objects.
    pub stripe_size: u32,
    /// Length of the object, not of the shard.
    pub object_len: u64,
}

impl ShardHeader {
    pub fn encode(&self) -> [u8; HEADER_LEN] {
        let mut h = [0u8; HEADER_LEN];
        h[0..4].copy_from_slice(MAGIC);
        h[4..6].copy_from_slice(&VERSION.to_le_bytes());
        h[6..8].copy_from_slice(&(HEADER_LEN as u16).to_le_bytes());
        h[8..40].copy_from_slice(&self.library.0);
        h[40..72].copy_from_slice(&self.object.0);
        h[72] = self.class.code();
        h[73] = self.codec;
        h[74..76].copy_from_slice(&self.k.to_le_bytes());
        h[76..78].copy_from_slice(&self.n.to_le_bytes());
        h[78..80].copy_from_slice(&self.index.to_le_bytes());
        h[80..84].copy_from_slice(&self.stripe_size.to_le_bytes());
        h[84..92].copy_from_slice(&self.object_len.to_le_bytes());
        h[92] = HASH_BLAKE3_BAO;
        h[93] = crate::bao::CHUNK_GROUP_LOG;
        h
    }

    /// Parse a version 1 header from the start of a shard file.
    pub fn decode(bytes: &[u8]) -> Result<Self, FormatError> {
        let h: &[u8; HEADER_LEN] = bytes
            .first_chunk()
            .ok_or_else(|| FormatError("shard is shorter than its header".into()))?;
        if &h[0..4] != MAGIC {
            return Err(FormatError("not a Graviton shard".into()));
        }
        let version = u16::from_le_bytes([h[4], h[5]]);
        if version != VERSION {
            return Err(FormatError(format!("unknown shard format version {version}")));
        }
        let header_len = u16::from_le_bytes([h[6], h[7]]);
        if usize::from(header_len) != HEADER_LEN {
            return Err(FormatError(format!("unexpected header length {header_len}")));
        }
        if h[92] != HASH_BLAKE3_BAO || h[93] != crate::bao::CHUNK_GROUP_LOG {
            return Err(FormatError("unknown hash algorithm".into()));
        }
        let header = Self {
            library: LibraryId::from_slice(&h[8..40])?,
            object: ObjectId::from_slice(&h[40..72])?,
            class: StorageClass::from_code(h[72])?,
            codec: h[73],
            k: u16::from_le_bytes([h[74], h[75]]),
            n: u16::from_le_bytes([h[76], h[77]]),
            index: u16::from_le_bytes([h[78], h[79]]),
            stripe_size: u32::from_le_bytes([h[80], h[81], h[82], h[83]]),
            object_len: u64::from_le_bytes(h[84..92].try_into().expect("8 bytes")),
        };
        if header.k == 0 || header.n < header.k || header.index >= header.n {
            return Err(FormatError("inconsistent k, n or shard index".into()));
        }
        Ok(header)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> ShardHeader {
        ShardHeader {
            library: LibraryId([1; 32]),
            object: ObjectId([2; 32]),
            class: StorageClass::ErasureCoded,
            codec: CODEC_RS16,
            k: 4,
            n: 8,
            index: 5,
            stripe_size: 1 << 20,
            object_len: 0x0102_0304_0506,
        }
    }

    #[test]
    fn round_trip() {
        assert_eq!(ShardHeader::decode(&sample().encode()).unwrap(), sample());
    }

    /// Pins the byte layout. If this fails, the storage format has changed.
    #[test]
    fn layout_is_pinned() {
        let h = sample().encode();
        let mut want = String::from("4752565301008000");
        want.push_str(&"01".repeat(32));
        want.push_str(&"02".repeat(32));
        want.push_str("0201040008000500000010000605040302010000");
        want.push_str("0104");
        want.push_str(&"00".repeat(34));
        assert_eq!(hex::encode(h), want);
    }

    #[test]
    fn rejects_bad_headers() {
        let mut h = sample().encode();
        h[4] = 9;
        assert!(ShardHeader::decode(&h).is_err());
        let mut h = sample().encode();
        h[78] = 8;
        assert!(ShardHeader::decode(&h).is_err());
        assert!(ShardHeader::decode(&sample().encode()[..100]).is_err());
    }
}
