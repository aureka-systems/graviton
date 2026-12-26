//! Identifiers (protocol-shards.md section 2).

use std::{fmt, str::FromStr};

use minicbor::{Decode, Decoder, Encode, Encoder, decode, encode};

use crate::{FormatError, kdf};

macro_rules! id32 {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(pub [u8; 32]);

        impl $name {
            pub fn as_bytes(&self) -> &[u8; 32] {
                &self.0
            }

            pub fn from_slice(bytes: &[u8]) -> Result<Self, FormatError> {
                bytes
                    .try_into()
                    .map(Self)
                    .map_err(|_| FormatError(format!("expected 32 bytes, got {}", bytes.len())))
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&hex::encode(self.0))
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}({})", stringify!($name), &hex::encode(self.0)[..12])
            }
        }

        impl FromStr for $name {
            type Err = FormatError;

            fn from_str(s: &str) -> Result<Self, FormatError> {
                let mut out = [0u8; 32];
                hex::decode_to_slice(s, &mut out)
                    .map_err(|_| FormatError("expected 64 hex digits".into()))?;
                Ok(Self(out))
            }
        }

        impl<C> Encode<C> for $name {
            fn encode<W: encode::Write>(
                &self,
                e: &mut Encoder<W>,
                _: &mut C,
            ) -> Result<(), encode::Error<W::Error>> {
                e.bytes(&self.0)?.ok()
            }
        }

        impl<'b, C> Decode<'b, C> for $name {
            fn decode(d: &mut Decoder<'b>, _: &mut C) -> Result<Self, decode::Error> {
                let bytes = d.bytes()?;
                Self::from_slice(bytes).map_err(|e| decode::Error::message(e.0))
            }
        }
    };
}

id32! {
    /// Identifies a library. Bound to the library's first admin key.
    LibraryId
}
id32! {
    /// Opaque name of an object, the only name a node ever sees.
    ObjectId
}
id32! {
    /// An ed25519 public key: node id, device id or admin key (rule D9).
    PublicKey
}
id32! {
    /// BLAKE3 hash of a signed tombstone.
    TombstoneId
}
id32! {
    /// Random value chosen by the asking side.
    NonceId
}

impl LibraryId {
    /// The library id is derived from the genesis admin key, so nodes can check
    /// the first member list without trusting whoever sends it.
    pub fn from_genesis_admin(admin: &PublicKey) -> Self {
        Self(kdf("library id", &admin.0))
    }
}

impl NonceId {
    pub fn random() -> Self {
        Self(crate::random_bytes())
    }
}

const NODE_PREFIX: &str = "gn1-";

impl PublicKey {
    /// Human-facing form of a node id, used in pairing strings.
    pub fn to_node_string(&self) -> String {
        let b32 = data_encoding::BASE32_NOPAD.encode(&self.0);
        format!("{NODE_PREFIX}{}", b32.to_lowercase())
    }

    pub fn from_node_string(s: &str) -> Result<Self, FormatError> {
        let b32 = s
            .strip_prefix(NODE_PREFIX)
            .ok_or_else(|| FormatError(format!("node id must start with {NODE_PREFIX}")))?;
        let bytes = data_encoding::BASE32_NOPAD
            .decode(b32.to_uppercase().as_bytes())
            .map_err(|_| FormatError("node id is not valid base32".into()))?;
        Self::from_slice(&bytes)
    }
}

/// Everything another device needs to reach a node: `gn1-<id>@host:port`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairingString {
    pub node_id: PublicKey,
    pub address: String,
}

impl fmt::Display for PairingString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}@{}", self.node_id.to_node_string(), self.address)
    }
}

impl FromStr for PairingString {
    type Err = FormatError;

    fn from_str(s: &str) -> Result<Self, FormatError> {
        let (id, address) = s
            .trim()
            .split_once('@')
            .ok_or_else(|| FormatError("pairing string must look like gn1-…@host:port".into()))?;
        if address.is_empty() {
            return Err(FormatError("pairing string has no address".into()));
        }
        Ok(Self { node_id: PublicKey::from_node_string(id)?, address: address.to_owned() })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pairing_string_round_trip() {
        let p = PairingString { node_id: PublicKey([7; 32]), address: "10.0.0.1:7420".into() };
        assert_eq!(p.to_string().parse::<PairingString>().unwrap(), p);
        assert!("gn1-abc@host:1".parse::<PairingString>().is_err());
        assert!("no-at-sign".parse::<PairingString>().is_err());
    }

    #[test]
    fn hex_round_trip() {
        let id = ObjectId([0xab; 32]);
        assert_eq!(id.to_string().parse::<ObjectId>().unwrap(), id);
        assert!("abcd".parse::<ObjectId>().is_err());
    }
}
