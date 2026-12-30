//! ed25519 signatures with a purpose string (protocol-shards.md section 1).

use ed25519_dalek::{Signature, Signer, VerifyingKey};
use minicbor::{Decode, Encode};

use crate::{FormatError, PublicKey, from_cbor, to_cbor};

/// What a signature is for. A signature made for one purpose never verifies
/// for another.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Purpose {
    Request,
    Hello,
    Challenge,
    Tombstone,
    Members,
    AdminRotation,
    Ref,
    Commit,
}

impl Purpose {
    fn as_str(self) -> &'static str {
        match self {
            Self::Request => "request",
            Self::Hello => "hello",
            Self::Challenge => "challenge",
            Self::Tombstone => "tombstone",
            Self::Members => "members",
            Self::AdminRotation => "admin-rotation",
            Self::Ref => "ref",
            Self::Commit => "commit",
        }
    }

    fn message(self, cbor: &[u8]) -> Vec<u8> {
        let mut m = format!("graviton/v1/{}", self.as_str()).into_bytes();
        m.push(0);
        m.extend_from_slice(cbor);
        m
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SignatureError {
    #[error("invalid signature")]
    Invalid,
    #[error("signed by {got:?}, expected {expected:?}")]
    WrongSigner { got: PublicKey, expected: PublicKey },
    #[error(transparent)]
    Format(#[from] FormatError),
}

/// An ed25519 key pair. The secret part is wiped from memory on drop.
#[derive(Clone)]
pub struct KeyPair(ed25519_dalek::SigningKey);

impl KeyPair {
    pub fn generate() -> Self {
        Self::from_seed(&crate::random_bytes())
    }

    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Self(ed25519_dalek::SigningKey::from_bytes(seed))
    }

    pub fn seed(&self) -> [u8; 32] {
        self.0.to_bytes()
    }

    pub fn public(&self) -> PublicKey {
        PublicKey(self.0.verifying_key().to_bytes())
    }

    pub fn sign(&self, purpose: Purpose, cbor: &[u8]) -> [u8; 64] {
        self.0.sign(&purpose.message(cbor)).to_bytes()
    }
}

impl std::fmt::Debug for KeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "KeyPair({:?})", self.public())
    }
}

pub fn verify(
    key: &PublicKey,
    purpose: Purpose,
    cbor: &[u8],
    signature: &[u8],
) -> Result<(), SignatureError> {
    let key = VerifyingKey::from_bytes(&key.0).map_err(|_| SignatureError::Invalid)?;
    let sig = Signature::from_slice(signature).map_err(|_| SignatureError::Invalid)?;
    key.verify_strict(&purpose.message(cbor), &sig).map_err(|_| SignatureError::Invalid)
}

/// A signed CBOR value as it travels and is stored.
///
/// The payload stays exactly the bytes that were signed. Re-encoding a decoded
/// value would drop fields this version does not know and break the signature.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct Signed {
    #[cbor(n(0), with = "minicbor::bytes")]
    pub payload: Vec<u8>,
    #[cbor(n(1), with = "minicbor::bytes")]
    pub signature: Vec<u8>,
}

/// A structure that names its own signer.
pub trait SignedPayload: Encode<()> + for<'b> Decode<'b, ()> {
    const PURPOSE: Purpose;
    fn signer(&self) -> PublicKey;
}

impl Signed {
    /// Sign `value`. The key must belong to the signer named in the value.
    pub fn new<T: SignedPayload>(value: &T, key: &KeyPair) -> Self {
        debug_assert_eq!(value.signer(), key.public());
        let payload = to_cbor(value);
        let signature = key.sign(T::PURPOSE, &payload).to_vec();
        Self { payload, signature }
    }

    /// Check the signature against the signer named in the payload. The caller
    /// still has to decide whether that signer is allowed to do this.
    pub fn verify<T: SignedPayload>(&self) -> Result<T, SignatureError> {
        let value: T = from_cbor(&self.payload)?;
        verify(&value.signer(), T::PURPOSE, &self.payload, &self.signature)?;
        Ok(value)
    }

    pub fn verify_from<T: SignedPayload>(&self, expected: &PublicKey) -> Result<T, SignatureError> {
        let value: T = self.verify()?;
        if value.signer() != *expected {
            return Err(SignatureError::WrongSigner { got: value.signer(), expected: *expected });
        }
        Ok(value)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        to_cbor(self)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, FormatError> {
        from_cbor(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn purpose_is_part_of_the_signature() {
        let k = KeyPair::generate();
        let sig = k.sign(Purpose::Ref, b"x");
        assert!(verify(&k.public(), Purpose::Ref, b"x", &sig).is_ok());
        assert!(verify(&k.public(), Purpose::Commit, b"x", &sig).is_err());
        assert!(verify(&k.public(), Purpose::Ref, b"y", &sig).is_err());
    }
}
