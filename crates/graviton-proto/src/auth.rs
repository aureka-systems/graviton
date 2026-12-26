//! Request signatures (protocol-shards.md section 7.1).

use crate::{
    PublicKey,
    sign::{KeyPair, Purpose, SignatureError, verify},
    to_cbor,
};

pub const HEADER_CALLER: &str = "graviton-caller";
pub const HEADER_TIME: &str = "graviton-time";
pub const HEADER_NONCE: &str = "graviton-nonce";
pub const HEADER_BODY_HASH: &str = "graviton-body-hash";
pub const HEADER_SIGNATURE: &str = "graviton-signature";

/// A request is accepted this many seconds before or after its time stamp.
pub const TIME_WINDOW: u64 = 300;

/// The authentication headers of one request, decoded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestAuth {
    pub caller: PublicKey,
    pub time: u64,
    pub nonce: [u8; 16],
    pub body_hash: [u8; 32],
    pub signature: [u8; 64],
}

fn message(
    method: &str,
    path_and_query: &str,
    node: &PublicKey,
    time: u64,
    nonce: &[u8; 16],
    body_hash: &[u8; 32],
) -> Vec<u8> {
    use minicbor::bytes::ByteArray;
    to_cbor(&(
        method,
        path_and_query,
        node,
        time,
        ByteArray::from(*nonce),
        ByteArray::from(*body_hash),
    ))
}

impl RequestAuth {
    /// Sign a request to `node`. Naming the node stops anyone from replaying
    /// the request against another one.
    pub fn sign(
        key: &KeyPair,
        node: &PublicKey,
        method: &str,
        path_and_query: &str,
        body_hash: [u8; 32],
        time: u64,
    ) -> Self {
        let nonce = crate::random_bytes();
        let msg = message(method, path_and_query, node, time, &nonce, &body_hash);
        Self {
            caller: key.public(),
            time,
            nonce,
            body_hash,
            signature: key.sign(Purpose::Request, &msg),
        }
    }

    pub fn verify(
        &self,
        node: &PublicKey,
        method: &str,
        path_and_query: &str,
    ) -> Result<(), SignatureError> {
        let msg = message(method, path_and_query, node, self.time, &self.nonce, &self.body_hash);
        verify(&self.caller, Purpose::Request, &msg, &self.signature)
    }

    pub fn to_headers(&self) -> [(&'static str, String); 5] {
        [
            (HEADER_CALLER, self.caller.to_string()),
            (HEADER_TIME, self.time.to_string()),
            (HEADER_NONCE, hex::encode(self.nonce)),
            (HEADER_BODY_HASH, hex::encode(self.body_hash)),
            (HEADER_SIGNATURE, hex::encode(self.signature)),
        ]
    }

    /// Read the headers through a lookup function. `None` if any is missing or
    /// malformed.
    pub fn from_headers<'a>(get: impl Fn(&str) -> Option<&'a str>) -> Option<Self> {
        fn unhex<const N: usize>(s: &str) -> Option<[u8; N]> {
            let mut out = [0u8; N];
            hex::decode_to_slice(s, &mut out).ok()?;
            Some(out)
        }
        Some(Self {
            caller: get(HEADER_CALLER)?.parse().ok()?,
            time: get(HEADER_TIME)?.parse().ok()?,
            nonce: unhex(get(HEADER_NONCE)?)?,
            body_hash: unhex(get(HEADER_BODY_HASH)?)?,
            signature: unhex(get(HEADER_SIGNATURE)?)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signature_covers_everything() {
        let k = KeyPair::generate();
        let node = PublicKey([9; 32]);
        let a = RequestAuth::sign(&k, &node, "GET", "/v1/status?x=1", [3; 32], 1000);
        assert!(a.verify(&node, "GET", "/v1/status?x=1").is_ok());
        assert!(a.verify(&PublicKey([8; 32]), "GET", "/v1/status?x=1").is_err());
        assert!(a.verify(&node, "PUT", "/v1/status?x=1").is_err());
        assert!(a.verify(&node, "GET", "/v1/status?x=2").is_err());
        let mut b = a.clone();
        b.body_hash = [4; 32];
        assert!(b.verify(&node, "GET", "/v1/status?x=1").is_err());

        let headers = a.to_headers();
        let get = |n: &str| headers.iter().find(|(k, _)| *k == n).map(|(_, v)| v.as_str());
        assert_eq!(RequestAuth::from_headers(get), Some(a));
    }
}
