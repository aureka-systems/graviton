//! Talking to storage nodes (protocol-shards.md section 7).
//!
//! Nodes are identified by their public key. How an address leads to a node is
//! the business of a [`Transport`], so other transports can be added without
//! touching anything above it (rule D9).

use std::{io, sync::Arc, time::Duration};

use graviton_proto::{
    LibraryId, NonceId, ObjectId, PROTOCOL_VERSION, PublicKey,
    api::{
        CAPABILITIES, ChallengeProof, ChallengeRequest, ChallengeResponse, HEADER_BAO_ROOT, Hello,
        HelloRequest, RefInfo, RefList, ShardList, Status, TombstoneList,
    },
    auth::RequestAuth,
    bao, from_cbor,
    sign::{KeyPair, Signed},
    to_cbor, unix_now,
};

/// Upper limit for answers that are not shard data.
const MAX_CONTROL_RESPONSE: u64 = 16 << 20;

#[derive(Debug)]
pub struct Request<'a> {
    pub method: &'static str,
    /// Path and query, starting with `/`.
    pub path: &'a str,
    pub headers: &'a [(&'static str, String)],
    pub body: &'a [u8],
    /// Longer answers must be treated as an error.
    pub max_response: u64,
}

#[derive(Debug)]
pub struct Response {
    pub status: u16,
    pub body: Vec<u8>,
}

/// Carries requests to a node.
///
/// A transport does not have to authenticate the node: requests name their
/// target, and everything a node returns is verified by the caller.
pub trait Transport: Send + Sync {
    /// `address` comes from the address book and is opaque to the core.
    fn send(&self, node: &PublicKey, address: &str, request: &Request) -> io::Result<Response>;
}

/// Plain HTTP to `host:port`. Confidentiality comes from the network below,
/// e.g. WireGuard.
pub struct HttpTransport {
    agent: ureq::Agent,
}

impl HttpTransport {
    /// `connect` bounds how long an offline node delays an operation, `idle` how
    /// long a node may take to answer or to accept or deliver a body.
    pub fn new(connect: Duration, idle: Duration) -> Self {
        let config = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .max_redirects(0)
            .timeout_connect(Some(connect))
            .timeout_send_body(Some(idle))
            .timeout_recv_response(Some(idle))
            .timeout_recv_body(Some(idle))
            .max_idle_connections_per_host(16)
            .build();
        Self { agent: config.new_agent() }
    }
}

impl Default for HttpTransport {
    fn default() -> Self {
        Self::new(Duration::from_secs(4), Duration::from_secs(300))
    }
}

impl Transport for HttpTransport {
    fn send(&self, _node: &PublicKey, address: &str, request: &Request) -> io::Result<Response> {
        let mut builder = ureq::http::Request::builder()
            .method(request.method)
            .uri(format!("http://{address}{}", request.path));
        for (name, value) in request.headers {
            builder = builder.header(*name, value);
        }
        let http = builder.body(request.body).map_err(io::Error::other)?;
        let mut response = self.agent.run(http).map_err(ureq::Error::into_io)?;
        let body = response
            .body_mut()
            .with_config()
            .limit(request.max_response)
            .read_to_vec()
            .map_err(ureq::Error::into_io)?;
        Ok(Response { status: response.status().as_u16(), body })
    }
}

/// Why a request to a node failed.
#[derive(Debug, thiserror::Error)]
pub enum NodeError {
    /// Offline or connection broken. Says nothing about the data.
    #[error("unreachable: {0}")]
    Unreachable(#[from] io::Error),
    #[error("refused with status {status}: {message}")]
    Refused { status: u16, message: String },
    /// The answer is wrong: bad proof, signature or format.
    #[error("bad answer: {0}")]
    BadAnswer(String),
}

impl NodeError {
    pub fn is_not_found(&self) -> bool {
        matches!(self, Self::Refused { status: 404, .. })
    }
}

fn bad(e: impl std::fmt::Display) -> NodeError {
    NodeError::BadAnswer(e.to_string())
}

type NodeResult<T> = std::result::Result<T, NodeError>;

/// One node as seen by one device.
#[derive(Clone)]
pub struct NodeClient {
    pub id: PublicKey,
    address: String,
    key: Arc<KeyPair>,
    transport: Arc<dyn Transport>,
}

/// Names one shard on a node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ShardKey {
    pub lib: LibraryId,
    pub object: ObjectId,
    pub index: u16,
}

impl ShardKey {
    fn path(&self) -> String {
        format!("/v1/shards/{}/{}/{}", self.lib, self.object, self.index)
    }
}

impl NodeClient {
    pub fn new(
        id: PublicKey,
        address: String,
        key: Arc<KeyPair>,
        transport: Arc<dyn Transport>,
    ) -> Self {
        Self { id, address, key, transport }
    }

    fn call(
        &self,
        method: &'static str,
        path: &str,
        extra: Option<(&'static str, String)>,
        body: &[u8],
        max_response: u64,
    ) -> NodeResult<Vec<u8>> {
        let hash = *blake3::hash(body).as_bytes();
        let auth = RequestAuth::sign(&self.key, &self.id, method, path, hash, unix_now());
        let headers: Vec<_> = auth.to_headers().into_iter().chain(extra).collect();
        let request = Request { method, path, headers: &headers, body, max_response };
        let response = self.transport.send(&self.id, &self.address, &request)?;
        if (200..300).contains(&response.status) {
            return Ok(response.body);
        }
        let message = String::from_utf8_lossy(&response.body).chars().take(300).collect();
        Err(NodeError::Refused { status: response.status, message })
    }

    fn get<T: for<'b> minicbor::Decode<'b, ()>>(&self, path: &str) -> NodeResult<T> {
        let body = self.call("GET", path, None, &[], MAX_CONTROL_RESPONSE)?;
        from_cbor(&body).map_err(bad)
    }

    /// Handshake. Proves that the address leads to the node we mean.
    pub fn hello(&self) -> NodeResult<Hello> {
        let nonce = NonceId::random();
        let request = HelloRequest {
            versions: vec![PROTOCOL_VERSION],
            capabilities: CAPABILITIES.iter().map(|c| (*c).to_owned()).collect(),
            nonce,
        };
        let body = to_cbor(&request);
        let answer = self.call("POST", "/v1/hello", None, &body, MAX_CONTROL_RESPONSE)?;
        let hello: Hello =
            Signed::from_bytes(&answer).map_err(bad)?.verify_from(&self.id).map_err(bad)?;
        if hello.nonce != nonce || hello.version != PROTOCOL_VERSION {
            return Err(bad("handshake does not match the request"));
        }
        Ok(hello)
    }

    pub fn status(&self) -> NodeResult<Status> {
        self.get("/v1/status")
    }

    pub fn put_members(&self, lib: LibraryId, list: &Signed) -> NodeResult<()> {
        let path = format!("/v1/libraries/{lib}/members");
        self.call("PUT", &path, None, &list.to_bytes(), MAX_CONTROL_RESPONSE).map(drop)
    }

    pub fn members(&self, lib: LibraryId) -> NodeResult<Signed> {
        self.get(&format!("/v1/libraries/{lib}/members"))
    }

    /// Store a shard file. Repeating the call is harmless.
    pub fn put_shard(&self, key: &ShardKey, file: &[u8], root: &bao::Root) -> NodeResult<()> {
        let header = Some((HEADER_BAO_ROOT, hex::encode(root)));
        self.call("PUT", &key.path(), header, file, MAX_CONTROL_RESPONSE).map(drop)
    }

    /// Read a range of a shard file, checked against `root`.
    pub fn read_shard(
        &self,
        key: &ShardKey,
        file_len: u64,
        root: &bao::Root,
        range: std::ops::Range<u64>,
    ) -> NodeResult<Vec<u8>> {
        let len = range.end - range.start;
        let path = format!("{}?offset={}&length={len}&verified=1", key.path(), range.start);
        // Proofs add well under 1 %, rounding to groups up to 32 KiB.
        let max = len + len / 32 + (64 << 10);
        let slice = self.call("GET", &path, None, &[], max)?;
        bao::decode_range(&slice, file_len, root, range).map_err(bad)
    }

    /// Read a complete shard file without a known root. The caller must check
    /// the content by other means.
    pub fn read_shard_unverified(&self, key: &ShardKey, max: u64) -> NodeResult<Vec<u8>> {
        self.call("GET", &key.path(), None, &[], max)
    }

    pub fn list_shards(&self, lib: LibraryId, after: Option<&str>) -> NodeResult<ShardList> {
        let query = after.map(|a| format!("?after={a}")).unwrap_or_default();
        self.get(&format!("/v1/shards/{lib}{query}"))
    }

    /// Ask the node to prove that it holds random parts of a shard. Returns the
    /// signed proof, which convinces third parties as well.
    pub fn challenge(
        &self,
        key: &ShardKey,
        file_len: u64,
        root: &bao::Root,
        groups: Vec<u64>,
    ) -> NodeResult<Signed> {
        let request = ChallengeRequest {
            lib: key.lib,
            object: key.object,
            index: key.index,
            groups,
            nonce: NonceId::random(),
            deadline_ms: 10_000,
        };
        let started = std::time::Instant::now();
        let body = to_cbor(&request);
        let answer = self.call("POST", "/v1/challenges", None, &body, MAX_CONTROL_RESPONSE)?;
        if started.elapsed() > Duration::from_millis(request.deadline_ms) {
            return Err(NodeError::Unreachable(io::ErrorKind::TimedOut.into()));
        }
        let answer: ChallengeResponse = from_cbor(&answer).map_err(bad)?;
        let proof: ChallengeProof = answer.proof.verify_from(&self.id).map_err(bad)?;
        let matches = proof.lib == request.lib
            && proof.object == request.object
            && proof.index == request.index
            && proof.groups == request.groups
            && proof.nonce == request.nonce
            && proof.root == *root
            && proof.slice_hash == *blake3::hash(&answer.slice).as_bytes();
        if !matches {
            return Err(bad("proof does not match the challenge"));
        }
        bao::verify_groups(&answer.slice, file_len, root, &request.groups).map_err(bad)?;
        Ok(answer.proof)
    }

    pub fn put_tombstone(&self, tombstone: &Signed) -> NodeResult<()> {
        let body = tombstone.to_bytes();
        self.call("POST", "/v1/tombstones", None, &body, MAX_CONTROL_RESPONSE).map(drop)
    }

    pub fn tombstones(&self, lib: LibraryId) -> NodeResult<TombstoneList> {
        self.get(&format!("/v1/tombstones/{lib}"))
    }

    pub fn cancel_tombstone(
        &self,
        lib: LibraryId,
        id: &graviton_proto::TombstoneId,
    ) -> NodeResult<()> {
        let path = format!("/v1/tombstones/{lib}/{id}/cancel");
        self.call("POST", &path, None, &[], MAX_CONTROL_RESPONSE).map(drop)
    }

    pub fn list_refs(&self, lib: LibraryId) -> NodeResult<Vec<RefInfo>> {
        Ok(self.get::<RefList>(&format!("/v1/refs/{lib}"))?.refs)
    }

    pub fn get_ref(&self, lib: LibraryId, name: &str) -> NodeResult<Signed> {
        self.get(&format!("/v1/refs/{lib}/{name}"))
    }

    pub fn put_ref(&self, lib: LibraryId, name: &str, signed: &Signed) -> NodeResult<()> {
        let path = format!("/v1/refs/{lib}/{name}");
        self.call("PUT", &path, None, &signed.to_bytes(), MAX_CONTROL_RESPONSE).map(drop)
    }
}
