//! HTTP endpoints (docs/protocol-shards.md section 7.3).

use std::{
    collections::HashMap,
    sync::{Arc, Mutex, PoisonError},
};

use axum::{
    Router,
    body::{Body, Bytes},
    extract::{DefaultBodyLimit, FromRequest, Path, Query, Request, State},
    http::{HeaderMap, Method, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post, put},
};
use graviton_proto::{
    LibraryId, ObjectId, PROTOCOL_VERSION, PublicKey, TombstoneId,
    api::{
        CAPABILITIES, ChallengeProof, ChallengeRequest, ChallengeResponse, HEADER_BAO_ROOT, Hello,
        HelloRequest, MAX_CHALLENGE_GROUPS, RefList, ShardList, Status, TombstoneList,
    },
    auth::{RequestAuth, TIME_WINDOW},
    bao, from_cbor,
    members::MemberList,
    sign::{KeyPair, Signed},
    to_cbor,
    tombstone::Tombstone,
    unix_now,
};
use http_body_util::BodyExt;
use serde::Deserialize;
use tokio::io::AsyncWriteExt;

use crate::{
    error::{NodeError, Result},
    storage::Storage,
};

/// Control messages are small.
const MAX_BODY: usize = 4 << 20;
/// Longest shard file accepted.
const MAX_SHARD: u64 = 1 << 30;
/// Longest range answered in one response.
const MAX_READ: u64 = 128 << 20;
const MAX_LIST: usize = 1000;

#[derive(Clone)]
struct App {
    key: Arc<KeyPair>,
    storage: Arc<Storage>,
    nonces: Arc<Nonces>,
}

/// Nonces seen within the time window. Lost on restart, which is acceptable:
/// every request is idempotent, and a cancelled tombstone stays cancelled.
#[derive(Default)]
struct Nonces(Mutex<HashMap<(PublicKey, [u8; 16]), u64>>);

impl Nonces {
    /// False if the nonce was used before.
    fn insert(&self, auth: &RequestAuth, now: u64) -> bool {
        let mut map = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if map.len().is_multiple_of(10_000) {
            map.retain(|_, time| *time + TIME_WINDOW >= now);
        }
        map.insert((auth.caller, auth.nonce), auth.time).is_none()
    }
}

pub fn router(key: Arc<KeyPair>, storage: Arc<Storage>) -> Router {
    let app = App { key, storage, nonces: Arc::default() };
    Router::new()
        .route("/v1/hello", post(hello))
        .route("/v1/status", get(status))
        .route("/v1/libraries/{lib}/members", get(get_members).put(put_members))
        .route("/v1/shards/{lib}", get(list_shards))
        .route("/v1/shards/{lib}/{object}/{index}", put(put_shard).get(get_shard).head(head_shard))
        .route("/v1/challenges", post(challenge))
        .route("/v1/tombstones", post(put_tombstone))
        .route("/v1/tombstones/{lib}", get(list_tombstones))
        .route("/v1/tombstones/{lib}/{id}/cancel", post(cancel_tombstone))
        .route("/v1/refs/{lib}", get(list_refs))
        .route("/v1/refs/{lib}/{*name}", get(get_ref).put(put_ref))
        .fallback(async || NodeError::NotFound("endpoint"))
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .layer(middleware::from_fn_with_state(app.clone(), authenticate))
        .with_state(app)
}

/// Run file and database work outside the async threads.
async fn blocking<T: Send + 'static>(f: impl FnOnce() -> Result<T> + Send + 'static) -> Result<T> {
    tokio::task::spawn_blocking(f).await.map_err(|e| NodeError::Io(std::io::Error::other(e)))?
}

/// Check the signature headers of every request. Handlers get the result as
/// [`RequestAuth`] and must check the body with [`SignedBody`].
async fn authenticate(State(app): State<App>, mut request: Request, next: Next) -> Response {
    let auth = {
        let headers = request.headers();
        RequestAuth::from_headers(|name| headers.get(name)?.to_str().ok())
    };
    let path = request.uri().path_and_query().map_or("/", |p| p.as_str()).to_owned();
    let method = request.method().clone();
    let check = async {
        let auth = auth.ok_or(NodeError::Unauthenticated("signature headers missing"))?;
        let now = unix_now();
        if auth.time.abs_diff(now) > TIME_WINDOW {
            return Err(NodeError::Unauthenticated("clock differs by more than five minutes"));
        }
        auth.verify(&app.key.public(), method.as_str(), &path)?;
        // Member lists carry their own authorisation, for recovery with a device
        // this node has never seen.
        let own_authority = method == Method::PUT
            && path.starts_with("/v1/libraries/")
            && path.ends_with("/members");
        if !own_authority {
            let (storage, caller) = (app.storage.clone(), auth.caller);
            if !blocking(move || storage.is_known(&caller)).await? {
                return Err(NodeError::Forbidden("this device is not known here"));
            }
            if !app.nonces.insert(&auth, now) {
                return Err(NodeError::Unauthenticated("request was sent before"));
            }
        }
        Ok(auth)
    };
    match check.await {
        Ok(auth) => {
            request.extensions_mut().insert(auth);
            next.run(request).await
        }
        Err(e) => {
            drain(request.into_body()).await;
            e.into_response()
        }
    }
}

/// Read the rest of a refused upload. Closing the connection instead would
/// look like a network failure to the client.
async fn drain(mut body: Body) {
    let mut left = MAX_SHARD;
    while let Some(Ok(frame)) = body.frame().await {
        let len = frame.data_ref().map_or(0, |d| d.len() as u64);
        if len > left {
            return;
        }
        left -= len;
    }
}

fn auth_of(request: &Request) -> Result<RequestAuth> {
    request
        .extensions()
        .get::<RequestAuth>()
        .cloned()
        .ok_or(NodeError::Unauthenticated("signature headers missing"))
}

/// Caller of a request without a relevant body.
struct Caller(PublicKey);

impl<S: Send + Sync> axum::extract::FromRequestParts<S> for Caller {
    type Rejection = NodeError;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        _: &S,
    ) -> Result<Self, NodeError> {
        let auth = parts.extensions.get::<RequestAuth>();
        auth.map(|a| Self(a.caller)).ok_or(NodeError::Unauthenticated("signature headers missing"))
    }
}

/// A body that matches the signed body hash.
struct SignedBody(Bytes);

impl<S: Send + Sync> FromRequest<S> for SignedBody {
    type Rejection = NodeError;

    async fn from_request(request: Request, state: &S) -> Result<Self, NodeError> {
        let auth = auth_of(&request)?;
        let bytes = Bytes::from_request(request, state)
            .await
            .map_err(|e| NodeError::Malformed(e.body_text()))?;
        if *blake3::hash(&bytes).as_bytes() != auth.body_hash {
            return Err(NodeError::Unauthenticated("body does not match its hash"));
        }
        Ok(Self(bytes))
    }
}

fn cbor(value: &impl minicbor::Encode<()>) -> Response {
    ([(axum::http::header::CONTENT_TYPE, "application/cbor")], to_cbor(value)).into_response()
}

fn parse<T: std::str::FromStr<Err = graviton_proto::FormatError>>(s: &str) -> Result<T> {
    Ok(s.parse()?)
}

/// Member list of a library, provided the caller is on it.
fn as_member(storage: &Storage, lib: &LibraryId, caller: &PublicKey) -> Result<MemberList> {
    match storage.members(lib)? {
        Some((_, list)) if list.is_member(caller) => Ok(list),
        // The same answer in both cases, so that strangers learn nothing.
        _ => Err(NodeError::Forbidden("not a member of this library")),
    }
}

// ---- handshake and status

async fn hello(State(app): State<App>, SignedBody(body): SignedBody) -> Result<Response> {
    let request: HelloRequest = from_cbor(&body)?;
    if !request.versions.contains(&PROTOCOL_VERSION) {
        return Err(NodeError::Version);
    }
    blocking(move || {
        let hello = Hello {
            version: PROTOCOL_VERSION,
            capabilities: CAPABILITIES.iter().map(|c| (*c).to_owned()).collect(),
            node_id: app.key.public(),
            nonce: request.nonce,
            time: unix_now(),
            free_bytes: app.storage.free_bytes()?,
        };
        Ok(cbor(&Signed::new(&hello, &app.key)))
    })
    .await
}

async fn status(State(app): State<App>, Caller(caller): Caller) -> Result<Response> {
    blocking(move || {
        Ok(cbor(&Status {
            software: env!("CARGO_PKG_VERSION").to_owned(),
            free_bytes: app.storage.free_bytes()?,
            libraries: app.storage.usage(&caller)?,
        }))
    })
    .await
}

// ---- members

async fn get_members(
    State(app): State<App>,
    Caller(caller): Caller,
    Path(lib): Path<String>,
) -> Result<Response> {
    let lib = parse(&lib)?;
    blocking(move || {
        as_member(&app.storage, &lib, &caller)?;
        let (signed, _) = app.storage.members(&lib)?.ok_or(NodeError::NotFound("library"))?;
        Ok(cbor(&signed))
    })
    .await
}

async fn put_members(
    State(app): State<App>,
    Caller(caller): Caller,
    Path(lib): Path<String>,
    SignedBody(body): SignedBody,
) -> Result<StatusCode> {
    let lib = parse(&lib)?;
    let signed = Signed::from_bytes(&body)?;
    blocking(move || app.storage.put_members(&caller, &lib, &signed)).await?;
    Ok(StatusCode::NO_CONTENT)
}

// ---- shards

type ShardPath = Path<(String, String, u16)>;

async fn put_shard(
    State(app): State<App>,
    Path((lib, object, index)): ShardPath,
    headers: HeaderMap,
    request: Request,
) -> Response {
    let auth = match auth_of(&request) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    let mut body = request.into_body();
    let result = receive_shard(&app, &lib, &object, index, &headers, &auth, &mut body).await;
    match result {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => {
            drain(body).await;
            e.into_response()
        }
    }
}

async fn receive_shard(
    app: &App,
    lib: &str,
    object: &str,
    index: u16,
    headers: &HeaderMap,
    auth: &RequestAuth,
    body: &mut Body,
) -> Result<()> {
    let lib: LibraryId = parse(lib)?;
    let object: ObjectId = parse(object)?;
    let mut root = [0u8; 32];
    headers
        .get(HEADER_BAO_ROOT)
        .and_then(|v| hex::decode_to_slice(v, &mut root).ok())
        .ok_or_else(|| NodeError::Malformed("bao root header missing".into()))?;
    // Root and body hash are both the BLAKE3 hash of the shard file.
    if root != auth.body_hash {
        return Err(NodeError::RootMismatch);
    }

    let length = headers
        .get(axum::http::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok()?.parse::<u64>().ok())
        .ok_or_else(|| NodeError::Malformed("content length missing".into()))?;
    if length > MAX_SHARD {
        return Err(NodeError::Quota);
    }
    let (storage, caller) = (app.storage.clone(), auth.caller);
    let known = blocking(move || {
        let members = as_member(&storage, &lib, &caller)?;
        if members.role(&caller).is_none() {
            return Err(NodeError::Forbidden("this key may not store shards"));
        }
        let known = storage.shard(&lib, &object, index)?;
        if known.is_none() {
            storage.precheck(&lib, length)?;
        }
        Ok(known)
    })
    .await?;
    if let Some(known) = known {
        if known.root != root {
            return Err(NodeError::Conflict("shard exists with other content"));
        }
        drain(std::mem::take(body)).await;
        return Ok(());
    }

    let temp = app.storage.temp_path();
    let received = receive_file(&temp, body, length).await;
    let hash = match received {
        Ok(h) => h,
        Err(e) => {
            let _ = tokio::fs::remove_file(&temp).await;
            return Err(e);
        }
    };
    if hash != root {
        let _ = tokio::fs::remove_file(&temp).await;
        return Err(NodeError::RootMismatch);
    }
    let storage = app.storage.clone();
    blocking(move || storage.commit_shard(&temp, &lib, &object, index, &root)).await
}

async fn receive_file(path: &std::path::Path, body: &mut Body, length: u64) -> Result<[u8; 32]> {
    let mut file = tokio::fs::File::create(path).await?;
    let mut hasher = blake3::Hasher::new();
    let mut received = 0u64;
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|e| NodeError::Malformed(format!("upload interrupted: {e}")))?;
        let Some(data) = frame.data_ref() else { continue };
        received += data.len() as u64;
        if received > length {
            return Err(NodeError::Malformed("body is longer than announced".into()));
        }
        hasher.update(data);
        file.write_all(data).await?;
    }
    file.flush().await?;
    Ok(*hasher.finalize().as_bytes())
}

#[derive(Deserialize)]
struct RangeQuery {
    offset: Option<u64>,
    length: Option<u64>,
    verified: Option<u8>,
}

async fn get_shard(
    State(app): State<App>,
    Caller(caller): Caller,
    Path((lib, object, index)): ShardPath,
    Query(query): Query<RangeQuery>,
) -> Result<Response> {
    let (lib, object) = (parse(&lib)?, parse(&object)?);
    let bytes = blocking(move || {
        as_member(&app.storage, &lib, &caller)?;
        let shard = app.storage.open_shard(&lib, &object, index)?;
        let start = query.offset.unwrap_or(0);
        let length = query.length.unwrap_or(shard.size.saturating_sub(start));
        let end = start.checked_add(length).filter(|e| *e <= shard.size && length > 0);
        let end = end.ok_or_else(|| NodeError::Malformed("range is outside the shard".into()))?;
        if length > MAX_READ {
            return Err(NodeError::Malformed("range is too long".into()));
        }
        let mut out = Vec::with_capacity((length + length / 64) as usize + 1024);
        if query.verified == Some(1) {
            let (size, root) = (shard.size, &shard.root);
            bao::encode_range(&shard.file, size, root, &shard.outboard, start..end, &mut out)?;
        } else {
            use std::io::{Read, Seek, SeekFrom};
            let mut file = shard.file;
            file.seek(SeekFrom::Start(start))?;
            file.take(length).read_to_end(&mut out)?;
        }
        Ok(out)
    })
    .await?;
    Ok(([(axum::http::header::CONTENT_TYPE, "application/octet-stream")], bytes).into_response())
}

async fn head_shard(
    State(app): State<App>,
    Caller(caller): Caller,
    Path((lib, object, index)): ShardPath,
) -> Result<Response> {
    let (lib, object) = (parse(&lib)?, parse(&object)?);
    let info = blocking(move || {
        as_member(&app.storage, &lib, &caller)?;
        app.storage.shard(&lib, &object, index)?.ok_or(NodeError::NotFound("shard"))
    })
    .await?;
    let headers =
        [(HEADER_BAO_ROOT, hex::encode(info.root)), ("graviton-shard-size", info.size.to_string())];
    Ok(headers.into_response())
}

#[derive(Deserialize)]
struct ListQuery {
    after: Option<String>,
    limit: Option<usize>,
}

async fn list_shards(
    State(app): State<App>,
    Caller(caller): Caller,
    Path(lib): Path<String>,
    Query(query): Query<ListQuery>,
) -> Result<Response> {
    let lib = parse(&lib)?;
    let after = query
        .after
        .map(|a| {
            let (object, index) = a.split_once('-')?;
            Some((object.parse().ok()?, index.parse().ok()?))
        })
        .map(|a| a.ok_or_else(|| NodeError::Malformed("invalid list position".into())))
        .transpose()?;
    let limit = query.limit.unwrap_or(MAX_LIST).clamp(1, MAX_LIST);
    blocking(move || {
        as_member(&app.storage, &lib, &caller)?;
        let shards = app.storage.list_shards(&lib, after, limit)?;
        let next = shards
            .last()
            .filter(|_| shards.len() == limit)
            .map(|s| format!("{}-{}", s.object, s.index));
        Ok(cbor(&ShardList { shards, next }))
    })
    .await
}

async fn challenge(
    State(app): State<App>,
    Caller(caller): Caller,
    SignedBody(body): SignedBody,
) -> Result<Response> {
    let request: ChallengeRequest = from_cbor(&body)?;
    blocking(move || {
        // A paired verifier need not be a member.
        if !app.storage.is_peer(&caller)? {
            as_member(&app.storage, &request.lib, &caller)?;
        }
        let shard = app.storage.open_shard(&request.lib, &request.object, request.index)?;
        let count = bao::group_count(shard.size);
        let valid = !request.groups.is_empty()
            && request.groups.len() <= MAX_CHALLENGE_GROUPS
            && request.groups.iter().all(|g| *g < count);
        if !valid {
            return Err(NodeError::Malformed("invalid chunk groups".into()));
        }
        let mut slice = Vec::new();
        bao::encode_groups(
            &shard.file,
            shard.size,
            &shard.root,
            &shard.outboard,
            &request.groups,
            &mut slice,
        )?;
        let proof = ChallengeProof {
            lib: request.lib,
            object: request.object,
            index: request.index,
            root: shard.root,
            groups: request.groups,
            nonce: request.nonce,
            slice_hash: *blake3::hash(&slice).as_bytes(),
            time: unix_now(),
            node_id: app.key.public(),
        };
        Ok(cbor(&ChallengeResponse { proof: Signed::new(&proof, &app.key), slice }))
    })
    .await
}

// ---- tombstones

async fn put_tombstone(
    State(app): State<App>,
    Caller(caller): Caller,
    SignedBody(body): SignedBody,
) -> Result<StatusCode> {
    let signed = Signed::from_bytes(&body)?;
    let tombstone: Tombstone = signed.verify()?;
    blocking(move || {
        let members = as_member(&app.storage, &tombstone.lib, &caller)?;
        app.storage.put_tombstone(&members, &tombstone, &signed, unix_now())
    })
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn list_tombstones(
    State(app): State<App>,
    Caller(caller): Caller,
    Path(lib): Path<String>,
) -> Result<Response> {
    let lib = parse(&lib)?;
    blocking(move || {
        as_member(&app.storage, &lib, &caller)?;
        Ok(cbor(&TombstoneList { pending: app.storage.pending_tombstones(&lib)? }))
    })
    .await
}

async fn cancel_tombstone(
    State(app): State<App>,
    Caller(caller): Caller,
    Path((lib, id)): Path<(String, String)>,
) -> Result<StatusCode> {
    let lib = parse(&lib)?;
    let id: TombstoneId = parse(&id)?;
    blocking(move || {
        let members = as_member(&app.storage, &lib, &caller)?;
        if !members.is_writer(&caller) && caller != members.admin {
            return Err(NodeError::Forbidden("this key may not cancel removals"));
        }
        app.storage.cancel_tombstone(&lib, &id)
    })
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

// ---- refs

async fn list_refs(
    State(app): State<App>,
    Caller(caller): Caller,
    Path(lib): Path<String>,
) -> Result<Response> {
    let lib = parse(&lib)?;
    blocking(move || {
        as_member(&app.storage, &lib, &caller)?;
        Ok(cbor(&RefList { refs: app.storage.refs(&lib)? }))
    })
    .await
}

async fn get_ref(
    State(app): State<App>,
    Caller(caller): Caller,
    Path((lib, name)): Path<(String, String)>,
) -> Result<Response> {
    let lib = parse(&lib)?;
    blocking(move || {
        as_member(&app.storage, &lib, &caller)?;
        let signed = app.storage.get_ref(&lib, &name)?.ok_or(NodeError::NotFound("ref"))?;
        Ok(cbor(&signed))
    })
    .await
}

async fn put_ref(
    State(app): State<App>,
    Caller(caller): Caller,
    Path((lib, name)): Path<(String, String)>,
    SignedBody(body): SignedBody,
) -> Result<StatusCode> {
    let lib = parse(&lib)?;
    let signed = Signed::from_bytes(&body)?;
    blocking(move || {
        let members = as_member(&app.storage, &lib, &caller)?;
        app.storage.put_ref(&members, &lib, &name, &signed)
    })
    .await?;
    Ok(StatusCode::NO_CONTENT)
}
