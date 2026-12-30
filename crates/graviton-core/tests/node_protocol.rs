//! What a node must refuse, tested over the wire.

mod common;

use std::{
    io,
    sync::{Arc, Mutex},
};

use common::Setup;
use graviton_core::net::{
    HttpTransport, NodeClient, NodeError, Request, Response, ShardKey, Transport,
};
use graviton_proto::{
    LibraryId, ObjectId, PublicKey,
    header::{CODEC_NONE, ShardHeader, StorageClass},
    members::{Member, MemberList, Role},
    refs::{SignedRef, Target, catalog_name, head_name},
    sign::{KeyPair, Signed},
    tombstone::{Reason, Tombstone, tombstone_id},
    unix_now,
};

struct Library {
    id: LibraryId,
    admin: KeyPair,
}

impl Library {
    fn new() -> Self {
        let admin = KeyPair::generate();
        Self { id: LibraryId::from_genesis_admin(&admin.public()), admin }
    }

    fn list(&self, counter: u64, members: &[(&KeyPair, Role)]) -> Signed {
        let members = members
            .iter()
            .map(|(k, role)| Member { key: k.public(), role: *role, added: 0 })
            .collect();
        let admin = self.admin.public();
        let list = MemberList { lib: self.id, counter, admin, admin_chain: vec![], members };
        Signed::new(&list, &self.admin)
    }

    fn shard(&self, object: u8, content: &[u8]) -> (ShardKey, Vec<u8>, [u8; 32]) {
        let object = ObjectId([object; 32]);
        let header = ShardHeader {
            library: self.id,
            object,
            class: StorageClass::Replicated,
            codec: CODEC_NONE,
            k: 1,
            n: 3,
            index: 0,
            stripe_size: 0,
            object_len: content.len() as u64,
        };
        let file = [&header.encode()[..], content].concat();
        let root = *blake3::hash(&file).as_bytes();
        (ShardKey { lib: self.id, object, index: 0 }, file, root)
    }

    fn reference(&self, name: String, counter: u64, key: &KeyPair) -> Signed {
        let target = Target { object: ObjectId([1; 32]), object_hash: [2; 32] };
        let signer = key.public();
        let r = SignedRef { lib: self.id, name, counter, target, hints: vec![], time: 0, signer };
        Signed::new(&r, key)
    }
}

fn connect(setup: &Setup, key: &KeyPair) -> NodeClient {
    let node = &setup.nodes[0];
    NodeClient::new(
        node.node.id(),
        node.address.unwrap().to_string(),
        Arc::new(key.clone()),
        Arc::new(HttpTransport::default()),
    )
}

#[track_caller]
fn refused<T: std::fmt::Debug>(result: Result<T, NodeError>, expected: u16) {
    match result {
        Err(NodeError::Refused { status, .. }) => assert_eq!(status, expected),
        other => panic!("expected status {expected}, got {other:?}"),
    }
}

#[test]
fn strangers_get_nothing() {
    let setup = Setup::new(1);
    let (owner, stranger) = (KeyPair::generate(), KeyPair::generate());
    setup.nodes[0].node.allow(&owner.public(), "").unwrap();
    let lib = Library::new();
    let (as_owner, as_stranger) = (connect(&setup, &owner), connect(&setup, &stranger));

    refused(as_stranger.hello(), 403);
    // A valid member list alone must not open an account on this node.
    refused(as_stranger.put_members(lib.id, &lib.list(1, &[(&stranger, Role::Writer)])), 403);

    as_owner.put_members(lib.id, &lib.list(1, &[(&owner, Role::Writer)])).unwrap();
    let (key, file, root) = lib.shard(7, b"data");
    as_owner.put_shard(&key, &file, &root).unwrap();
    refused(as_stranger.read_shard_unverified(&key, 1 << 20), 403);
    refused(as_stranger.members(lib.id), 403);

    // Another allowed device is no member of this library either.
    let other = KeyPair::generate();
    setup.nodes[0].node.allow(&other.public(), "").unwrap();
    let as_other = connect(&setup, &other);
    as_other.hello().unwrap();
    refused(as_other.read_shard_unverified(&key, 1 << 20), 403);
    refused(as_other.list_shards(lib.id, None), 403);
    refused(as_other.put_shard(&key, &file, &root), 403);
    assert!(as_other.status().unwrap().libraries.is_empty());
    assert_eq!(as_owner.status().unwrap().libraries[0].shards, 1);

    // Removing a device takes effect with the next member list. An old list
    // cannot bring it back.
    let old = lib.list(1, &[(&owner, Role::Writer)]);
    as_other.put_members(lib.id, &lib.list(2, &[(&other, Role::Writer)])).unwrap();
    refused(as_owner.read_shard_unverified(&key, 1 << 20), 403);
    refused(as_owner.put_members(lib.id, &old), 409);
    let forged = Library { id: lib.id, admin: KeyPair::generate() };
    refused(as_owner.put_members(lib.id, &forged.list(3, &[(&owner, Role::Writer)])), 403);
}

#[test]
fn shards_are_immutable_and_checked() {
    let setup = Setup::new(1);
    let owner = KeyPair::generate();
    setup.nodes[0].node.allow(&owner.public(), "").unwrap();
    let lib = Library::new();
    let node = connect(&setup, &owner);
    node.put_members(lib.id, &lib.list(1, &[(&owner, Role::Writer)])).unwrap();

    let content = common::random(3, 100_000);
    let (key, file, root) = lib.shard(1, &content);
    refused(node.put_shard(&key, &file, &[9; 32]), 422);
    refused(node.put_shard(&ShardKey { index: 1, ..key }, &file, &root), 400);
    node.put_shard(&key, &file, &root).unwrap();
    node.put_shard(&key, &file, &root).unwrap();
    let (_, other, other_root) = lib.shard(1, b"other content");
    refused(node.put_shard(&key, &other, &other_root), 409);

    let size = file.len() as u64;
    assert_eq!(node.read_shard(&key, size, &root, 50_000..70_001).unwrap(), &file[50_000..70_001]);
    assert!(matches!(
        node.read_shard(&key, size, &other_root, 0..10),
        Err(NodeError::BadAnswer(_))
    ));
    node.challenge(&key, size, &root, vec![0, 3, 6]).unwrap();
    refused(node.challenge(&key, size, &root, vec![7]), 400);

    for i in 2..5 {
        let (key, file, root) = lib.shard(i, b"x");
        node.put_shard(&key, &file, &root).unwrap();
    }
    let list = node.list_shards(lib.id, None).unwrap();
    assert_eq!((list.shards.len(), list.next), (4, None));
    let after = format!("{}-0", ObjectId([2; 32]));
    assert_eq!(node.list_shards(lib.id, Some(&after)).unwrap().shards.len(), 2);
}

#[test]
fn refs_have_one_writer_and_never_go_back() {
    let setup = Setup::new(1);
    let (a, b, repair) = (KeyPair::generate(), KeyPair::generate(), KeyPair::generate());
    setup.nodes[0].node.allow(&a.public(), "").unwrap();
    let lib = Library::new();
    let members = [(&a, Role::Writer), (&b, Role::Writer), (&repair, Role::Repair)];
    let node = connect(&setup, &a);
    node.put_members(lib.id, &lib.list(1, &members)).unwrap();

    let head = head_name(&a.public());
    let v2 = lib.reference(head.clone(), 2, &a);
    node.put_ref(lib.id, &head, &v2).unwrap();
    node.put_ref(lib.id, &head, &v2).unwrap();
    refused(node.put_ref(lib.id, &head, &lib.reference(head.clone(), 1, &a)), 409);
    refused(node.put_ref(lib.id, &head, &lib.reference(head.clone(), 3, &b)), 403);
    assert_eq!(node.get_ref(lib.id, &head).unwrap(), v2);

    // The repair agent publishes a catalog, but no head, and not the vault.
    let catalog = catalog_name(&repair.public());
    node.put_ref(lib.id, &catalog, &lib.reference(catalog.clone(), 1, &repair)).unwrap();
    let head = head_name(&repair.public());
    refused(node.put_ref(lib.id, &head, &lib.reference(head.clone(), 1, &repair)), 403);
    refused(node.put_ref(lib.id, "vault", &lib.reference("vault".into(), 1, &a)), 403);
    node.put_ref(lib.id, "vault", &lib.reference("vault".into(), 1, &lib.admin)).unwrap();
}

#[test]
fn removal_can_be_cancelled_for_good() {
    let setup = Setup::new(1);
    let (owner, repair) = (KeyPair::generate(), KeyPair::generate());
    setup.nodes[0].node.allow(&owner.public(), "").unwrap();
    let lib = Library::new();
    let node = connect(&setup, &owner);
    let members = [(&owner, Role::Writer), (&repair, Role::Repair)];
    node.put_members(lib.id, &lib.list(1, &members)).unwrap();
    let (key, file, root) = lib.shard(1, b"precious");
    node.put_shard(&key, &file, &root).unwrap();

    let tombstone = |signer: &KeyPair, index| {
        let t = Tombstone {
            lib: lib.id,
            object: key.object,
            index,
            reason: Reason::Prune,
            // Clients cannot shorten the grace period.
            created: 0,
            not_before: 0,
            signer: signer.public(),
        };
        Signed::new(&t, signer)
    };
    refused(connect(&setup, &repair).put_tombstone(&tombstone(&repair, None)), 403);

    let signed = tombstone(&owner, None);
    node.put_tombstone(&signed).unwrap();
    let pending = node.tombstones(lib.id).unwrap().pending;
    assert_eq!((pending.len(), pending[0].id), (1, tombstone_id(&signed)));
    assert!(pending[0].execute_at >= unix_now() + common::GRACE.as_secs() - 5);
    refused(connect(&setup, &repair).cancel_tombstone(lib.id, &pending[0].id), 403);
    node.cancel_tombstone(lib.id, &pending[0].id).unwrap();
    refused(node.put_tombstone(&signed), 409);
    assert_eq!(setup.nodes[0].node.sweep(u64::from(u32::MAX) * 2).unwrap(), 0);
    node.challenge(&key, file.len() as u64, &root, vec![0]).unwrap();

    connect(&setup, &repair).put_tombstone(&tombstone(&repair, Some(0))).unwrap();
    assert_eq!(setup.nodes[0].node.sweep(u64::from(u32::MAX) * 2).unwrap(), 1);
    refused(node.read_shard_unverified(&key, 1000), 404);
}

/// Records the last request, so that it can be sent again or changed.
struct Recorder {
    http: HttpTransport,
    last: Mutex<Option<Recorded>>,
}

/// Path, headers and body.
type Recorded = (String, Vec<(&'static str, String)>, Vec<u8>);

impl Transport for Recorder {
    fn send(&self, node: &PublicKey, address: &str, r: &Request) -> io::Result<Response> {
        *self.last.lock().unwrap() = Some((r.path.into(), r.headers.to_vec(), r.body.to_vec()));
        self.http.send(node, address, r)
    }
}

#[test]
fn requests_cannot_be_replayed_or_changed() {
    let setup = Setup::new(2);
    let owner = KeyPair::generate();
    for n in &setup.nodes {
        n.node.allow(&owner.public(), "").unwrap();
    }
    let recorder = Arc::new(Recorder { http: HttpTransport::default(), last: Mutex::default() });
    let address = |i: usize| setup.nodes[i].address.unwrap().to_string();
    let id = setup.nodes[0].node.id();
    let node = NodeClient::new(id, address(0), Arc::new(owner), recorder.clone());
    node.hello().unwrap();
    let (path, headers, body) = recorder.last.lock().unwrap().take().unwrap();

    let send = |address: &str, headers: &[(&'static str, String)], body: &[u8]| {
        let request = Request { method: "POST", path: &path, headers, body, max_response: 1 << 20 };
        recorder.http.send(&id, address, &request).unwrap().status
    };
    assert_eq!(send(&address(0), &headers, &body), 401, "replayed");
    assert_eq!(send(&address(1), &headers, &body), 401, "sent to another node");

    // Same signature, other body: the nonce is new to node 0 only if the
    // signature changes, so sign properly and swap the body.
    let auth = graviton_proto::auth::RequestAuth::sign(
        &KeyPair::generate(),
        &id,
        "POST",
        &path,
        *blake3::hash(&body).as_bytes(),
        unix_now(),
    );
    let key = KeyPair::generate();
    setup.nodes[0].node.allow(&key.public(), "").unwrap();
    assert_eq!(send(&address(0), &auth.to_headers(), &body), 403, "unknown key");
    let hash = *blake3::hash(&body).as_bytes();
    let sign = |time| {
        graviton_proto::auth::RequestAuth::sign(&key, &id, "POST", &path, hash, time).to_headers()
    };
    assert_eq!(send(&address(0), &sign(unix_now()), b"something else"), 401, "other body");
    assert_eq!(send(&address(0), &sign(unix_now() - 1000), &body), 401, "too old");
    assert_eq!(send(&address(0), &sign(unix_now()), &body), 200);
}
