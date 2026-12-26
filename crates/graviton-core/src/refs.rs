//! Reading and publishing signed references (protocol-shards.md section 8).

use graviton_proto::{
    LibraryId, PublicKey,
    members::MemberList,
    refs::{SignedRef, Target, may_write},
    sign::{KeyPair, Signed},
    unix_now,
};

use crate::{
    Error, Result, SecurityLevel,
    client::{Context, OnlineNode},
};

fn verify(signed: &Signed, lib: LibraryId, name: &str, members: &MemberList) -> Result<SignedRef> {
    let value: SignedRef = signed.verify()?;
    if value.lib != lib || value.name != name || !may_write(members, name, &value.signer) {
        return Err(Error::Integrity(format!("ref {name} is not signed by its writer")));
    }
    Ok(value)
}

/// Newest valid version of a ref on the reachable nodes, never older than what
/// this device has already seen.
pub fn fetch(
    ctx: &Context,
    lib: LibraryId,
    name: &str,
    members: &MemberList,
) -> Result<Option<SignedRef>> {
    let mut newest: Option<(Signed, SignedRef)> = None;
    let mut asked = 0;
    for node in ctx.online_nodes()? {
        let signed = match ctx.note(&node.client.id, node.client.get_ref(lib, name)) {
            Ok(s) => s,
            Err(e) => {
                asked += usize::from(e.is_not_found());
                continue;
            }
        };
        asked += 1;
        let value = match verify(&signed, lib, name, members) {
            Ok(v) => v,
            Err(e) => {
                log::warn!("node {:?} serves an invalid ref {name}: {e}", node.client.id);
                continue;
            }
        };
        match &newest {
            Some((_, n)) if n.counter == value.counter && n.target != value.target => {
                return Err(Error::Integrity(format!(
                    "ref {name} exists twice with counter {}",
                    value.counter
                )));
            }
            Some((_, n)) if n.counter >= value.counter => {}
            _ => newest = Some((signed, value)),
        }
    }

    let seen = ctx.state.get_ref(lib, name)?;
    match (newest, seen) {
        (Some((signed, value)), seen)
            if seen.as_ref().is_none_or(|(_, s)| value.counter > s.counter) =>
        {
            ctx.state.put_ref(&signed, &value)?;
            Ok(Some(value))
        }
        // Our own refs: what we wrote last is the truth, nodes may lag behind.
        (_, Some((_, seen))) if seen.signer == ctx.device.public() => Ok(Some(seen)),
        (Some((_, value)), Some((_, seen))) if value.counter < seen.counter => {
            Err(Error::Rollback { name: name.into(), found: value.counter, seen: seen.counter })
        }
        (Some((_, value)), Some((_, seen))) if value.target != seen.target => {
            Err(Error::Integrity(format!("ref {name} exists twice with counter {}", seen.counter)))
        }
        (None, Some((_, seen))) if asked > 0 => {
            Err(Error::Rollback { name: name.into(), found: 0, seen: seen.counter })
        }
        (_, seen) => Ok(seen.map(|(_, s)| s)),
    }
}

/// Sign the next version of a ref and store it on every reachable node.
///
/// The new version counts as published once enough nodes have it. Nodes that
/// were offline get it with [`push_known`].
pub fn publish(
    ctx: &Context,
    lib: LibraryId,
    name: String,
    target: Target,
    hints: Vec<PublicKey>,
    key: &KeyPair,
    level: SecurityLevel,
) -> Result<SignedRef> {
    let counter = ctx.state.get_ref(lib, &name)?.map_or(1, |(_, r)| r.counter + 1);
    let value =
        SignedRef { lib, name, counter, target, hints, time: unix_now(), signer: key.public() };
    let signed = Signed::new(&value, key);

    // Remember it first: a crash after the first upload must not lead to a
    // second version with the same counter.
    ctx.state.put_ref(&signed, &value)?;
    let total = ctx.state.nodes()?.len();
    let stored = push(ctx, &ctx.online_nodes()?, &signed, &value);
    let required = match level {
        SecurityLevel::Standard => total.min(2),
        SecurityLevel::Strict => total,
    };
    if stored < required {
        return Err(Error::NotEnoughNodes { stored, required });
    }
    Ok(value)
}

fn push(ctx: &Context, nodes: &[OnlineNode], signed: &Signed, value: &SignedRef) -> usize {
    std::thread::scope(|s| {
        let threads: Vec<_> = nodes
            .iter()
            .map(|node| {
                s.spawn(move || {
                    let result = node.client.put_ref(value.lib, &value.name, signed);
                    ctx.note(&node.client.id, result)
                        .inspect_err(|e| {
                            log::warn!(
                                "node {:?} did not take ref {}: {e}",
                                node.client.id,
                                value.name
                            );
                        })
                        .is_ok()
                })
            })
            .collect();
        threads.into_iter().map(|t| t.join().unwrap_or(false)).filter(|ok| *ok).count()
    })
}

/// Bring one node up to date with all refs this device knows.
pub fn push_known(ctx: &Context, lib: LibraryId, node: &OnlineNode) -> Result<()> {
    let have = match ctx.note(&node.client.id, node.client.list_refs(lib)) {
        Ok(refs) => refs,
        Err(e) => {
            log::warn!("cannot list refs of node {:?}: {e}", node.client.id);
            return Ok(());
        }
    };
    for (signed, value) in ctx.state.refs(lib)? {
        let current = have.iter().find(|r| r.name == value.name).map_or(0, |r| r.counter);
        if current < value.counter {
            push(ctx, std::slice::from_ref(node), &signed, &value);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::{
        collections::HashMap,
        io,
        sync::{Arc, Mutex},
    };

    use graviton_proto::{
        ObjectId,
        api::{Hello, HelloRequest},
        from_cbor,
        members::{Member, Role},
        refs::head_name,
    };

    use super::*;
    use crate::{
        ClientConfig, NodeEntry, Tier,
        client::Context,
        net::{Request, Response, Transport},
        secrets::FileSecretStore,
    };

    /// Nodes that answer with whatever ref they are told to.
    #[derive(Default)]
    struct Liars {
        keys: Vec<KeyPair>,
        serves: Mutex<HashMap<PublicKey, Signed>>,
    }

    impl Transport for Liars {
        fn send(&self, node: &PublicKey, _: &str, r: &Request) -> io::Result<Response> {
            if r.path == "/v1/hello" {
                let request: HelloRequest = from_cbor(r.body).unwrap();
                let hello = Hello {
                    version: 1,
                    capabilities: vec![],
                    node_id: *node,
                    nonce: request.nonce,
                    time: 0,
                    free_bytes: 1,
                };
                let key = self.keys.iter().find(|k| k.public() == *node).unwrap();
                return Ok(Response { status: 200, body: Signed::new(&hello, key).to_bytes() });
            }
            Ok(match self.serves.lock().unwrap().get(node) {
                Some(signed) => Response { status: 200, body: signed.to_bytes() },
                None => Response { status: 404, body: vec![] },
            })
        }
    }

    #[test]
    fn detects_rollback_forks_and_forgeries() {
        let dir = tempfile::tempdir().unwrap();
        let nodes = [KeyPair::generate(), KeyPair::generate()];
        let ids = nodes.each_ref().map(KeyPair::public);
        let liars = Arc::new(Liars { keys: nodes.to_vec(), serves: Mutex::default() });
        let secrets = Arc::new(FileSecretStore::new(dir.path().join("keys")).unwrap());
        let mut config =
            ClientConfig::new(dir.path().join("state"), dir.path().join("cache"), secrets);
        config.transport = liars.clone();
        let ctx: Arc<Context> = crate::Client::open(config).unwrap().context();
        for id in ids {
            let (name, address) = (String::new(), String::new());
            ctx.state.put_node(&NodeEntry { id, name, address, tier: Tier::Friends }).unwrap();
        }

        let (admin, writer, evil) = (KeyPair::generate(), KeyPair::generate(), KeyPair::generate());
        let lib = LibraryId::from_genesis_admin(&admin.public());
        let members = MemberList {
            lib,
            counter: 1,
            admin: admin.public(),
            admin_chain: vec![],
            members: vec![Member { key: writer.public(), role: Role::Writer, added: 0 }],
        };
        let name = head_name(&writer.public());
        let version = |counter, object: u8, key: &KeyPair| {
            let target = Target { object: ObjectId([object; 32]), object_hash: [0; 32] };
            let (name, signer) = (name.clone(), key.public());
            let r = SignedRef { lib, name, counter, target, hints: vec![], time: 0, signer };
            Signed::new(&r, key)
        };
        let serve = |a: Option<Signed>, b: Option<Signed>| {
            let mut map = liars.serves.lock().unwrap();
            map.clear();
            map.extend(a.map(|s| (ids[0], s)));
            map.extend(b.map(|s| (ids[1], s)));
        };
        let get = || fetch(&ctx, lib, &name, &members);

        serve(None, None);
        assert!(get().unwrap().is_none());
        // The newest version wins, a forged higher one does not count.
        serve(Some(version(4, 4, &writer)), Some(version(5, 5, &writer)));
        assert_eq!(get().unwrap().unwrap().counter, 5);
        serve(Some(version(9, 9, &evil)), Some(version(5, 5, &writer)));
        assert_eq!(get().unwrap().unwrap().counter, 5);

        serve(Some(version(4, 4, &writer)), Some(version(3, 3, &writer)));
        assert!(matches!(get(), Err(Error::Rollback { found: 4, seen: 5, .. })));
        serve(None, None);
        assert!(matches!(get(), Err(Error::Rollback { found: 0, seen: 5, .. })));
        serve(Some(version(5, 6, &writer)), None);
        assert!(matches!(get(), Err(Error::Integrity(_))));
        serve(Some(version(6, 6, &writer)), Some(version(6, 7, &writer)));
        assert!(matches!(get(), Err(Error::Integrity(_))));
    }
}
