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
