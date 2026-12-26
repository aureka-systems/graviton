//! The object store that spreads files over nodes: name, encode, place, upload,
//! and the way back.

use std::{collections::HashSet, ops::Range, sync::Arc};

use bytes::Bytes;
use graviton_proto::{
    LibraryId, ObjectId, PublicKey, bao,
    header::{CODEC_NONE, CODEC_RS16, HEADER_LEN, ShardHeader, StorageClass},
    refs::Target,
    sign::Signed,
    tombstone::{Reason, Tombstone, tombstone_id},
    unix_now,
};

use super::{
    FileKind, ObjectName, ObjectStore, SecurityLevel, ec,
    layout::Layout,
    placement::{Candidate, Limits, place},
};
use crate::{
    Error, Result,
    catalog::{Entry, EntryName, ObjectAdded, ObjectRemoved, ShardPlaced},
    client::{Context, Tier},
    crypto::{self, LibraryKeys, ObjectKind},
    net::{NodeError, ShardKey},
    state::{ObjectMeta, Placement},
};

/// Origin of engine files in names and object ids.
const ENGINE: &str = "restic";
const GRAVITON: &str = "graviton";

/// How new objects are stored. Existing objects carry their own parameters, so
/// this can change at any time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoragePolicy {
    /// Any `k` of `n` shards restore an object.
    pub k: u16,
    pub n: u16,
    pub stripe_size: u32,
    pub max_per_node: usize,
    /// Objects up to this size are stored as full copies.
    pub replicate_up_to: u64,
    pub copies: u16,
}

impl Default for StoragePolicy {
    /// 4-of-8 with two shards per node: four nodes, any two may be offline.
    fn default() -> Self {
        Self {
            k: 4,
            n: 8,
            stripe_size: 1 << 20,
            max_per_node: 2,
            replicate_up_to: 256 << 10,
            copies: 3,
        }
    }
}

impl SecurityLevel {
    /// Shards that must be stored before an object counts as written.
    pub(crate) fn required(self, class: StorageClass, k: u16, n: u16) -> usize {
        let standard = match class {
            StorageClass::Replicated => 2,
            StorageClass::ErasureCoded => k + 2,
        };
        usize::from(match self {
            Self::Standard => standard.min(n),
            Self::Strict => n,
        })
    }
}

/// Location of a stored copy or shard.
#[derive(Debug, Clone, Copy)]
struct Stored {
    index: u16,
    node: PublicKey,
    root: bao::Root,
}

pub(crate) struct DistributedStore {
    pub ctx: Arc<Context>,
    pub lib: LibraryId,
    pub keys: LibraryKeys,
    pub level: SecurityLevel,
}

/// Length of every shard file of an object.
pub(crate) fn shard_file_len(meta: &ObjectMeta) -> Result<u64> {
    let body = match meta.class {
        StorageClass::Replicated => meta.length,
        StorageClass::ErasureCoded => layout(meta)?.body_len(),
    };
    Ok(HEADER_LEN as u64 + body)
}

fn layout(meta: &ObjectMeta) -> Result<Layout> {
    if meta.codec != CODEC_RS16 {
        return Err(Error::Integrity(format!("unknown codec {}", meta.codec)));
    }
    Layout::new(meta.length, meta.stripe_size.into(), meta.k.into())
        .ok_or_else(|| Error::Integrity("invalid stripe parameters".into()))
}

impl DistributedStore {
    fn shard_key(&self, object: ObjectId, index: u16) -> ShardKey {
        ShardKey { lib: self.lib, object, index }
    }

    // ---- writing

    fn describe(&self, object: ObjectId, bytes: &[u8], class: StorageClass) -> ObjectMeta {
        let p = &self.ctx.config.policy;
        let hash = *blake3::hash(bytes).as_bytes();
        let length = bytes.len() as u64;
        match class {
            StorageClass::Replicated => ObjectMeta {
                object,
                class,
                codec: CODEC_NONE,
                k: 1,
                n: p.copies,
                stripe_size: 0,
                length,
                hash,
            },
            StorageClass::ErasureCoded => ObjectMeta {
                object,
                class,
                codec: CODEC_RS16,
                k: p.k,
                n: p.n,
                stripe_size: p.stripe_size,
                length,
                hash,
            },
        }
    }

    fn header(&self, meta: &ObjectMeta, index: u16) -> [u8; HEADER_LEN] {
        ShardHeader {
            library: self.lib,
            object: meta.object,
            class: meta.class,
            codec: meta.codec,
            k: meta.k,
            n: meta.n,
            index,
            stripe_size: meta.stripe_size,
            object_len: meta.length,
        }
        .encode()
    }

    /// Build all shard files, header included.
    fn shard_files(&self, meta: &ObjectMeta, bytes: &[u8]) -> Result<Vec<Vec<u8>>> {
        let mut files = match meta.class {
            StorageClass::Replicated => {
                vec![[&[0; HEADER_LEN], bytes].concat(); usize::from(meta.n)]
            }
            StorageClass::ErasureCoded => ec::encode(bytes, &layout(meta)?, meta.n.into())?,
        };
        for (index, file) in files.iter_mut().enumerate() {
            file[..HEADER_LEN].copy_from_slice(&self.header(meta, index as u16));
        }
        Ok(files)
    }

    /// Place and upload. Nodes that fail are replaced by others where the
    /// limits allow it.
    fn upload(&self, meta: &ObjectMeta, bytes: &[u8]) -> Result<Vec<Stored>> {
        let files = self.shard_files(meta, bytes)?;
        let roots: Vec<bao::Root> = files.iter().map(|f| *blake3::hash(f).as_bytes()).collect();
        let limits = Limits {
            max_per_node: match meta.class {
                StorageClass::Replicated => 1,
                StorageClass::ErasureCoded => self.ctx.config.policy.max_per_node,
            },
            max_per_tier: None,
        };
        let required = self.level.required(meta.class, meta.k, meta.n);
        let mut slots: Vec<Option<(PublicKey, Tier)>> = vec![None; files.len()];
        let mut failed: HashSet<PublicKey> = HashSet::new();

        loop {
            let nodes: Vec<_> = self
                .ctx
                .online_nodes()?
                .into_iter()
                .filter(|n| !failed.contains(&n.client.id))
                .collect();
            let candidates: Vec<Candidate> = nodes
                .iter()
                .map(|n| Candidate { node: n.client.id, tier: n.tier, free_bytes: n.free_bytes })
                .collect();
            let before = slots.clone();
            place(&meta.object, files[0].len() as u64, &candidates, limits, &mut slots);
            let possible = slots.iter().flatten().count();
            if possible < required {
                // Do not send what cannot be completed.
                return Err(Error::NotEnoughNodes { stored: possible, required });
            }

            let results: Vec<_> = std::thread::scope(|s| {
                let threads: Vec<_> = slots
                    .iter()
                    .enumerate()
                    .filter(|(i, _)| before[*i].is_none())
                    .filter_map(|(i, slot)| {
                        let (id, _) = (*slot)?;
                        let node = nodes.iter().find(|n| n.client.id == id)?;
                        let key = self.shard_key(meta.object, i as u16);
                        let (file, root) = (&files[i], &roots[i]);
                        Some((i, id, s.spawn(move || node.client.put_shard(&key, file, root))))
                    })
                    .collect();
                threads
                    .into_iter()
                    .map(|(i, id, t)| (i, id, t.join().expect("upload thread panicked")))
                    .collect()
            });
            if results.is_empty() {
                break;
            }
            for (i, node, result) in results {
                if result.is_ok() {
                    self.ctx.count_traffic(&node, files[i].len() as u64, 0);
                }
                if let Err(e) = self.ctx.note(&node, result) {
                    log::warn!("shard {i} of {:?} not stored on {node:?}: {e}", meta.object);
                    failed.insert(node);
                    slots[i] = None;
                }
            }
        }

        let stored: Vec<Stored> = slots
            .iter()
            .enumerate()
            .filter_map(|(i, s)| {
                s.map(|(node, _)| Stored { index: i as u16, node, root: roots[i] })
            })
            .collect();
        if stored.len() < required {
            return Err(Error::NotEnoughNodes { stored: stored.len(), required });
        }
        Ok(stored)
    }

    fn name_aad(&self, object: &ObjectId) -> Vec<u8> {
        [b"graviton/v1/engine-name".as_slice(), &self.lib.0, &object.0].concat()
    }

    /// Decrypt an object name from the catalog.
    pub fn open_name(&self, object: &ObjectId, name_ct: &[u8]) -> Result<EntryName> {
        let plain = crypto::open(&self.keys.content, &self.name_aad(object), name_ct)?;
        Ok(graviton_proto::from_cbor(&plain)?)
    }

    fn store_named(
        &self,
        object: ObjectId,
        bytes: &[u8],
        class: StorageClass,
        name: &EntryName,
    ) -> Result<(Target, Vec<PublicKey>)> {
        let hash = *blake3::hash(bytes).as_bytes();
        let target = Target { object, object_hash: hash };
        if let Some(known) = self.ctx.state.object(self.lib, &object)? {
            if known.hash != hash {
                return Err(Error::Integrity(format!(
                    "{object:?} already exists with other content"
                )));
            }
            let nodes = self.ctx.state.placements(self.lib, &object)?;
            return Ok((target, nodes.iter().map(|p| p.node).collect()));
        }

        let meta = self.describe(object, bytes, class);
        let stored = self.upload(&meta, bytes)?;
        let plain = graviton_proto::to_cbor(name);
        let added = Entry::ObjectAdded(ObjectAdded {
            object,
            class: meta.class.code(),
            codec: meta.codec,
            k: meta.k,
            n: meta.n,
            stripe_size: meta.stripe_size,
            length: meta.length,
            object_hash: meta.hash,
            name_ct: crypto::seal(&self.keys.content, &self.name_aad(&object), &plain),
        });
        let entries: Vec<Entry> = std::iter::once(added)
            .chain(stored.iter().map(|s| {
                Entry::ShardPlaced(ShardPlaced {
                    object,
                    index: s.index,
                    node: s.node,
                    root: s.root,
                })
            }))
            .collect();
        self.ctx.state.apply(self.lib, &entries, None, true, |_, _| Ok(name.clone()))?;
        Ok((target, stored.iter().map(|s| s.node).collect()))
    }

    /// Encrypt and store one of Graviton's own objects and list it in the
    /// catalog.
    pub fn put_graviton(
        &self,
        kind: ObjectKind,
        key: &[u8; 32],
        plain: &[u8],
    ) -> Result<(Target, Vec<PublicKey>)> {
        let bytes = crypto::seal_object(key, kind, &self.lib, plain);
        let object = self.keys.graviton_object_id(kind, &bytes);
        let name = EntryName { origin: GRAVITON.into(), kind: kind.as_str().into(), id: object.0 };
        self.store_named(object, &bytes, StorageClass::Replicated, &name)
    }

    /// Store full copies of an object that is not listed in the catalog: the
    /// catalog's own segments and manifests.
    pub fn put_unlisted(&self, object: ObjectId, bytes: &[u8]) -> Result<(Target, Vec<PublicKey>)> {
        let meta = self.describe(object, bytes, StorageClass::Replicated);
        let stored = self.upload(&meta, bytes)?;
        let target = Target { object, object_hash: meta.hash };
        Ok((target, stored.iter().map(|s| s.node).collect()))
    }

    // ---- reading

    /// Fetch a replicated object knowing only its hash. Used for everything that
    /// has to be read before the catalog is known.
    pub fn get_by_target(&self, target: &Target, hints: &[PublicKey]) -> Result<Vec<u8>> {
        const MAX: u64 = 64 << 20;
        let mut nodes = self.ctx.online_nodes()?;
        nodes.sort_by_key(|n| !hints.contains(&n.client.id));
        for node in &nodes {
            for index in 0..self.ctx.config.policy.copies.max(3) {
                let key = self.shard_key(target.object, index);
                let result = node.client.read_shard_unverified(&key, MAX);
                match self.ctx.note(&node.client.id, result) {
                    Ok(mut file) if file.len() >= HEADER_LEN => {
                        let body = file.split_off(HEADER_LEN);
                        if *blake3::hash(&body).as_bytes() == target.object_hash {
                            return Ok(body);
                        }
                        log::warn!(
                            "node {:?} serves a damaged {:?}",
                            node.client.id,
                            target.object
                        );
                    }
                    Err(NodeError::Unreachable(_)) => break,
                    _ => {}
                }
            }
        }
        Err(Error::Unreadable { object: target.object.to_string(), available: 0, required: 1 })
    }

    fn fetch_part(&self, meta: &ObjectMeta, p: &Placement, body: Range<u64>) -> Option<Vec<u8>> {
        let nodes = self.ctx.online_nodes().ok()?;
        let node = nodes.iter().find(|n| n.client.id == p.node)?;
        let head = HEADER_LEN as u64;
        let result = node.client.read_shard(
            &self.shard_key(meta.object, p.index),
            shard_file_len(meta).ok()?,
            &p.root,
            head + body.start..head + body.end,
        );
        if let Ok(bytes) = &result {
            self.ctx.count_traffic(&p.node, 0, bytes.len() as u64);
        }
        self.ctx
            .note(&p.node, result)
            .inspect_err(|e| {
                log::warn!("shard {} of {:?} from {:?}: {e}", p.index, meta.object, p.node);
            })
            .ok()
    }

    fn read_range(&self, meta: &ObjectMeta, range: Range<u64>) -> Result<Vec<u8>> {
        if range.is_empty() {
            return Ok(Vec::new());
        }
        if range.end > meta.length {
            return Err(Error::InvalidInput("range is outside the object".into()));
        }
        let online: HashSet<PublicKey> =
            self.ctx.online_nodes()?.iter().map(|n| n.client.id).collect();
        let mut places = self.ctx.state.placements(self.lib, &meta.object)?;
        places.retain(|p| online.contains(&p.node));

        if meta.class == StorageClass::Replicated {
            return places
                .iter()
                .find_map(|p| self.fetch_part(meta, p, range.clone()))
                .ok_or_else(|| self.unreadable(meta, 0));
        }

        let layout = layout(meta)?;
        if let Some(bytes) = self.read_direct(meta, &layout, &places, &range) {
            return Ok(bytes);
        }
        self.read_decoded(meta, &layout, places, &range)
    }

    /// Fast path: the data shards hold the object bytes unchanged. `None` if one
    /// of the needed shards is missing or bad.
    fn read_direct(
        &self,
        meta: &ObjectMeta,
        layout: &Layout,
        places: &[Placement],
        range: &Range<u64>,
    ) -> Option<Vec<u8>> {
        let mut jobs = Vec::new();
        for shard in 0..layout.k {
            let extents = layout.extents(range, shard);
            let (Some(first), Some(last)) = (extents.first(), extents.last()) else { continue };
            let body = first.body_offset..last.body_offset + last.len;
            let place = places.iter().find(|p| u64::from(p.index) == shard)?;
            jobs.push((place, body, extents));
        }
        let parts: Vec<Option<Vec<u8>>> = std::thread::scope(|s| {
            let threads: Vec<_> = jobs
                .iter()
                .map(|(place, body, _)| s.spawn(|| self.fetch_part(meta, place, body.clone())))
                .collect();
            threads.into_iter().map(|t| t.join().expect("download thread panicked")).collect()
        });

        let mut out = vec![0u8; (range.end - range.start) as usize];
        for ((_, body, extents), part) in jobs.iter().zip(parts) {
            let part = part?;
            for e in extents {
                let from = (e.body_offset - body.start) as usize;
                let to = (e.object_offset - range.start) as usize;
                let len = e.len as usize;
                out[to..to + len].copy_from_slice(&part[from..from + len]);
            }
        }
        Some(out)
    }

    /// Fetch the affected stripes from any k shards and decode them.
    fn read_decoded(
        &self,
        meta: &ObjectMeta,
        layout: &Layout,
        mut places: Vec<Placement>,
        range: &Range<u64>,
    ) -> Result<Vec<u8>> {
        let k = layout.k as usize;
        let stripes = layout.stripes_of(range);
        let body = layout.piece_range(stripes.start).start..layout.piece_range(stripes.end - 1).end;

        let mut pieces: Vec<(usize, Vec<u8>)> = Vec::new();
        while pieces.len() < k {
            // One location per missing shard index, as many as still needed.
            let mut batch: Vec<Placement> = Vec::new();
            places.retain(|p| {
                let have = pieces.iter().any(|(i, _)| *i == usize::from(p.index))
                    || batch.iter().any(|b| b.index == p.index);
                let take = !have && batch.len() < k - pieces.len();
                if take {
                    batch.push(*p);
                }
                !take
            });
            if batch.is_empty() {
                return Err(self.unreadable(meta, pieces.len()));
            }
            let fetched: Vec<_> = std::thread::scope(|s| {
                let threads: Vec<_> = batch
                    .iter()
                    .map(|p| s.spawn(|| self.fetch_part(meta, p, body.clone())))
                    .collect();
                threads.into_iter().map(|t| t.join().expect("download thread panicked")).collect()
            });
            for (p, part) in batch.iter().zip(fetched) {
                if let Some(part) = part {
                    pieces.push((p.index.into(), part));
                }
            }
        }

        let decoded = ec::decode_stripes(&pieces, layout, meta.n.into(), stripes.clone())?;
        let base = layout.stripe_range(stripes.start).start;
        Ok(decoded[(range.start - base) as usize..(range.end - base) as usize].to_vec())
    }

    fn unreadable(&self, meta: &ObjectMeta, available: usize) -> Error {
        Error::Unreadable { object: meta.object.to_string(), available, required: meta.k.into() }
    }

    /// Read a complete object and check it against the hash in the catalog.
    pub fn read_object(&self, meta: &ObjectMeta) -> Result<Vec<u8>> {
        let bytes = self.read_range(meta, 0..meta.length)?;
        if *blake3::hash(&bytes).as_bytes() != meta.hash {
            return Err(Error::Integrity(format!("{:?} was reconstructed wrongly", meta.object)));
        }
        Ok(bytes)
    }

    fn engine_meta(&self, name: &ObjectName) -> Result<ObjectMeta> {
        let object = self.keys.engine_object_id(ENGINE, name);
        self.ctx
            .state
            .object(self.lib, &object)?
            .ok_or_else(|| Error::NotFound(format!("{name:?}")))
    }

    // ---- removing

    fn tombstone_object(&self, object: ObjectId) -> Result<()> {
        let now = unix_now();
        let tombstone = Tombstone {
            lib: self.lib,
            object,
            index: None,
            reason: Reason::Prune,
            created: now,
            not_before: now,
            signer: self.ctx.device.public(),
        };
        let signed = Signed::new(&tombstone, &self.ctx.device);
        let id = tombstone_id(&signed);
        let mut nodes: Vec<PublicKey> =
            self.ctx.state.placements(self.lib, &object)?.iter().map(|p| p.node).collect();
        nodes.dedup();
        self.ctx.state.queue_tombstone(self.lib, &id, &nodes, &signed)?;
        let removed = Entry::ObjectRemoved(ObjectRemoved { object, tombstone: id });
        self.ctx.state.apply(self.lib, &[removed], None, true, |o, n| self.open_name(o, n))
    }

    /// Deliver queued tombstones to the nodes that are reachable.
    pub fn send_tombstones(&self) -> Result<()> {
        let nodes = self.ctx.online_nodes()?;
        for item in self.ctx.state.outbox(self.lib)? {
            let Some(node) = nodes.iter().find(|n| n.client.id == item.node) else { continue };
            match self.ctx.note(&item.node, node.client.put_tombstone(&item.signed)) {
                Ok(()) => self.ctx.state.outbox_done(self.lib, &item.id, &item.node)?,
                Err(e) => log::warn!("tombstone not delivered to {:?}: {e}", item.node),
            }
        }
        Ok(())
    }
}

impl ObjectStore for DistributedStore {
    fn put(&self, name: &ObjectName, bytes: Bytes) -> Result<()> {
        let object = self.keys.engine_object_id(ENGINE, name);
        let class = if bytes.len() as u64 <= self.ctx.config.policy.replicate_up_to {
            StorageClass::Replicated
        } else {
            StorageClass::ErasureCoded
        };
        let entry =
            EntryName { origin: ENGINE.into(), kind: name.kind.as_str().into(), id: name.id };
        self.store_named(object, &bytes, class, &entry).map(drop)
    }

    fn get(&self, name: &ObjectName) -> Result<Bytes> {
        self.read_object(&self.engine_meta(name)?).map(Bytes::from)
    }

    fn get_range(&self, name: &ObjectName, offset: u64, len: u64) -> Result<Bytes> {
        let end = offset
            .checked_add(len)
            .ok_or_else(|| Error::InvalidInput("range is outside the object".into()))?;
        self.read_range(&self.engine_meta(name)?, offset..end).map(Bytes::from)
    }

    fn list(&self, kind: FileKind) -> Result<Vec<(ObjectName, u64)>> {
        self.ctx.state.engine_files(self.lib, ENGINE, kind)
    }

    fn tombstone(&self, name: &ObjectName) -> Result<()> {
        self.tombstone_object(self.engine_meta(name)?.object)
    }
}
