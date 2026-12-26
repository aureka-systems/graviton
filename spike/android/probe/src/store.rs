//! `ShardStore`: rustic_core backend that erasure-codes every repository file
//! 4-of-8 into eight directories, two per simulated node.
//!
//! Stands in for the ObjectStore of docs/core-layers.md. One stripe per file,
//! a BLAKE3 hash in front of every shard, no header, no catalog.

use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

use anyhow::{Context, Result, bail};
use bytes::Bytes;
use rustic_core::{
    BytesList, ErrorKind, FileType, Id, ReadBackend, RusticError, RusticResult, WriteBackend,
};

pub const K: usize = 4;
pub const N: usize = 8;

/// Encode `data` into N shards. Shard = blake3(32) || len(8) || payload.
pub fn encode(data: &[u8]) -> Result<Vec<Vec<u8>>> {
    // reed-solomon-simd needs an even, non-zero shard size
    let size = data.len().div_ceil(K).max(2).next_multiple_of(2);
    let mut padded = data.to_vec();
    padded.resize(size * K, 0);
    let original: Vec<&[u8]> = padded.chunks(size).collect();
    let recovery = reed_solomon_simd::encode(K, N - K, &original)?;
    let all = original.into_iter().chain(recovery.iter().map(Vec::as_slice));
    Ok(all
        .map(|s| {
            let mut out = blake3::hash(s).as_bytes().to_vec();
            out.extend_from_slice(&(data.len() as u64).to_le_bytes());
            out.extend_from_slice(s);
            out
        })
        .collect())
}

/// Decode from any K valid shards. Damaged shards are detected and skipped.
/// Returns the data and the number of shards that were missing or damaged.
pub fn decode(shards: impl Iterator<Item = (usize, Option<Vec<u8>>)>) -> Result<(Vec<u8>, u64)> {
    let mut good = BTreeMap::new();
    let (mut len, mut bad) = (0, 0);
    for (i, s) in shards {
        match s {
            Some(s) if s.len() > 40 && blake3::hash(&s[40..]).as_bytes() == &s[..32] => {
                len = u64::from_le_bytes(s[32..40].try_into()?) as usize;
                good.insert(i, s[40..].to_vec());
            }
            _ => bad += 1,
        }
        if good.len() == K {
            break;
        }
    }
    if good.len() < K {
        bail!("only {} of {K} needed shards", good.len());
    }
    if good.keys().any(|i| *i >= K) {
        let restored = reed_solomon_simd::decode(
            K,
            N - K,
            good.iter().filter(|(i, _)| **i < K).map(|(i, s)| (*i, s)),
            good.iter().filter(|(i, _)| **i >= K).map(|(i, s)| (*i - K, s)),
        )?;
        good.extend(restored);
    }
    let mut out: Vec<u8> = (0..K).flat_map(|i| good[&i].iter().copied()).collect();
    out.truncate(len);
    Ok((out, bad))
}

pub struct ShardStore {
    root: PathBuf,
    pub written: AtomicU64,
    pub bad_shards: AtomicU64,
}

fn err(msg: &'static str, e: anyhow::Error) -> Box<RusticError> {
    RusticError::with_source(ErrorKind::Backend, msg, std::io::Error::other(format!("{e:#}")))
}

impl ShardStore {
    pub fn new(root: &Path) -> Self {
        Self { root: root.into(), written: AtomicU64::new(0), bad_shards: AtomicU64::new(0) }
    }

    fn name(tpe: FileType, id: &Id) -> String {
        // restic addresses the single config file without an id
        if tpe == FileType::Config { "config".into() } else { id.to_hex().to_string() }
    }

    pub fn shard_dir(&self, shard: usize) -> PathBuf {
        self.root.join(format!("node{}", shard / 2)).join(format!("shard{shard}"))
    }

    fn path(&self, shard: usize, tpe: FileType, id: &Id) -> PathBuf {
        self.shard_dir(shard).join(tpe.dirname()).join(Self::name(tpe, id))
    }

    fn put(&self, tpe: FileType, id: &Id, data: &[u8]) -> Result<()> {
        for (i, s) in encode(data)?.iter().enumerate() {
            let p = self.path(i, tpe, id);
            fs::create_dir_all(p.parent().context("no parent")?)?;
            let tmp = p.with_extension("tmp");
            fs::write(&tmp, s)?;
            fs::rename(&tmp, &p)?;
            self.written.fetch_add(s.len() as u64, Ordering::Relaxed);
        }
        Ok(())
    }

    fn get(&self, tpe: FileType, id: &Id) -> Result<Vec<u8>> {
        let (data, bad) = decode((0..N).map(|i| (i, fs::read(self.path(i, tpe, id)).ok())))?;
        self.bad_shards.fetch_add(bad, Ordering::Relaxed);
        Ok(data)
    }
}

impl ReadBackend for ShardStore {
    fn location(&self) -> String {
        format!("shards:{}", self.root.display())
    }

    fn list_with_size(&self, tpe: FileType) -> RusticResult<Vec<(Id, u32)>> {
        let mut found = BTreeMap::new();
        for shard in 0..N {
            for f in fs::read_dir(self.shard_dir(shard).join(tpe.dirname())).into_iter().flatten().flatten() {
                let name = f.file_name().to_string_lossy().to_string();
                let Ok(raw) = fs::read(f.path()) else { continue };
                if raw.len() > 40 && !name.ends_with(".tmp") {
                    let len = u64::from_le_bytes(raw[32..40].try_into().unwrap()) as u32;
                    found.insert(name, len);
                }
            }
        }
        found
            .into_iter()
            .map(|(n, s)| Ok((if tpe == FileType::Config { Id::default() } else { n.parse()? }, s)))
            .collect()
    }

    fn read_full(&self, tpe: FileType, id: &Id) -> RusticResult<Bytes> {
        self.get(tpe, id).map(Into::into).map_err(|e| err("read failed", e))
    }

    fn read_partial(&self, tpe: FileType, id: &Id, _: bool, offset: u32, length: u32) -> RusticResult<Bytes> {
        let data = Bytes::from(self.get(tpe, id).map_err(|e| err("read failed", e))?);
        Ok(data.slice(offset as usize..(offset + length) as usize))
    }

    fn warmup_path(&self, tpe: FileType, id: &Id) -> String {
        self.path(0, tpe, id).display().to_string()
    }
}

impl WriteBackend for ShardStore {
    fn create(&self) -> RusticResult<()> {
        Ok(())
    }

    fn write_bytes(&self, tpe: FileType, id: &Id, _: bool, content: BytesList) -> RusticResult<()> {
        self.put(tpe, id, &content.slice().concat()).map_err(|e| err("write failed", e))
    }

    fn remove(&self, tpe: FileType, id: &Id, _: bool) -> RusticResult<()> {
        for i in 0..N {
            let _ = fs::remove_file(self.path(i, tpe, id));
        }
        Ok(())
    }
}
