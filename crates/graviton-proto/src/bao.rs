//! Verified ranges over shard files (protocol-shards.md section 5).
//!
//! The root is the ordinary BLAKE3 hash of the shard file. The outboard holds
//! the inner tree hashes, so a node can prove any 16 KiB group on its own.

use std::{
    io::{self, Read, Write},
    ops::Range,
};

use bao_tree::{
    BaoTree, BlockSize, ByteRanges, ChunkRanges,
    io::{
        BaoContentItem,
        outboard::PreOrderOutboard,
        round_up_to_chunks, round_up_to_chunks_groups,
        sync::{CreateOutboard, DecodeResponseIter, ReadAt, Size, encode_ranges},
    },
};

/// Chunk groups of 2^4 chunks of 1 KiB.
pub const CHUNK_GROUP_LOG: u8 = 4;
/// Granularity of verified reads.
pub const GROUP_SIZE: u64 = 1024 << CHUNK_GROUP_LOG;

const BLOCK_SIZE: BlockSize = BlockSize::from_chunk_log(CHUNK_GROUP_LOG);

pub type Root = [u8; 32];

#[derive(Debug, thiserror::Error)]
pub enum BaoError {
    #[error("data does not match the expected root: {0}")]
    Mismatch(String),
    #[error("requested range is outside the shard")]
    OutOfRange,
}

/// Number of 16 KiB groups in a file of `size` bytes.
pub fn group_count(size: u64) -> u64 {
    size.div_ceil(GROUP_SIZE)
}

/// Compute root and outboard of `size` bytes read from `data`.
pub fn outboard(data: impl Read, size: u64) -> io::Result<(Root, Vec<u8>)> {
    let ob = PreOrderOutboard::<Vec<u8>>::create_sized(data, size, BLOCK_SIZE)?;
    Ok((*ob.root.as_bytes(), ob.data))
}

fn byte_range(range: &Range<u64>) -> ChunkRanges {
    let chunks = round_up_to_chunks(&ByteRanges::from(range.clone()));
    round_up_to_chunks_groups(chunks, BLOCK_SIZE)
}

fn group_ranges(groups: &[u64]) -> ChunkRanges {
    groups.iter().fold(ChunkRanges::empty(), |acc, g| {
        acc | byte_range(&(g * GROUP_SIZE..(g + 1) * GROUP_SIZE))
    })
}

fn encode(
    data: impl ReadAt + Size,
    size: u64,
    root: &Root,
    outboard: &[u8],
    ranges: &ChunkRanges,
    out: impl Write,
) -> io::Result<()> {
    let ob = PreOrderOutboard {
        root: blake3::Hash::from(*root),
        tree: BaoTree::new(size, BLOCK_SIZE),
        data: outboard,
    };
    encode_ranges(data, &ob, ranges, out).map_err(io::Error::from)
}

/// Node side: write the slice that proves `range` of the shard file.
pub fn encode_range(
    data: impl ReadAt + Size,
    size: u64,
    root: &Root,
    outboard: &[u8],
    range: Range<u64>,
    out: impl Write,
) -> io::Result<()> {
    encode(data, size, root, outboard, &byte_range(&range), out)
}

/// Node side: write the slice for a set of 16 KiB groups (storage challenge).
pub fn encode_groups(
    data: impl ReadAt + Size,
    size: u64,
    root: &Root,
    outboard: &[u8],
    groups: &[u64],
    out: impl Write,
) -> io::Result<()> {
    encode(data, size, root, outboard, &group_ranges(groups), out)
}

/// Client side: check a slice against the root and return exactly `range`.
pub fn decode_range(
    slice: &[u8],
    size: u64,
    root: &Root,
    range: Range<u64>,
) -> Result<Vec<u8>, BaoError> {
    if range.start >= range.end || range.end > size {
        return Err(BaoError::OutOfRange);
    }
    let mut out = vec![0u8; (range.end - range.start) as usize];
    let mut filled = 0u64;
    decode(slice, size, root, &byte_range(&range), |offset, data| {
        let from = offset.max(range.start);
        let to = (offset + data.len() as u64).min(range.end);
        if from < to {
            let src = &data[(from - offset) as usize..(to - offset) as usize];
            out[(from - range.start) as usize..(to - range.start) as usize].copy_from_slice(src);
            filled += to - from;
        }
    })?;
    if filled != range.end - range.start {
        return Err(BaoError::Mismatch("slice does not cover the range".into()));
    }
    Ok(out)
}

/// Client side: check that a slice proves possession of the given groups.
pub fn verify_groups(slice: &[u8], size: u64, root: &Root, groups: &[u64]) -> Result<(), BaoError> {
    if groups.iter().any(|g| *g >= group_count(size)) {
        return Err(BaoError::OutOfRange);
    }
    decode(slice, size, root, &group_ranges(groups), |_, _| {})
}

fn decode(
    slice: &[u8],
    size: u64,
    root: &Root,
    ranges: &ChunkRanges,
    mut leaf: impl FnMut(u64, &[u8]),
) -> Result<(), BaoError> {
    let mut rest = slice;
    let tree = BaoTree::new(size, BLOCK_SIZE);
    for item in DecodeResponseIter::new(blake3::Hash::from(*root), tree, &mut rest, ranges) {
        match item.map_err(|e| BaoError::Mismatch(e.to_string()))? {
            BaoContentItem::Leaf(l) => leaf(l.offset, &l.data),
            BaoContentItem::Parent(_) => {}
        }
    }
    if !rest.is_empty() {
        return Err(BaoError::Mismatch("trailing bytes after the slice".into()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn data(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i * 31 % 251) as u8).collect()
    }

    #[test]
    fn root_is_plain_blake3() {
        let d = data(100_000);
        let (root, _) = outboard(&d[..], d.len() as u64).unwrap();
        assert_eq!(root, *blake3::hash(&d).as_bytes());
    }

    #[test]
    fn ranges_round_trip_and_detect_changes() {
        for len in [1usize, 128, 16_384, 16_385, 100_000, 1_000_003] {
            let d = data(len);
            let size = len as u64;
            let (root, ob) = outboard(&d[..], size).unwrap();
            for range in [0..1, 0..size, size - 1..size, size / 3..(size / 3 + 20_000).min(size)] {
                if range.is_empty() {
                    continue;
                }
                let mut slice = Vec::new();
                encode_range(&d[..], size, &root, &ob, range.clone(), &mut slice).unwrap();
                let got = decode_range(&slice, size, &root, range.clone()).unwrap();
                assert_eq!(got, &d[range.start as usize..range.end as usize]);

                let last = slice.len() - 1;
                slice[last] ^= 1;
                assert!(decode_range(&slice, size, &root, range).is_err());
            }
        }
    }

    #[test]
    fn groups_prove_possession() {
        let d = data(500_000);
        let size = d.len() as u64;
        let (root, ob) = outboard(&d[..], size).unwrap();
        let groups = [0, 7, 8, group_count(size) - 1];
        let mut slice = Vec::new();
        encode_groups(&d[..], size, &root, &ob, &groups, &mut slice).unwrap();
        verify_groups(&slice, size, &root, &groups).unwrap();
        assert!(verify_groups(&slice, size, &root, &[0, 7, 9]).is_err());
        assert!(verify_groups(&slice, size, &root, &[group_count(size)]).is_err());
    }
}
