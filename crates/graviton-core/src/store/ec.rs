//! Reed-Solomon coding of objects into shard bodies.

use graviton_proto::header::HEADER_LEN;
use reed_solomon_simd::{ReedSolomonDecoder, ReedSolomonEncoder};

use super::layout::Layout;
use crate::{Error, Result};

fn codec_error(e: reed_solomon_simd::Error) -> Error {
    Error::Integrity(format!("erasure coding failed: {e}"))
}

/// Encode an object into `n` shard files. The first [`HEADER_LEN`] bytes of each
/// are left zero for the header.
pub fn encode(object: &[u8], layout: &Layout, n: usize) -> Result<Vec<Vec<u8>>> {
    debug_assert_eq!(object.len() as u64, layout.object_len);
    let k = layout.k as usize;
    let file_len = HEADER_LEN + layout.body_len() as usize;
    let mut shards = vec![vec![0u8; file_len]; n];

    for stripe in 0..layout.stripes() {
        let piece = layout.piece_size(stripe) as usize;
        let at = HEADER_LEN + layout.piece_range(stripe).start as usize;
        let range = layout.stripe_range(stripe);
        let data = &object[range.start as usize..range.end as usize];
        for (shard, chunk) in shards.iter_mut().zip(data.chunks(piece)) {
            shard[at..at + chunk.len()].copy_from_slice(chunk);
        }
        if n > k {
            let mut encoder = ReedSolomonEncoder::new(k, n - k, piece).map_err(codec_error)?;
            for shard in &shards[..k] {
                encoder.add_original_shard(&shard[at..at + piece]).map_err(codec_error)?;
            }
            let result = encoder.encode().map_err(codec_error)?;
            for (shard, recovery) in shards[k..].iter_mut().zip(result.recovery_iter()) {
                shard[at..at + piece].copy_from_slice(recovery);
            }
        }
    }
    Ok(shards)
}

/// Rebuild the object bytes of whole stripes from any k shards.
///
/// `pieces` holds, per shard index, the body range covering exactly `stripes`.
pub fn decode_stripes(
    pieces: &[(usize, Vec<u8>)],
    layout: &Layout,
    n: usize,
    stripes: std::ops::Range<u64>,
) -> Result<Vec<u8>> {
    let k = layout.k as usize;
    let base = layout.piece_range(stripes.start).start;
    let start = layout.stripe_range(stripes.start).start;
    let end = layout.stripe_range(stripes.end - 1).end;
    let mut out = Vec::with_capacity((end - start) as usize);

    for stripe in stripes {
        let piece = layout.piece_size(stripe) as usize;
        let at = (layout.piece_range(stripe).start - base) as usize;
        let mut data: Vec<Option<&[u8]>> = vec![None; k];
        for (index, body) in pieces.iter().filter(|(i, _)| *i < k) {
            data[*index] = Some(&body[at..at + piece]);
        }

        let mut decoder;
        let restored;
        if data.iter().any(Option::is_none) {
            decoder = ReedSolomonDecoder::new(k, n - k, piece).map_err(codec_error)?;
            for (index, body) in pieces {
                let bytes = &body[at..at + piece];
                if *index < k {
                    decoder.add_original_shard(*index, bytes).map_err(codec_error)?;
                } else {
                    decoder.add_recovery_shard(*index - k, bytes).map_err(codec_error)?;
                }
            }
            restored = decoder.decode().map_err(codec_error)?;
            for (index, slot) in data.iter_mut().enumerate().filter(|(_, d)| d.is_none()) {
                *slot = restored.restored_original(index);
            }
            append(&mut out, &data, layout, stripe)?;
        } else {
            append(&mut out, &data, layout, stripe)?;
        }
    }
    Ok(out)
}

fn append(out: &mut Vec<u8>, data: &[Option<&[u8]>], layout: &Layout, stripe: u64) -> Result<()> {
    let range = layout.stripe_range(stripe);
    let mut rest = (range.end - range.start) as usize;
    for piece in data {
        let piece = piece.ok_or_else(|| Error::Integrity("too few shards to decode".into()))?;
        let take = rest.min(piece.len());
        out.extend_from_slice(&piece[..take]);
        rest -= take;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn object(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i * 7 + i / 251) as u8).collect()
    }

    #[test]
    fn any_k_shards_are_enough() {
        for len in [1usize, 63, 256, 4_096, 4_097, 10_000] {
            let data = object(len);
            let layout = Layout::new(len as u64, 1024, 4).unwrap();
            let shards = encode(&data, &layout, 8).unwrap();
            for mask in 0u32..256 {
                if mask.count_ones() != 4 {
                    continue;
                }
                let pieces: Vec<_> = (0..8usize)
                    .filter(|i| mask & (1 << i) != 0)
                    .map(|i| (i, shards[i][HEADER_LEN..].to_vec()))
                    .collect();
                let got = decode_stripes(&pieces, &layout, 8, 0..layout.stripes()).unwrap();
                assert_eq!(got, data, "len {len} mask {mask:08b}");
            }
        }
    }

    #[test]
    fn decodes_a_part() {
        let data = object(10_000);
        let layout = Layout::new(10_000, 1024, 4).unwrap();
        let shards = encode(&data, &layout, 8).unwrap();
        let (from, to) = (layout.piece_range(3).start, layout.piece_range(5).end);
        let pieces: Vec<_> = [1usize, 4, 6, 7]
            .iter()
            .map(|&i| {
                let body = &shards[i][HEADER_LEN..];
                (i, body[from as usize..to as usize].to_vec())
            })
            .collect();
        assert_eq!(decode_stripes(&pieces, &layout, 8, 3..6).unwrap(), &data[3 * 1024..6 * 1024]);
    }

    /// Pins the output of codec id 1. If this fails after a dependency update,
    /// the new version needs a new codec id (protocol-shards.md section 3.3).
    #[test]
    fn codec_1_is_pinned() {
        let data = object(3_000);
        let layout = Layout::new(3_000, 1024, 4).unwrap();
        let mut h = blake3::Hasher::new();
        for s in encode(&data, &layout, 8).unwrap() {
            h.update(&s);
        }
        assert_eq!(
            h.finalize().to_hex().as_str(),
            "e1d7b6b6141390414681056baf42cd1e37fb56e15c01eee2c1ca53dc70dd76ee"
        );
    }
}
