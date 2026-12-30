//! Stripe arithmetic for erasure-coded objects (protocol-shards.md section 3.1).

use std::ops::Range;

/// Pieces are multiples of this, which keeps the SIMD codec on its fast path.
pub const PIECE_ALIGN: u64 = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Layout {
    pub object_len: u64,
    pub stripe_size: u64,
    pub k: u64,
}

/// Where a part of an object range lies inside a data shard.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Extent {
    /// Offset in the object.
    pub object_offset: u64,
    /// Offset in the shard body.
    pub body_offset: u64,
    pub len: u64,
}

impl Layout {
    /// `None` unless the stripe size is a positive multiple of `64 * k` and the
    /// object is not empty.
    pub fn new(object_len: u64, stripe_size: u64, k: u64) -> Option<Self> {
        let ok = object_len > 0
            && k > 0
            && stripe_size > 0
            && stripe_size.is_multiple_of(PIECE_ALIGN * k);
        ok.then_some(Self { object_len, stripe_size, k })
    }

    pub fn stripes(&self) -> u64 {
        self.object_len.div_ceil(self.stripe_size)
    }

    pub fn piece_size(&self, stripe: u64) -> u64 {
        if stripe + 1 < self.stripes() {
            self.stripe_size / self.k
        } else {
            let rest = self.object_len - stripe * self.stripe_size;
            rest.div_ceil(self.k).next_multiple_of(PIECE_ALIGN)
        }
    }

    /// Range of one stripe in the object, without padding.
    pub fn stripe_range(&self, stripe: u64) -> Range<u64> {
        let start = stripe * self.stripe_size;
        start..(start + self.stripe_size).min(self.object_len)
    }

    /// Range of one stripe's piece in every shard body.
    pub fn piece_range(&self, stripe: u64) -> Range<u64> {
        let start = stripe * (self.stripe_size / self.k);
        start..start + self.piece_size(stripe)
    }

    pub fn body_len(&self) -> u64 {
        self.piece_range(self.stripes() - 1).end
    }

    /// Stripes touched by a non-empty object range.
    pub fn stripes_of(&self, range: &Range<u64>) -> Range<u64> {
        range.start / self.stripe_size..(range.end - 1) / self.stripe_size + 1
    }

    /// The parts of `range` that data shard `shard` holds, in ascending order.
    pub fn extents(&self, range: &Range<u64>, shard: u64) -> Vec<Extent> {
        self.stripes_of(range)
            .filter_map(|s| {
                let piece = self.piece_size(s);
                let piece_start = s * self.stripe_size + shard * piece;
                let from = range.start.max(piece_start);
                let to = range.end.min(piece_start + piece);
                (from < to).then(|| Extent {
                    object_offset: from,
                    body_offset: self.piece_range(s).start + (from - piece_start),
                    len: to - from,
                })
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes() {
        let l = Layout::new(32 << 20, 1 << 20, 4).unwrap();
        assert_eq!((l.stripes(), l.piece_size(0), l.body_len()), (32, 256 << 10, 8 << 20));
        // 1 MiB + 5 bytes: the last stripe shrinks to one 64-byte piece each.
        let l = Layout::new((1 << 20) + 5, 1 << 20, 4).unwrap();
        assert_eq!((l.stripes(), l.piece_size(1), l.body_len()), (2, 64, (256 << 10) + 64));
        assert!(Layout::new(10, 1000, 4).is_none());
        assert!(Layout::new(0, 1024, 4).is_none());
    }

    #[test]
    fn extents_cover_each_byte_once() {
        let l = Layout::new(2_000, 512, 4).unwrap();
        for start in (0..2_000).step_by(37) {
            for end in [start + 1, start + 100, start + 700, 2_000] {
                let range = start..end.min(2_000);
                let mut covered: Vec<u64> = (0..4)
                    .flat_map(|j| l.extents(&range, j))
                    .flat_map(|e| e.object_offset..e.object_offset + e.len)
                    .collect();
                covered.sort_unstable();
                assert_eq!(covered, range.collect::<Vec<_>>());
            }
        }
    }
}
