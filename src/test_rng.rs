//! A small seeded generator for property tests: the same seed always gives
//! the same input, so a failure names the seed that repeats it.

pub(crate) struct Rng(pub(crate) u64);

impl Rng {
    /// A number below `below`, by SplitMix64.
    pub(crate) fn next(&mut self, below: usize) -> usize {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        ((z ^ (z >> 31)) % below as u64) as usize
    }

    pub(crate) fn pick<'a, T: ?Sized>(&mut self, from: &[&'a T]) -> &'a T {
        from[self.next(from.len())]
    }

    /// Up to `most` of `pieces` in a row: text that leans on whatever a
    /// format treats specially.
    pub(crate) fn text(&mut self, pieces: &[&str], most: usize) -> String {
        (0..self.next(most + 1))
            .map(|_| self.pick(pieces))
            .collect()
    }

    pub(crate) fn bytes(&mut self, most: usize) -> Vec<u8> {
        (0..self.next(most + 1))
            .map(|_| self.next(256) as u8)
            .collect()
    }

    /// `good` with a few bytes changed, dropped or repeated, or its end cut
    /// off: close enough to get past the first checks of a parser.
    pub(crate) fn damaged(&mut self, good: &[u8]) -> Vec<u8> {
        let mut out = good.to_vec();
        for _ in 0..1 + self.next(4) {
            if out.is_empty() {
                break;
            }
            let at = self.next(out.len());
            match self.next(5) {
                0 => out[at] = self.next(256) as u8,
                1 => out[at] ^= 1 << self.next(8),
                2 => drop(out.remove(at)),
                3 => out.insert(at, out[at]),
                _ => out.truncate(at),
            }
        }
        out
    }
}
