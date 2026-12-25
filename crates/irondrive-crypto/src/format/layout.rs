//! Chunk layout (§5.3, §5.5). Needs no keys.
//!
//! Writers use the shortest layout: `max(1, ⌈p / 2^s⌉)` chunks for `p`
//! plaintext bytes, so a file whose size is a multiple of `2^s` ends with a
//! full last chunk. Readers also accept an empty last chunk after full ones.

use crate::error::Field;
use crate::format::TAG_LEN;
use crate::{Error, Result};

/// Plaintext bytes per chunk, `2^s`.
pub fn chunk_size(shift: u8) -> u64 {
    1u64 << shift
}

/// Stored bytes per full chunk, `2^s + 16`.
pub fn stored_chunk_size(shift: u8) -> u64 {
    chunk_size(shift) + TAG_LEN as u64
}

/// The layout of one blob: its header length and chunk shift.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Layout {
    /// `H`.
    pub header_len: u64,
    /// `s`.
    pub chunk_shift: u8,
}

impl Layout {
    /// A layout.
    pub fn new(header_len: u64, chunk_shift: u8) -> Self {
        Layout {
            header_len,
            chunk_shift,
        }
    }

    /// How many chunks a writer makes for `plaintext_len` bytes.
    pub fn chunk_count(&self, plaintext_len: u64) -> u64 {
        plaintext_len.div_ceil(chunk_size(self.chunk_shift)).max(1)
    }

    /// The blob length for `plaintext_len` bytes, or `None` on overflow.
    pub fn blob_len(&self, plaintext_len: u64) -> Option<u64> {
        let n = self.chunk_count(plaintext_len);
        let tags = n.checked_mul(TAG_LEN as u64)?;
        self.header_len
            .checked_add(plaintext_len)?
            .checked_add(tags)
    }

    /// Where chunk `index` starts in the blob, or `None` on overflow.
    pub fn chunk_offset(&self, index: u64) -> Option<u64> {
        index
            .checked_mul(stored_chunk_size(self.chunk_shift))?
            .checked_add(self.header_len)
    }

    /// The chunks that hold plaintext bytes `start .. end` (`end` exclusive):
    /// `(first, last)` with `last` inclusive. `None` for an empty range.
    pub fn chunks_for_range(&self, start: u64, end: u64) -> Option<(u64, u64)> {
        if start >= end {
            return None;
        }
        Some((start >> self.chunk_shift, (end - 1) >> self.chunk_shift))
    }

    /// Check a blob length (§5.5): with `r = L − H`, `n = ⌈r / (2^s+16)⌉`
    /// chunks, the last one `r − (n−1)(2^s+16)` bytes, between 16 and
    /// `2^s + 16`. Returns `n`.
    pub fn check_blob_len(&self, blob_len: u64) -> Result<u64> {
        let bad = Error::Mismatch(Field::Layout);
        let r = blob_len.checked_sub(self.header_len).ok_or(bad)?;
        let full = stored_chunk_size(self.chunk_shift);
        let n = r.div_ceil(full);
        if n == 0 {
            return Err(bad);
        }
        let last = r - (n - 1) * full;
        if last < TAG_LEN as u64 {
            return Err(bad);
        }
        Ok(n)
    }

    /// The stored length of chunk `index` in a blob of `blob_len` bytes that
    /// passed [`Layout::check_blob_len`], and whether it's the last chunk.
    pub fn stored_chunk_len(&self, blob_len: u64, index: u64) -> Result<(u64, bool)> {
        let n = self.check_blob_len(blob_len)?;
        if index >= n {
            return Err(Error::Malformed);
        }
        let full = stored_chunk_size(self.chunk_shift);
        if index + 1 < n {
            Ok((full, false))
        } else {
            Ok((blob_len - self.header_len - index * full, true))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writer_layout() {
        let l = Layout::new(200, 16);
        let cs = 1u64 << 16;
        for (p, n) in [
            (0, 1),
            (1, 1),
            (cs - 1, 1),
            (cs, 1),
            (cs + 1, 2),
            (2 * cs, 2),
            (2 * cs + 1, 3),
        ] {
            assert_eq!(l.chunk_count(p), n, "p = {p}");
            let len = l.blob_len(p).unwrap();
            assert_eq!(len, 200 + p + 16 * n);
            assert_eq!(l.check_blob_len(len).unwrap(), n);
        }
        assert_eq!(l.chunk_offset(0), Some(200));
        assert_eq!(l.chunk_offset(2), Some(200 + 2 * (cs + 16)));
        assert_eq!(l.blob_len(u64::MAX), None);
        assert_eq!(l.chunk_offset(u64::MAX), None);
    }

    #[test]
    fn server_layout_check() {
        let l = Layout::new(200, 16);
        let full = (1u64 << 16) + 16;
        let bad = Err(Error::Mismatch(Field::Layout));
        assert_eq!(l.check_blob_len(199), bad);
        assert_eq!(l.check_blob_len(200), bad);
        assert_eq!(l.check_blob_len(215), bad);
        assert_eq!(l.check_blob_len(216), Ok(1));
        assert_eq!(l.check_blob_len(200 + full), Ok(1));
        assert_eq!(l.check_blob_len(200 + full + 15), bad);
        assert_eq!(l.check_blob_len(200 + full + 16), Ok(2));
        assert_eq!(l.stored_chunk_len(200 + full + 20, 0), Ok((full, false)));
        assert_eq!(l.stored_chunk_len(200 + full + 20, 1), Ok((20, true)));
        assert_eq!(
            l.stored_chunk_len(200 + full + 20, 2),
            Err(Error::Malformed)
        );
    }

    #[test]
    fn ranges() {
        let l = Layout::new(200, 16);
        let cs = 1u64 << 16;
        assert_eq!(l.chunks_for_range(0, 1), Some((0, 0)));
        assert_eq!(l.chunks_for_range(cs - 1, cs + 1), Some((0, 1)));
        assert_eq!(l.chunks_for_range(cs, 2 * cs), Some((1, 1)));
        assert_eq!(l.chunks_for_range(5, 5), None);
    }
}
