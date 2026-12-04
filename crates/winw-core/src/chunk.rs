pub use crate::packet::SEG_MAX;

pub const BLOCK_SEGS: usize = 256;
pub const MAX_SEGS: usize = 16384;

pub fn seg_count(total: usize) -> usize {
    if total == 0 {
        return 1;
    }
    total.div_ceil(SEG_MAX)
}

pub fn slice_seg(payload: &[u8], index: u16) -> &[u8] {
    let start = index as usize * SEG_MAX;
    if start >= payload.len() {
        return &[];
    }
    let end = (start + SEG_MAX).min(payload.len());
    &payload[start..end]
}

pub fn blocks(seg_count: u16) -> u16 {
    seg_count.div_ceil(BLOCK_SEGS as u16)
}

pub fn block_index(seg: u16) -> u16 {
    seg / BLOCK_SEGS as u16
}

pub fn block_start(block: u16) -> u16 {
    block * BLOCK_SEGS as u16
}

pub fn block_len(seg_count: u16, block: u16) -> u16 {
    let start = block_start(block) as usize;
    let total = seg_count as usize;
    if start >= total {
        0
    } else {
        (total - start).min(BLOCK_SEGS) as u16
    }
}

pub fn bitmap(has: impl Fn(u16) -> bool, start: u16, count: u16) -> Vec<u8> {
    let mut bytes = vec![0u8; count.div_ceil(8) as usize];
    for i in 0..count {
        if has(start + i) {
            bytes[i as usize / 8] |= 1 << (i % 8);
        }
    }
    bytes
}

pub fn missing_segments(bitmap: &[u8], start: u16, count: u16) -> Vec<u16> {
    let mut out = Vec::new();
    for i in 0..count {
        let byte = bitmap.get(i as usize / 8).copied().unwrap_or(0);
        if (byte >> (i % 8)) & 1 == 0 {
            out.push(start + i);
        }
    }
    out
}

#[derive(Debug, Default)]
pub struct Reassembler {
    buf: Vec<u8>,
    seen: Vec<bool>,
    filled: usize,
    last_len: usize,
}

impl Reassembler {
    pub fn new(seg_count: u16) -> Self {
        Reassembler {
            buf: Vec::with_capacity(seg_count as usize * SEG_MAX),
            seen: vec![false; seg_count as usize],
            filled: 0,
            last_len: 0,
        }
    }

    pub fn seg_count(&self) -> u16 {
        self.seen.len() as u16
    }

    pub fn insert(&mut self, index: u16, payload: &[u8]) {
        let seen = match self.seen.get_mut(index as usize) {
            Some(seen) => seen,
            None => return,
        };
        if payload.len() > SEG_MAX {
            return;
        }
        if !*seen {
            *seen = true;
            self.filled += 1;
        }
        let start = index as usize * SEG_MAX;
        let end = start + payload.len();
        if self.buf.len() < end {
            self.buf.resize(end, 0);
        }
        self.buf[start..end].copy_from_slice(payload);
        if index as usize + 1 == self.seen.len() {
            self.last_len = payload.len();
        }
    }

    pub fn has(&self, index: u16) -> bool {
        self.seen.get(index as usize).copied().unwrap_or(false)
    }

    pub fn complete(&mut self) -> Option<Vec<u8>> {
        if self.filled != self.seen.len() {
            return None;
        }
        let total = self.seen.len().saturating_sub(1) * SEG_MAX + self.last_len;
        self.buf.truncate(total);
        Some(std::mem::take(&mut self.buf))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seg_count_math() {
        assert_eq!(seg_count(0), 1);
        assert_eq!(seg_count(1), 1);
        assert_eq!(seg_count(SEG_MAX), 1);
        assert_eq!(seg_count(SEG_MAX + 1), 2);
    }

    #[test]
    fn slice_seg_boundaries() {
        let payload: Vec<u8> = (0..SEG_MAX + 5).map(|i| (i % 256) as u8).collect();
        assert_eq!(slice_seg(&payload, 0).len(), SEG_MAX);
        assert_eq!(slice_seg(&payload, 1).len(), 5);
        assert_eq!(slice_seg(&payload, 2).len(), 0);
        assert_eq!(slice_seg(&payload, 1)[0], 0);
    }

    #[test]
    fn reassembler_accepts_any_order_and_duplicates() {
        let mut re = Reassembler::new(4);
        re.insert(2, &[2; SEG_MAX]);
        re.insert(2, &[2; SEG_MAX]);
        re.insert(0, &[0; SEG_MAX]);
        assert!(re.complete().is_none());
        re.insert(3, &[3; 10]);
        re.insert(1, &[1; SEG_MAX]);
        let data = re.complete().expect("flat buffer complete");
        assert_eq!(data.len(), 3 * SEG_MAX + 10);
        assert_eq!(&data[..SEG_MAX], &[0u8; SEG_MAX]);
        assert_eq!(&data[SEG_MAX..2 * SEG_MAX], &[1u8; SEG_MAX]);
        assert_eq!(&data[2 * SEG_MAX..3 * SEG_MAX], &[2u8; SEG_MAX]);
        assert_eq!(&data[3 * SEG_MAX..], &[3u8; 10]);
    }

    #[test]
    fn out_of_range_index_is_ignored() {
        let mut re = Reassembler::new(2);
        re.insert(9, &[0]);
        assert!(re.complete().is_none());
        assert!(!re.has(9));
    }

    #[test]
    fn reassembler_reserves_flat_capacity_upfront() {
        let mut re = Reassembler::new(16);
        re.insert(15, &[9u8; 3]);
        assert_eq!(re.buf.capacity(), 16 * SEG_MAX);
        re.insert(0, &[1u8; SEG_MAX]);
        re.insert(7, &[2u8; SEG_MAX]);
        assert_eq!(re.buf.capacity(), 16 * SEG_MAX);
        re.insert(3, &[3u8; SEG_MAX]);
        assert_eq!(re.buf.capacity(), 16 * SEG_MAX);
    }

    #[test]
    fn block_math() {
        assert_eq!(blocks(1), 1);
        assert_eq!(blocks(BLOCK_SEGS as u16), 1);
        assert_eq!(blocks(BLOCK_SEGS as u16 + 1), 2);
        assert_eq!(block_start(2), 512);
        assert_eq!(block_len(300, 0), 256);
        assert_eq!(block_len(300, 1), 44);
        assert_eq!(block_len(300, 2), 0);
        assert_eq!(block_index(255), 0);
        assert_eq!(block_index(256), 1);
    }

    #[test]
    fn bitmap_roundtrip_with_gaps() {
        let present: Vec<u16> = vec![0, 1, 3, 7];
        let bm = bitmap(|i| present.contains(&i), 0, 10);
        let missing = missing_segments(&bm, 0, 10);
        assert_eq!(missing, vec![2, 4, 5, 6, 8, 9]);
    }
}
