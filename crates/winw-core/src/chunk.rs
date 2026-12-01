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
    slots: Vec<Option<Vec<u8>>>,
    filled: usize,
}

impl Reassembler {
    pub fn new(seg_count: u16) -> Self {
        Reassembler {
            slots: vec![None; seg_count as usize],
            filled: 0,
        }
    }

    pub fn seg_count(&self) -> u16 {
        self.slots.len() as u16
    }

    pub fn insert(&mut self, index: u16, payload: Vec<u8>) {
        let slot = match self.slots.get_mut(index as usize) {
            Some(slot) => slot,
            None => return,
        };
        if slot.is_none() {
            self.filled += 1;
        }
        *slot = Some(payload);
    }

    pub fn has(&self, index: u16) -> bool {
        matches!(self.slots.get(index as usize), Some(Some(_)))
    }

    pub fn complete(&self) -> Option<Vec<u8>> {
        if self.filled != self.slots.len() {
            return None;
        }
        let total: usize = self
            .slots
            .iter()
            .map(|slot| slot.as_ref().map_or(0, Vec::len))
            .sum();
        let mut out = Vec::with_capacity(total);
        for slot in &self.slots {
            out.extend_from_slice(slot.as_deref().unwrap_or(&[]));
        }
        Some(out)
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
        re.insert(2, vec![2; 10]);
        re.insert(2, vec![2; 10]);
        re.insert(0, vec![0; 10]);
        assert!(re.complete().is_none());
        re.insert(3, vec![3; 10]);
        re.insert(1, vec![1; 10]);
        let data = re.complete().expect("all slots filled");
        assert_eq!(data.len(), 40);
        assert_eq!(&data[..10], &[0u8; 10]);
        assert_eq!(&data[10..20], &[1u8; 10]);
    }

    #[test]
    fn out_of_range_index_is_ignored() {
        let mut re = Reassembler::new(2);
        re.insert(9, vec![0]);
        assert!(re.complete().is_none());
        assert!(!re.has(9));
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
