use std::time::Duration;

use winw_core::wid::Wid;
use winw_net::node::{Mode, Node};
use winw_net::table::PeerInfo;

pub fn resolve(node: &Node, target: &str, timeout: Duration) -> Option<PeerInfo> {
    if let Ok(wid) = Wid::decode(target) {
        if let Some(peer) = node.wait_peer(wid, timeout / 2) {
            return Some(peer);
        }
    }
    node.wait_alias(target, timeout / 2)
}

pub fn text_frame(text: &str) -> Vec<u8> {
    let mut frame = Vec::with_capacity(text.len() + 1);
    frame.push(b'T');
    frame.extend_from_slice(text.as_bytes());
    frame
}

pub fn file_frame(name: &str, content: &[u8]) -> Option<Vec<u8>> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > u8::MAX as usize {
        return None;
    }
    let mut frame = Vec::with_capacity(content.len() + bytes.len() + 2);
    frame.push(b'F');
    frame.push(bytes.len() as u8);
    frame.extend_from_slice(bytes);
    frame.extend_from_slice(content);
    Some(frame)
}

pub fn bench_frame(mibs: usize) -> Vec<u8> {
    let mut frame = vec![0u8; mibs * 1024 * 1024 + 1];
    frame[0] = b'B';
    let mut state = 0x2545_f491_4f6c_dd1d_u64;
    for byte in frame.iter_mut().skip(1) {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        *byte = (state >> 33) as u8;
    }
    frame
}

pub fn mode_name(mode: Mode) -> &'static str {
    match mode {
        Mode::Fast => "fast",
        Mode::Rely => "rely",
    }
}
