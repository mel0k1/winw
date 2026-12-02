use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use winw_core::packet::HANDSHAKE_NONCE_LEN;
use winw_core::wid::Wid;

pub const PEER_TTL: Duration = Duration::from_secs(20);
pub const HANDSHAKE_TTL: Duration = Duration::from_secs(60);

#[derive(Debug, Clone)]
pub struct PeerInfo {
    pub wid: Wid,
    pub alias: String,
    pub addr: SocketAddr,
    pub last_seen: Instant,
}

impl PeerInfo {
    pub fn age_secs(&self) -> u64 {
        self.last_seen.elapsed().as_secs()
    }
}

#[derive(Debug, Default)]
pub struct PeerTable {
    peers: HashMap<Wid, PeerInfo>,
}

impl PeerTable {
    pub fn note(&mut self, wid: Wid, alias: String, addr: SocketAddr) -> bool {
        let fresh = !self.peers.contains_key(&wid);
        self.peers.insert(
            wid,
            PeerInfo {
                wid,
                alias,
                addr,
                last_seen: Instant::now(),
            },
        );
        fresh
    }

    pub fn lookup(&self, wid: Wid) -> Option<PeerInfo> {
        self.peers.get(&wid).cloned()
    }

    pub fn knows(&self, wid: Wid) -> bool {
        self.peers.contains_key(&wid)
    }

    pub fn lookup_alias(&self, alias: &str) -> Option<PeerInfo> {
        self.peers
            .values()
            .find(|peer| peer.alias.eq_ignore_ascii_case(alias))
            .cloned()
    }

    pub fn remove(&mut self, wid: Wid) -> bool {
        self.peers.remove(&wid).is_some()
    }

    pub fn sweep(&mut self) -> Vec<Wid> {
        let expired: Vec<Wid> = self
            .peers
            .iter()
            .filter(|(_, peer)| peer.last_seen.elapsed() >= PEER_TTL)
            .map(|(wid, _)| *wid)
            .collect();
        for wid in &expired {
            self.peers.remove(wid);
        }
        expired
    }

    pub fn list(&self) -> Vec<PeerInfo> {
        let mut out: Vec<PeerInfo> = self.peers.values().cloned().collect();
        out.sort_by(|a, b| a.alias.cmp(&b.alias));
        out
    }
}

#[derive(Default)]
pub struct NonceCache {
    seen: HashMap<(Wid, [u8; HANDSHAKE_NONCE_LEN]), Instant>,
}

impl NonceCache {
    pub fn admit(&mut self, wid: Wid, nonce: &[u8; HANDSHAKE_NONCE_LEN]) -> bool {
        self.seen.retain(|_, at| at.elapsed() < HANDSHAKE_TTL);
        self.seen.insert((wid, *nonce), Instant::now()).is_none()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use winw_core::wid::WID_BYTES;

    #[test]
    fn nonce_cache_rejects_replays_and_expires() {
        let wid = Wid::from_bytes([1; WID_BYTES]);
        let nonce = [7u8; HANDSHAKE_NONCE_LEN];
        let mut cache = NonceCache::default();
        assert!(cache.admit(wid, &nonce));
        assert!(!cache.admit(wid, &nonce));
        let other = [8u8; HANDSHAKE_NONCE_LEN];
        assert!(cache.admit(wid, &other));
        for at in cache.seen.values_mut() {
            *at -= HANDSHAKE_TTL;
        }
        assert!(cache.admit(wid, &nonce));
    }
}
