use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use winw_core::wid::Wid;

pub const PEER_TTL: Duration = Duration::from_secs(20);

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
