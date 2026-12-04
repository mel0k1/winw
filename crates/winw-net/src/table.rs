use std::cmp::Ordering;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use crate::Transport;
use winw_core::packet::HANDSHAKE_NONCE_LEN;
use winw_core::wid::Wid;

pub const PEER_TTL: Duration = Duration::from_secs(20);
pub const HANDSHAKE_TTL: Duration = Duration::from_secs(60);
pub const PATH_MAX: usize = 4;
pub const PATH_PENALTY: Duration = Duration::from_secs(15);
pub const RTT_TIE_PCT: u64 = 10;

#[derive(Debug, Clone)]
pub struct Path {
    pub addr: SocketAddr,
    pub via_gateway: bool,
    pub transport: Transport,
    pub last_seen: Instant,
    pub penalty_until: Option<Instant>,
    pub(crate) rtt_us: Option<u64>,
    pub(crate) samples: u32,
    pub(crate) lost: u32,
    pub(crate) probed: Instant,
}

#[derive(Debug, Clone)]
pub struct PathStat {
    pub addr: SocketAddr,
    pub via_gateway: bool,
    pub transport: Transport,
    pub rtt: Option<Duration>,
    pub samples: u32,
    pub lost: u32,
    pub age_secs: u64,
}

impl Path {
    fn penalized(&self) -> bool {
        self.penalty_until
            .is_some_and(|until| Instant::now() < until)
    }
}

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

#[derive(Debug)]
struct PeerEntry {
    wid: Wid,
    alias: String,
    paths: Vec<Path>,
}

#[derive(Debug, Default)]
pub struct PeerTable {
    peers: HashMap<Wid, PeerEntry>,
}

impl PeerTable {
    pub fn note(
        &mut self,
        wid: Wid,
        alias: String,
        addr: SocketAddr,
        via_gateway: bool,
        transport: Transport,
    ) -> bool {
        let fresh = !self.peers.contains_key(&wid);
        let entry = self.peers.entry(wid).or_insert_with(|| PeerEntry {
            wid,
            alias: alias.clone(),
            paths: Vec::new(),
        });
        entry.alias = alias;
        Self::upsert_path(entry, addr, via_gateway, transport);
        fresh
    }

    pub fn touch(&mut self, wid: Wid, addr: SocketAddr, via_gateway: bool, transport: Transport) {
        let Some(entry) = self.peers.get_mut(&wid) else {
            return;
        };
        Self::upsert_path(entry, addr, via_gateway, transport);
    }

    fn upsert_path(
        entry: &mut PeerEntry,
        addr: SocketAddr,
        via_gateway: bool,
        transport: Transport,
    ) {
        if let Some(path) = entry
            .paths
            .iter_mut()
            .find(|path| path.addr == addr && path.transport == transport)
        {
            path.last_seen = Instant::now();
            path.via_gateway = via_gateway;
            path.penalty_until = None;
            return;
        }
        if entry.paths.len() >= PATH_MAX {
            let oldest = entry
                .paths
                .iter()
                .enumerate()
                .min_by_key(|(_, path)| path.last_seen)
                .map(|(index, _)| index);
            if let Some(index) = oldest {
                entry.paths.remove(index);
            }
        }
        entry.paths.push(Path {
            addr,
            via_gateway,
            transport,
            last_seen: Instant::now(),
            penalty_until: None,
            rtt_us: None,
            samples: 0,
            lost: 0,
            probed: Instant::now(),
        });
    }

    pub fn note_rtt(
        &mut self,
        wid: Wid,
        addr: SocketAddr,
        transport: Transport,
        rtt_us: u64,
    ) -> bool {
        let Some(entry) = self.peers.get_mut(&wid) else {
            return false;
        };
        let Some(path) = entry
            .paths
            .iter_mut()
            .find(|path| path.addr == addr && path.transport == transport)
        else {
            return false;
        };
        path.rtt_us = Some(match path.rtt_us {
            Some(prev) => prev * 7 / 8 + rtt_us / 8,
            None => rtt_us,
        });
        path.samples += 1;
        path.last_seen = Instant::now();
        path.probed = Instant::now();
        path.penalty_until = None;
        true
    }

    pub fn note_loss(&mut self, wid: Wid, addr: SocketAddr, transport: Transport) -> bool {
        let Some(entry) = self.peers.get_mut(&wid) else {
            return false;
        };
        let Some(path) = entry
            .paths
            .iter_mut()
            .find(|path| path.addr == addr && path.transport == transport)
        else {
            return false;
        };
        path.lost += 1;
        path.probed = Instant::now();
        true
    }

    pub fn stale_paths(&self, max_age: Duration, limit: usize) -> Vec<(Wid, SocketAddr, Transport)> {
        let mut out: Vec<(Instant, Wid, SocketAddr, Transport)> = Vec::new();
        for (wid, entry) in &self.peers {
            for path in &entry.paths {
                if path.probed.elapsed() >= max_age {
                    out.push((path.probed, *wid, path.addr, path.transport));
                }
            }
        }
        out.sort_by_key(|(probed, _, _, _)| *probed);
        out.into_iter()
            .take(limit)
            .map(|(_, wid, addr, transport)| (wid, addr, transport))
            .collect()
    }

    pub fn paths_report(&self, wid: Wid) -> Vec<PathStat> {
        let Some(entry) = self.peers.get(&wid) else {
            return Vec::new();
        };
        entry
            .paths
            .iter()
            .map(|path| PathStat {
                addr: path.addr,
                via_gateway: path.via_gateway,
                transport: path.transport,
                rtt: path.rtt_us.map(Duration::from_micros),
                samples: path.samples,
                lost: path.lost,
                age_secs: path.last_seen.elapsed().as_secs(),
            })
            .collect()
    }

    fn group_rank(path: &Path) -> u8 {
        if path.penalized() {
            2
        } else if path.via_gateway {
            1
        } else {
            0
        }
    }

    fn transport_rank(transport: Transport) -> u8 {
        if transport == Transport::Udp { 0 } else { 1 }
    }

    fn rtt_tied(a: u64, b: u64) -> bool {
        let (lo, hi) = (a.min(b), a.max(b));
        (hi - lo) * 100 <= lo * RTT_TIE_PCT
    }

    fn cmp_paths(a: &Path, b: &Path) -> Ordering {
        Self::group_rank(a)
            .cmp(&Self::group_rank(b))
            .then_with(|| match (a.rtt_us, b.rtt_us) {
                (Some(x), Some(y)) => {
                    if Self::rtt_tied(x, y) {
                        a.lost
                            .cmp(&b.lost)
                            .then_with(|| {
                                Self::transport_rank(a.transport)
                                    .cmp(&Self::transport_rank(b.transport))
                            })
                    } else {
                        x.cmp(&y).then_with(|| a.lost.cmp(&b.lost))
                    }
                }
                (Some(_), None) => Ordering::Less,
                (None, Some(_)) => Ordering::Greater,
                (None, None) => {
                    Self::transport_rank(a.transport).cmp(&Self::transport_rank(b.transport))
                }
            })
    }

    fn order(paths: &mut [&Path]) {
        paths.sort_by(|a, b| {
            Self::cmp_paths(a, b).then_with(|| b.last_seen.cmp(&a.last_seen))
        });
    }

    fn best(entry: &PeerEntry) -> Option<&Path> {
        let mut paths: Vec<&Path> = entry.paths.iter().collect();
        Self::order(&mut paths);
        paths.first().copied()
    }

    pub fn lookup(&self, wid: Wid) -> Option<PeerInfo> {
        let entry = self.peers.get(&wid)?;
        let path = Self::best(entry)?;
        Some(PeerInfo {
            wid: entry.wid,
            alias: entry.alias.clone(),
            addr: path.addr,
            last_seen: path.last_seen,
        })
    }

    pub fn knows(&self, wid: Wid) -> bool {
        self.peers.contains_key(&wid)
    }

    pub fn route(&self, wid: Wid) -> Vec<(SocketAddr, Transport)> {
        let Some(entry) = self.peers.get(&wid) else {
            return Vec::new();
        };
        let mut paths: Vec<&Path> = entry.paths.iter().collect();
        Self::order(&mut paths);
        paths
            .into_iter()
            .map(|path| (path.addr, path.transport))
            .collect()
    }

    pub fn penalize(&mut self, wid: Wid, addr: SocketAddr, transport: Transport) -> bool {
        let Some(entry) = self.peers.get_mut(&wid) else {
            return false;
        };
        match entry
            .paths
            .iter_mut()
            .find(|path| path.addr == addr && path.transport == transport)
        {
            Some(path) => {
                path.penalty_until = Some(Instant::now() + PATH_PENALTY);
                true
            }
            None => false,
        }
    }

    pub fn lookup_alias(&self, alias: &str) -> Option<PeerInfo> {
        self.peers
            .values()
            .find(|peer| peer.alias.eq_ignore_ascii_case(alias))
            .and_then(|entry| {
                let path = Self::best(entry)?;
                Some(PeerInfo {
                    wid: entry.wid,
                    alias: entry.alias.clone(),
                    addr: path.addr,
                    last_seen: path.last_seen,
                })
            })
    }

    pub fn remove(&mut self, wid: Wid) -> bool {
        self.peers.remove(&wid).is_some()
    }

    pub fn sweep(&mut self) -> Vec<Wid> {
        let mut dropped: Vec<Wid> = Vec::new();
        let gone: Vec<Wid> = self
            .peers
            .iter()
            .filter(|(_, entry)| {
                entry
                    .paths
                    .iter()
                    .all(|path| path.last_seen.elapsed() >= PEER_TTL)
            })
            .map(|(wid, _)| *wid)
            .collect();
        for wid in &gone {
            self.peers.remove(wid);
        }
        dropped.extend(gone);
        for entry in self.peers.values_mut() {
            entry
                .paths
                .retain(|path| path.last_seen.elapsed() < PEER_TTL);
        }
        dropped
    }

    pub fn list(&self) -> Vec<PeerInfo> {
        let mut out: Vec<PeerInfo> = self
            .peers
            .values()
            .filter_map(|entry| {
                let path = Self::best(entry)?;
                Some(PeerInfo {
                    wid: entry.wid,
                    alias: entry.alias.clone(),
                    addr: path.addr,
                    last_seen: path.last_seen,
                })
            })
            .collect();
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

    fn addr(port: u16) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], port))
    }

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

    #[test]
    fn direct_path_beats_gateway_and_recency_breaks_ties() {
        let wid = Wid::from_bytes([2; WID_BYTES]);
        let mut table = PeerTable::default();
        table.note(wid, "peer".into(), addr(7001), true, Transport::Udp);
        assert_eq!(table.lookup(wid).unwrap().addr, addr(7001));
        table.note(wid, "peer".into(), addr(7002), true, Transport::Udp);
        assert_eq!(table.lookup(wid).unwrap().addr, addr(7002));
        table.note(wid, "peer".into(), addr(7003), false, Transport::Udp);
        assert_eq!(table.lookup(wid).unwrap().addr, addr(7003));
        let route = table.route(wid);
        assert_eq!(route[0], (addr(7003), Transport::Udp));
        assert!(route.contains(&(addr(7001), Transport::Udp)));
        assert!(route.contains(&(addr(7002), Transport::Udp)));
    }

    #[test]
    fn penalty_demotes_path_until_it_expires() {
        let wid = Wid::from_bytes([3; WID_BYTES]);
        let mut table = PeerTable::default();
        table.note(wid, "peer".into(), addr(7001), true, Transport::Udp);
        table.note(wid, "peer".into(), addr(7002), true, Transport::Udp);
        assert_eq!(table.lookup(wid).unwrap().addr, addr(7002));
        table.penalize(wid, addr(7002), Transport::Udp);
        assert_eq!(table.lookup(wid).unwrap().addr, addr(7001));
        assert_eq!(table.route(wid)[0], (addr(7001), Transport::Udp));
        assert_eq!(table.route(wid).last(), Some(&(addr(7002), Transport::Udp)));
        for path in table.peers.get_mut(&wid).unwrap().paths.iter_mut() {
            if path.addr == addr(7002) {
                path.penalty_until = Some(Instant::now() - Duration::from_millis(1));
            }
        }
        assert_eq!(table.lookup(wid).unwrap().addr, addr(7002));
    }

    #[test]
    fn path_cap_drops_oldest() {
        let wid = Wid::from_bytes([4; WID_BYTES]);
        let mut table = PeerTable::default();
        for port in 7001..7006u16 {
            table.note(wid, "peer".into(), addr(port), true, Transport::Udp);
        }
        let paths = &table.peers.get(&wid).unwrap().paths;
        assert_eq!(paths.len(), PATH_MAX);
        assert!(!paths.iter().any(|path| path.addr == addr(7001)));
        assert!(paths.iter().any(|path| path.addr == addr(7005)));
    }

    #[test]
    fn udp_path_wins_rtt_ties_against_tcp() {
        let wid = Wid::from_bytes([6; WID_BYTES]);
        let mut table = PeerTable::default();
        table.note(wid, "peer".into(), addr(7101), false, Transport::Tcp);
        table.note(wid, "peer".into(), addr(7102), false, Transport::Udp);
        table.note_rtt(wid, addr(7101), Transport::Tcp, 10_000);
        table.note_rtt(wid, addr(7102), Transport::Udp, 10_000);
        assert_eq!(table.lookup(wid).unwrap().addr, addr(7102));
        assert_eq!(table.route(wid)[0], (addr(7102), Transport::Udp));
        assert_eq!(table.route(wid)[1], (addr(7101), Transport::Tcp));
    }

    #[test]
    fn udp_path_keeps_priority_within_rtt_tie_band() {
        let wid = Wid::from_bytes([7; WID_BYTES]);
        let mut table = PeerTable::default();
        table.note(wid, "peer".into(), addr(7101), false, Transport::Tcp);
        table.note(wid, "peer".into(), addr(7102), false, Transport::Udp);
        table.note_rtt(wid, addr(7101), Transport::Tcp, 9_500);
        table.note_rtt(wid, addr(7102), Transport::Udp, 10_000);
        assert_eq!(table.lookup(wid).unwrap().addr, addr(7102));
        table.note_rtt(wid, addr(7101), Transport::Tcp, 4_000);
        table.note_rtt(wid, addr(7102), Transport::Udp, 10_000);
        assert_eq!(table.lookup(wid).unwrap().addr, addr(7101));
    }

    #[test]
    fn clean_tcp_path_beats_lossy_udp_tie() {
        let wid = Wid::from_bytes([8; WID_BYTES]);
        let mut table = PeerTable::default();
        table.note(wid, "peer".into(), addr(7101), false, Transport::Tcp);
        table.note(wid, "peer".into(), addr(7102), false, Transport::Udp);
        table.note_rtt(wid, addr(7101), Transport::Tcp, 10_000);
        table.note_rtt(wid, addr(7102), Transport::Udp, 10_000);
        table.note_loss(wid, addr(7102), Transport::Udp);
        table.note_loss(wid, addr(7102), Transport::Udp);
        assert_eq!(table.lookup(wid).unwrap().addr, addr(7101));
    }

    #[test]
    fn unmeasured_udp_path_leads_unmeasured_tcp() {
        let wid = Wid::from_bytes([9; WID_BYTES]);
        let mut table = PeerTable::default();
        table.note(wid, "peer".into(), addr(7101), false, Transport::Udp);
        table.note(wid, "peer".into(), addr(7102), false, Transport::Tcp);
        assert_eq!(table.route(wid)[0], (addr(7101), Transport::Udp));
        assert_eq!(table.route(wid)[1], (addr(7102), Transport::Tcp));
    }

    #[test]
    fn same_addr_holds_one_path_per_transport() {
        let wid = Wid::from_bytes([10; WID_BYTES]);
        let mut table = PeerTable::default();
        table.note(wid, "peer".into(), addr(7200), false, Transport::Udp);
        table.note(wid, "peer".into(), addr(7200), false, Transport::Tcp);
        table.note(wid, "peer".into(), addr(7200), false, Transport::Udp);
        let paths = &table.peers.get(&wid).unwrap().paths;
        assert_eq!(paths.len(), 2);
        table.note_rtt(wid, addr(7200), Transport::Tcp, 8_000);
        let report = table.paths_report(wid);
        assert_eq!(report.len(), 2);
        assert!(report.iter().any(|stat| stat.transport == Transport::Udp && stat.rtt.is_none()));
        assert!(report.iter().any(|stat| stat.transport == Transport::Tcp && stat.rtt.is_some()));
    }

    #[test]
    fn sweep_keeps_entry_while_one_path_is_fresh() {
        let wid = Wid::from_bytes([5; WID_BYTES]);
        let mut table = PeerTable::default();
        table.note(wid, "peer".into(), addr(7001), true, Transport::Udp);
        table.note(wid, "peer".into(), addr(7002), true, Transport::Udp);
        for path in table.peers.get_mut(&wid).unwrap().paths.iter_mut() {
            path.last_seen -= PEER_TTL;
        }
        table.note(wid, "peer".into(), addr(7002), true, Transport::Udp);
        let dropped = table.sweep();
        assert!(dropped.is_empty(), "fresh path must keep the entry alive");
        assert_eq!(table.lookup(wid).unwrap().addr, addr(7002));
        for path in table.peers.get_mut(&wid).unwrap().paths.iter_mut() {
            path.last_seen -= PEER_TTL;
        }
        assert_eq!(table.sweep(), vec![wid]);
    }
}
