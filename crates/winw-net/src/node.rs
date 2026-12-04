use std::borrow::Cow;
use std::collections::HashMap;
use std::fmt;
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ed25519_dalek::{SigningKey, VerifyingKey};

use crate::crypto::{self, KEY_LEN};
use crate::link::{Link, UdpLink};
use crate::table::{NonceCache, PathStat, PeerInfo, PeerTable};
use winw_core::chunk::{self, Reassembler};
use winw_core::packet::{
    Body, Kind, Packet, PacketPeek, ALIAS_MAX, HANDSHAKE_AUTH_LEN, HANDSHAKE_NONCE_LEN,
    MAX_DATAGRAM,
};
use winw_core::wid::Wid;

pub const HELLO_PERIOD: Duration = Duration::from_secs(3);
pub const MAX_RELAY_HOPS: u8 = 8;
pub const PARTIAL_BUDGET: usize = 32 * 1024 * 1024;
pub const PONG_LOSS_TIMEOUT: Duration = Duration::from_secs(2);
pub const PROBE_BUDGET: usize = 8;

type SeenCache = HashMap<(Wid, [u8; HANDSHAKE_NONCE_LEN]), Instant>;

thread_local! {
    static PACKET_SCRATCH: std::cell::RefCell<Vec<u8>> =
        std::cell::RefCell::new(Vec::with_capacity(MAX_DATAGRAM + 64));
    static SEAL_SCRATCH: std::cell::RefCell<Vec<u8>> =
        std::cell::RefCell::new(Vec::with_capacity(MAX_DATAGRAM + 64));
}
fn bbr_disabled() -> bool {
    static DISABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *DISABLED.get_or_init(|| std::env::var("WINW_NO_BBR").is_ok())
}

pub const SWEEP_PERIOD: Duration = Duration::from_secs(2);
pub const PARTIAL_TTL: Duration = Duration::from_secs(30);
pub const RTO_INITIAL: Duration = Duration::from_millis(150);
pub const RTO_MAX: Duration = Duration::from_secs(3);
pub const RTO_FLOOR: Duration = Duration::from_millis(30);
pub const BLOCK_DEADLINE: Duration = Duration::from_secs(30);
pub const RELY_WINDOW_MIN: usize = 8;
pub const RELY_WINDOW_MAX: usize = 64;
pub const ACK_COALESCE: Duration = Duration::from_millis(10);
pub const PACING_BURST: usize = 128;
pub const PACING_MIN_BPS: f64 = (PACING_BURST * 1024 * 1000) as f64;
pub const BDP_GAIN: f64 = 2.0;
pub const BW_WINDOW: Duration = Duration::from_secs(10);
pub const RTPROP_WINDOW: Duration = Duration::from_secs(10);
pub const MIN_SAMPLE_INTERVAL: Duration = Duration::from_millis(20);
pub const PACING_MAX_BPS: f64 = PACING_MIN_BPS * 2.0;
pub const RELY_BDP_MAX: usize = 256;
pub const MESSAGE_COMPRESS_MIN: usize = 64;
pub const PATH_PROBE: Duration = Duration::from_millis(1500);
pub const STARTUP_PACING_GAIN: f64 = 2.0;
pub const DRAIN_PACING_GAIN: f64 = 0.5;
pub const PROBE_BW_CYCLE: [f64; 8] = [1.25, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0];
pub const STARTUP_EXIT_GROWTH: f64 = 1.25;
pub const PROBE_RTT_CWND: usize = RELY_WINDOW_MIN;
pub const PROBE_RTT_DURATION: Duration = Duration::from_millis(200);
pub const CERT_RENEW_BEFORE_SECS: u64 = 300;

pub type CertReload = Arc<dyn Fn() -> Option<Certificate> + Send + Sync>;

fn compress_message(data: &[u8]) -> (Cow<'_, [u8]>, bool) {
    if data.len() < MESSAGE_COMPRESS_MIN {
        return (Cow::Borrowed(data), false);
    }
    let packed = lz4_flex::compress_prepend_size(data);
    if packed.len() < data.len() {
        (Cow::Owned(packed), true)
    } else {
        (Cow::Borrowed(data), false)
    }
}

fn decompress_message(data: &[u8]) -> Option<Vec<u8>> {
    if data.len() < 4 {
        return None;
    }
    let size = u32::from_le_bytes([data[0], data[1], data[2], data[3]]) as usize;
    if size > chunk::MAX_SEGS * chunk::SEG_MAX {
        return None;
    }
    lz4_flex::decompress_size_prepended(data).ok()
}

struct Wire<'a> {
    peer: &'a PeerInfo,
    msg_id: u32,
    seg_count: u16,
    data: &'a [u8],
    compressed: bool,
    transport: Transport,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Fast,
    Rely,
}

#[derive(Debug)]
pub enum Event {
    Message { src: Wid, data: Vec<u8> },
    PeerUp { wid: Wid, alias: String },
    PeerDown { wid: Wid },
}

#[derive(Debug)]
pub enum NetError {
    Timeout,
    TooBig,
    Io(String),
}

impl fmt::Display for NetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NetError::Timeout => f.write_str("peer did not confirm delivery in time"),
            NetError::TooBig => f.write_str("message exceeds the 16 MiB limit"),
            NetError::Io(text) => write!(f, "socket error: {text}"),
        }
    }
}

impl std::error::Error for NetError {}

struct Partial {
    reassembler: Reassembler,
    seg_count: u16,
    last: Instant,
    ack_times: HashMap<u16, Instant>,
    compressed: bool,
    reserved: usize,
}

type AckRegistry = HashMap<(Wid, u32, u16), Sender<(u16, Vec<u8>)>>;
type PingRegistry = HashMap<u32, (Sender<Instant>, Wid, SocketAddr, Transport, Instant)>;

struct Shared {
    wid: Wid,
    alias: String,
    data_links: Vec<(bool, Transport, Arc<dyn Link>)>,
    hello_seen: Arc<Mutex<SeenCache>>,
    table: Arc<Mutex<PeerTable>>,
    handshakes: Arc<Mutex<NonceCache>>,
    partial: Arc<Mutex<HashMap<(Wid, u32), Partial>>>,
    partial_budget: AtomicUsize,
    delivered: Arc<Mutex<HashMap<(Wid, u32), Instant>>>,
    acks: Arc<Mutex<AckRegistry>>,
    pings: Arc<Mutex<PingRegistry>>,
    flows: Arc<Mutex<HashMap<Wid, Flow>>>,
    sessions: Arc<Mutex<HashMap<Wid, [u8; KEY_LEN]>>>,
    key: Option<[u8; KEY_LEN]>,
    ca: Option<VerifyingKey>,
    identity: Option<SigningKey>,
    cert: Mutex<Option<Certificate>>,
    cert_reload: Option<CertReload>,
    cert_floor: Arc<Mutex<HashMap<Wid, u64>>>,
    eph_sec: [u8; KEY_LEN],
    eph_pub: [u8; KEY_LEN],
    gateways: Vec<SocketAddr>,
    transports: Mutex<HashMap<SocketAddr, Transport>>,
    multicast_addrs: Vec<SocketAddr>,
    relay: bool,
    relay_token: Option<[u8; crate::crypto::RELAY_TOKEN_LEN]>,
    events: Sender<Event>,
    running: Arc<AtomicBool>,
    seq: AtomicU32,
    tx_bytes: AtomicU64,
    rx_bytes: AtomicU64,
}

#[derive(Debug, Clone, Copy)]
pub struct Certificate {
    pub sig: [u8; 64],
    pub from: u64,
    pub until: u64,
}

pub use crate::Transport;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BootPeer {
    pub addr: SocketAddr,
    pub transport: Option<Transport>,
}

impl BootPeer {
    pub fn plain(addr: SocketAddr) -> Self {
        BootPeer {
            addr,
            transport: None,
        }
    }

    pub fn over(addr: SocketAddr, transport: Transport) -> Self {
        BootPeer {
            addr,
            transport: Some(transport),
        }
    }
}

pub struct NodeBuilder {
    pub wid: Wid,
    pub alias: String,
    pub port: u16,
    pub peer: Vec<BootPeer>,
    pub discovery: bool,
    pub hello_period: Duration,
    pub link: Option<Arc<dyn Link>>,
    pub key: Option<[u8; KEY_LEN]>,
    pub ca: Option<VerifyingKey>,
    pub identity: Option<SigningKey>,
    pub cert: Option<Certificate>,
    pub cert_reload: Option<CertReload>,
    pub bind: Vec<IpAddr>,
    pub relay: bool,
    pub relay_token: Option<[u8; crate::crypto::RELAY_TOKEN_LEN]>,
    pub transport: Transport,
}

pub struct Node {
    shared: Arc<Shared>,
    events: Receiver<Event>,
    tcp_handles: Vec<crate::tcp_net::TcpLink>,
}

impl Node {
    pub fn start(builder: NodeBuilder) -> Result<Node, std::io::Error> {
        let explicit = !builder.bind.is_empty();
        let requested: Vec<IpAddr> = if explicit {
            builder.bind.clone()
        } else {
            vec![
                IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            ]
        };
        let mut data_links: Vec<(bool, Transport, Arc<dyn Link>)> = Vec::new();
        let mut discovery_links: Vec<Arc<dyn Link>> = Vec::new();
        let mut tcp_handles: Vec<crate::tcp_net::TcpLink> = Vec::new();
        let transports_bound: &[Transport] = match builder.transport {
            Transport::Udp => &[Transport::Udp],
            Transport::Tcp => &[Transport::Tcp],
            Transport::Both => &[Transport::Udp, Transport::Tcp],
        };
        if let Some(link) = &builder.link {
            let is_v4 = link.local_addr().map(|addr| addr.is_ipv4()).unwrap_or(true);
            let tag = if matches!(builder.transport, Transport::Tcp) {
                Transport::Tcp
            } else {
                Transport::Udp
            };
            data_links.push((is_v4, tag, link.clone()));
        } else {
            for host in &requested {
                let mut family_port = builder.port;
                for tag in transports_bound {
                    let link = match tag {
                        Transport::Udp => UdpLink::bind_data(*host, builder.port).map(|link| {
                            if builder.port == 0 {
                                if let Ok(local) = link.local_addr() {
                                    family_port = local.port();
                                }
                            }
                            Arc::new(link) as Arc<dyn Link>
                        }),
                        Transport::Tcp | Transport::Both => {
                            crate::tcp_net::TcpLink::bind(*host, family_port).map(|link| {
                                tcp_handles.push(link.clone());
                                Arc::new(link) as Arc<dyn Link>
                            })
                        }
                    };
                    match link {
                        Ok(link) => data_links.push((host.is_ipv4(), *tag, link)),
                        Err(error) if explicit && transports_bound.len() == 1 => return Err(error),
                        Err(_) => {}
                    }
                }
            }
            if data_links.is_empty() {
                return Err(std::io::Error::other(
                    "no usable bind address of the requested families",
                ));
            }
        }
        let mut multicast_addrs: Vec<SocketAddr> = Vec::new();
        let mut discovery_families: Vec<bool> = Vec::new();
        if transports_bound.contains(&Transport::Udp) {
            for (is_v4, _, _) in &data_links {
                let target = crate::link::multicast_addr(!*is_v4);
                if !multicast_addrs.contains(&target) {
                    multicast_addrs.push(target);
                    discovery_families.push(*is_v4);
                }
            }
        }
        if builder.discovery && transports_bound.contains(&Transport::Udp) {
            for is_v4 in &discovery_families {
                if let Ok(link) = UdpLink::bind_discovery(!is_v4) {
                    discovery_links.push(Arc::new(link));
                }
            }
        }

        let (events_tx, events_rx) = channel::<Event>();
        let boot = Wid::random().as_bytes();
        let (eph_sec, eph_pub) = crypto::eph_keypair();
        if builder.ca.is_some() && (builder.identity.is_none() || builder.cert.is_none()) {
            return Err(std::io::Error::other(
                "PKI mode needs identity key and certificate, run `winw cert` first",
            ));
        }
        let shared = Arc::new(Shared {
            wid: builder.wid,
            alias: builder.alias.chars().take(ALIAS_MAX).collect(),
            data_links,
            hello_seen: Arc::new(Mutex::new(HashMap::new())),
            table: Arc::new(Mutex::new(PeerTable::default())),
            handshakes: Arc::new(Mutex::new(NonceCache::default())),
            partial: Arc::new(Mutex::new(HashMap::new())),
            partial_budget: AtomicUsize::new(0),
            delivered: Arc::new(Mutex::new(HashMap::new())),
            acks: Arc::new(Mutex::new(HashMap::new())),
            pings: Arc::new(Mutex::new(HashMap::new())),
            flows: Arc::new(Mutex::new(HashMap::new())),
            sessions: Arc::new(Mutex::new(HashMap::new())),
            key: builder.key,
            ca: builder.ca,
            identity: builder.identity,
            cert: Mutex::new(builder.cert),
            cert_reload: builder.cert_reload,
            cert_floor: Arc::new(Mutex::new(HashMap::new())),
            eph_sec,
            eph_pub,
            gateways: builder.peer.iter().map(|peer| peer.addr).collect(),
            transports: Mutex::new(HashMap::new()),
            multicast_addrs,
            relay: builder.relay,
            relay_token: builder.relay_token,
            events: events_tx,
            running: Arc::new(AtomicBool::new(true)),
            seq: AtomicU32::new(u32::from_be_bytes([boot[0], boot[1], boot[2], boot[3]])),
            tx_bytes: AtomicU64::new(0),
            rx_bytes: AtomicU64::new(0),
        });
        for discovery in discovery_links {
            let s = shared.clone();
            std::thread::Builder::new()
                .name("winw-discovery".into())
                .spawn(move || reader_loop(s, discovery, Transport::Udp))?;
        }
        for (_, tag, data) in &shared.data_links {
            let s = shared.clone();
            let tag = *tag;
            let data = data.clone();
            std::thread::Builder::new()
                .name("winw-reader".into())
                .spawn(move || reader_loop(s, data, tag))?;
        }
        {
            let s = shared.clone();
            let peers = builder.peer.clone();
            let period = builder.hello_period;
            std::thread::Builder::new()
                .name("winw-hello".into())
                .spawn(move || hello_loop(s, peers, period))?;
        }
        {
            let s = shared.clone();
            std::thread::Builder::new()
                .name("winw-sweeper".into())
                .spawn(move || sweeper_loop(s))?;
        }
        for multicast in shared.multicast_addrs.clone() {
            shared.send_hello(multicast);
        }
        for peer in &shared.gateways {
            shared.send_hello(*peer);
        }
        Ok(Node {
            shared,
            events: events_rx,
            tcp_handles,
        })
    }

    pub fn wid(&self) -> Wid {
        self.shared.wid
    }

    pub fn alias(&self) -> &str {
        &self.shared.alias
    }

    pub fn events(&self) -> &Receiver<Event> {
        &self.events
    }

    pub fn data_addr(&self) -> Option<SocketAddr> {
        self.data_addrs().into_iter().next()
    }

    pub fn data_addrs(&self) -> Vec<SocketAddr> {
        self.shared
            .data_links
            .iter()
            .filter_map(|(_, _, link)| link.local_addr().ok())
            .collect()
    }

    pub fn peer_paths(&self, wid: Wid) -> Vec<PathStat> {
        self.shared.table.lock().unwrap().paths_report(wid)
    }

    pub fn peers(&self) -> Vec<PeerInfo> {
        self.shared.table.lock().unwrap().list()
    }

    pub fn peer(&self, wid: Wid) -> Option<PeerInfo> {
        self.shared.table.lock().unwrap().lookup(wid)
    }

    pub fn stats(&self) -> (u64, u64) {
        (
            self.shared.tx_bytes.load(Ordering::Relaxed),
            self.shared.rx_bytes.load(Ordering::Relaxed),
        )
    }

    pub fn flow(&self, wid: Wid) -> Option<FlowInfo> {
        self.shared.flows.lock().unwrap().get(&wid).map(Flow::info)
    }

    pub fn wait_peer(&self, wid: Wid, timeout: Duration) -> Option<PeerInfo> {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if let Some(peer) = self.shared.table.lock().unwrap().lookup(wid) {
                return Some(peer);
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        None
    }

    pub fn wait_alias(&self, alias: &str, timeout: Duration) -> Option<PeerInfo> {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if let Some(peer) = self.shared.table.lock().unwrap().lookup_alias(alias) {
                return Some(peer);
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        None
    }

    pub fn reload_certificate(&self) -> bool {
        let swapped = self.shared.reload_certificate();
        if swapped {
            let targets: Vec<SocketAddr> = self
                .shared
                .table
                .lock()
                .unwrap()
                .list()
                .iter()
                .map(|peer| peer.addr)
                .collect();
            for addr in targets {
                self.shared.send_hello(addr);
            }
        }
        swapped
    }

    pub fn certificate_window(&self) -> Option<(u64, u64)> {
        self.shared
            .cert
            .lock()
            .unwrap()
            .map(|certificate| (certificate.from, certificate.until))
    }

    pub fn ping(&self, peer: PeerInfo, timeout: Duration) -> Option<Duration> {
        let nonce = self.shared.seq.fetch_add(1, Ordering::Relaxed);
        let transport = self.shared.resolve_transport(peer.addr);
        let (tx, rx) = channel::<Instant>();
        self.shared
            .pings
            .lock()
            .unwrap()
            .insert(nonce, (tx, peer.wid, peer.addr, transport, Instant::now()));
        let packet = Packet::new(
            Kind::Ping,
            false,
            self.shared.wid,
            peer.wid,
            nonce,
            Body::Ping,
        );
        self.shared.send_packet(peer.addr, &packet);
        let sent = Instant::now();
        let result = match rx.recv_timeout(timeout) {
            Ok(_) => Some(sent.elapsed()),
            Err(_) => None,
        };
        self.shared.pings.lock().unwrap().remove(&nonce);
        result
    }

    pub fn send_message(&self, peer: PeerInfo, data: &[u8], mode: Mode) -> Result<(), NetError> {
        if chunk::seg_count(data.len()) > chunk::MAX_SEGS {
            return Err(NetError::TooBig);
        }
        let (payload, compressed) = compress_message(data);
        let segs = chunk::seg_count(payload.len());
        if segs > chunk::MAX_SEGS || segs > u16::MAX as usize {
            return Err(NetError::TooBig);
        }
        let seg_count = segs as u16;
        let msg_id = self.shared.seq.fetch_add(1, Ordering::Relaxed);
        let hops = self.shared.table.lock().unwrap().route(peer.wid);
        match mode {
            Mode::Fast => {
                let (addr, transport) = hops
                    .first()
                    .copied()
                    .unwrap_or((peer.addr, self.shared.resolve_transport(peer.addr)));
                let mut hop = peer.clone();
                hop.addr = addr;
                let wire = Wire {
                    peer: &hop,
                    msg_id,
                    seg_count,
                    data: &payload,
                    compressed,
                    transport,
                };
                for index in 0..seg_count {
                    self.send_seg(&wire, index, false);
                }
                Ok(())
            }
            Mode::Rely => {
                let mut route = hops;
                if route.is_empty() {
                    route = vec![(peer.addr, self.shared.resolve_transport(peer.addr))];
                }
                let probe = (route.len() > 1).then_some(PATH_PROBE);
                for (attempt, (addr, transport)) in route.iter().enumerate() {
                    let mut hop = peer.clone();
                    hop.addr = *addr;
                    let wire = Wire {
                        peer: &hop,
                        msg_id,
                        seg_count,
                        data: &payload,
                        compressed,
                        transport: *transport,
                    };
                    match self.send_reliable(&wire, probe) {
                        Ok(()) => return Ok(()),
                        Err(NetError::Timeout) if attempt + 1 < route.len() => {
                            self.shared
                                .table
                                .lock()
                                .unwrap()
                                .penalize(peer.wid, *addr, *transport);
                        }
                        Err(error) => return Err(error),
                    }
                }
                Err(NetError::Timeout)
            }
        }
    }

    pub fn shutdown(&self) {
        self.shared.running.store(false, Ordering::Relaxed);
        let bye = Packet::new(
            Kind::Bye,
            false,
            self.shared.wid,
            Wid::BROADCAST,
            0,
            Body::Bye,
        );
        for multicast in self.shared.multicast_addrs.clone() {
            self.shared.send_packet(multicast, &bye);
        }
        for peer in self.peers() {
            self.shared.send_packet(peer.addr, &bye);
        }
        for handle in &self.tcp_handles {
            handle.close();
        }
    }

    fn send_seg(&self, wire: &Wire, index: u16, rely: bool) {
        let plain = chunk::slice_seg(wire.data, index);
        let keyed = self.shared.key.is_some();
        if keyed {
            let Some(session) = self
                .shared
                .sessions
                .lock()
                .unwrap()
                .get(&wire.peer.wid)
                .copied()
            else {
                return;
            };
            SEAL_SCRATCH.with(|scratch| {
                let mut buf = scratch.borrow_mut();
                buf.clear();
                buf.extend_from_slice(plain);
                crypto::seal_in_place(
                    &crypto::rotated_key(&session, crypto::epoch_of(crypto::now_secs())),
                    crypto::data_nonce(
                        self.shared.wid,
                        wire.peer.wid,
                        wire.msg_id,
                        index,
                        wire.compressed,
                    ),
                    &mut buf,
                );
                let mut packet = Packet::new(
                    Kind::Data,
                    rely,
                    self.shared.wid,
                    wire.peer.wid,
                    wire.msg_id,
                    Body::Data {
                        seg_index: index,
                        seg_count: wire.seg_count,
                        payload: &buf,
                    },
                );
                packet.compressed = wire.compressed;
                self.shared
                    .send_packet_over(wire.peer.addr, wire.transport, &packet);
            });
        } else {
            SEAL_SCRATCH.with(|scratch| {
                let mut buf = scratch.borrow_mut();
                buf.clear();
                buf.extend_from_slice(plain);
                let mut packet = Packet::new(
                    Kind::Data,
                    rely,
                    self.shared.wid,
                    wire.peer.wid,
                    wire.msg_id,
                    Body::Data {
                        seg_index: index,
                        seg_count: wire.seg_count,
                        payload: &buf,
                    },
                );
                packet.compressed = wire.compressed;
                self.shared
                    .send_packet_over(wire.peer.addr, wire.transport, &packet);
            });
        }
    }

    fn send_reliable(&self, wire: &Wire, probe: Option<Duration>) -> Result<(), NetError> {
        let peer = wire.peer;
        let msg_id = wire.msg_id;
        let seg_count = wire.seg_count;
        let total_blocks = chunk::blocks(seg_count);
        let (tx, rx) = channel::<(u16, Vec<u8>)>();
        {
            let mut registry = self.shared.acks.lock().unwrap();
            for block in 0..total_blocks {
                registry.insert((peer.wid, msg_id, block), tx.clone());
            }
        }
        let deadline = Instant::now() + BLOCK_DEADLINE;
        let mut flow = *self
            .shared
            .flows
            .lock()
            .unwrap()
            .entry(peer.wid)
            .or_insert_with(Flow::new);
        let mut flights: Vec<BlockFlight> =
            Vec::with_capacity(flow.cwnd.min(total_blocks as usize));
        let mut launched = 0u16;
        let mut pacer = Pacer::new(flow.pacing_bps);
        let mut outcome = Ok(());
        let mut first_flight: Option<Instant> = None;
        let mut any_ack = false;
        while outcome.is_ok() && (launched < total_blocks || !flights.is_empty()) {
            flow.advance(Instant::now());
            pacer.set_rate(flow.pacing_bps);
            while flights.len() < flow.cwnd && launched < total_blocks {
                let flight = BlockFlight::new(launched, seg_count, flow.rto());
                for seg in 0..flight.count {
                    self.paced_send_seg(wire, flight.start + seg, &mut pacer);
                }
                flights.push(flight);
                launched += 1;
                if first_flight.is_none() {
                    first_flight = Some(Instant::now());
                }
            }
            if outcome.is_err() || flights.is_empty() {
                break;
            }
            let now = Instant::now();
            if now >= deadline {
                outcome = Err(NetError::Timeout);
                break;
            }
            let wait = flights
                .iter()
                .map(|flight| flight.next_rto_at)
                .min()
                .unwrap_or(deadline);
            let mut lost = false;
            match rx.recv_timeout(wait.saturating_duration_since(now)) {
                Ok((block, bitmap)) => {
                    any_ack = true;
                    if let Some(flight) = flights.iter_mut().find(|f| f.block == block) {
                        if flight.note(bitmap, flow.rto()) {
                            lost = true;
                        }
                    }
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => outcome = Err(NetError::Timeout),
            }
            if outcome.is_err() {
                break;
            }
            while let Ok((block, bitmap)) = rx.try_recv() {
                any_ack = true;
                if let Some(flight) = flights.iter_mut().find(|f| f.block == block) {
                    if flight.note(bitmap, flow.rto()) {
                        lost = true;
                    }
                }
            }
            if let Some(probe) = probe {
                if !any_ack && first_flight.is_some_and(|at| at.elapsed() >= probe) {
                    outcome = Err(NetError::Timeout);
                    break;
                }
            }
            let now = Instant::now();
            let mut done: Vec<u16> = Vec::new();
            for flight in flights.iter_mut() {
                if flight.complete() {
                    if !flight.repair_round {
                        flow.note_delivery(
                            flight.launched_at.elapsed(),
                            flight.count as usize * chunk::SEG_MAX,
                            Instant::now(),
                        );
                    }
                    done.push(flight.block);
                } else if now >= flight.next_rto_at {
                    if flight.latest.is_none() {
                        lost = true;
                    }
                    flight.repair_round = true;
                    for seg in flight.missing() {
                        self.paced_send_seg(wire, seg, &mut pacer);
                    }
                    flight.backoff();
                }
            }
            let gained = done.len();
            for block in done {
                flights.retain(|flight| flight.block != block);
                self.shared
                    .acks
                    .lock()
                    .unwrap()
                    .remove(&(peer.wid, msg_id, block));
            }
            if lost {
                flow.on_loss();
            } else if gained > 0 {
                flow.on_clean(gained);
            }
        }
        self.shared.flows.lock().unwrap().insert(peer.wid, flow);
        self.shared
            .acks
            .lock()
            .unwrap()
            .retain(|(wid, id, _), _| *wid != peer.wid || *id != msg_id);
        outcome
    }

    fn paced_send_seg(&self, wire: &Wire, seg: u16, pacer: &mut Pacer) {
        self.send_seg(wire, seg, true);
        pacer.wait();
    }
}

struct BlockFlight {
    block: u16,
    start: u16,
    count: u16,
    latest: Option<Vec<u8>>,
    rto: Duration,
    next_rto_at: Instant,
    repair_round: bool,
    launched_at: Instant,
}

impl BlockFlight {
    fn new(block: u16, seg_count: u16, rto: Duration) -> Self {
        BlockFlight {
            block,
            start: chunk::block_start(block),
            count: chunk::block_len(seg_count, block),
            latest: None,
            rto,
            next_rto_at: Instant::now() + rto,
            repair_round: false,
            launched_at: Instant::now(),
        }
    }

    fn missing(&self) -> Vec<u16> {
        match &self.latest {
            Some(bitmap) => chunk::missing_segments(bitmap, self.start, self.count),
            None => (self.start..self.start + self.count).collect(),
        }
    }

    fn complete(&self) -> bool {
        self.latest.as_ref().is_some_and(|bitmap| {
            chunk::missing_segments(bitmap, self.start, self.count).is_empty()
        })
    }

    fn note(&mut self, bitmap: Vec<u8>, rto: Duration) -> bool {
        let gapped = !chunk::missing_segments(&bitmap, self.start, self.count).is_empty();
        let improved = match &self.latest {
            Some(old) => acked_segs(&bitmap) > acked_segs(old),
            None => true,
        };
        if improved {
            self.rto = rto;
            self.next_rto_at = Instant::now() + rto;
            self.latest = Some(bitmap);
        }
        improved && gapped && self.repair_round
    }

    fn backoff(&mut self) {
        self.rto = (self.rto * 2).min(RTO_MAX);
        self.next_rto_at = Instant::now() + self.rto;
    }
}

fn acked_segs(bitmap: &[u8]) -> u32 {
    bitmap.iter().map(|byte| byte.count_ones()).sum()
}

struct Pacer {
    rate_bps: f64,
    burst_bytes: f64,
    remaining: f64,
}

impl Pacer {
    fn new(rate_bps: f64) -> Self {
        let mut pacer = Pacer {
            rate_bps: 1.0,
            burst_bytes: 0.0,
            remaining: 0.0,
        };
        pacer.set_rate(rate_bps.max(1.0));
        pacer.remaining = pacer.burst_bytes;
        pacer
    }

    fn set_rate(&mut self, rate_bps: f64) {
        if rate_bps < 1.0 {
            return;
        }
        self.rate_bps = rate_bps;
        self.burst_bytes = (rate_bps * 0.005).clamp(8.0 * chunk::SEG_MAX as f64, 192.0 * 1024.0);
    }

    fn wait(&mut self) {
        self.remaining -= chunk::SEG_MAX as f64;
        if self.remaining <= 0.0 {
            let pause = (self.burst_bytes / self.rate_bps).clamp(0.0005, 0.02);
            std::thread::sleep(Duration::from_secs_f64(pause));
            self.remaining += self.burst_bytes;
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct FlowInfo {
    pub cwnd: usize,
    pub srtt: Option<Duration>,
    pub bw_mbps: Option<f64>,
    pub phase: &'static str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BbrPhase {
    Startup,
    Drain,
    ProbeBw,
    ProbeRtt,
}

#[derive(Debug, Clone, Copy)]
struct Flow {
    cwnd: usize,
    ssthresh: Option<usize>,
    srtt_us: Option<u64>,
    rttvar_us: u64,
    rto_us: u64,
    delivered_bytes: u64,
    delivered_mark: u64,
    delivered_at: Option<Instant>,
    bw_ring: [(Instant, u64); 8],
    bw_next: usize,
    bw_len: usize,
    bw_bps: Option<u64>,
    rtprop_us: Option<u64>,
    rtprop_at: Option<Instant>,
    pacing_bps: f64,
    phase: BbrPhase,
    cycle_pos: usize,
    round_bw: Option<u64>,
    drain_until: Option<Instant>,
    probe_rtt_until: Option<Instant>,
    round_at: Instant,
}

impl Flow {
    fn new() -> Self {
        Flow {
            cwnd: RELY_WINDOW_MIN,
            ssthresh: None,
            srtt_us: None,
            rttvar_us: RTO_INITIAL.as_micros() as u64 / 2,
            rto_us: RTO_INITIAL.as_micros() as u64,
            delivered_bytes: 0,
            delivered_mark: 0,
            delivered_at: None,
            bw_ring: [(Instant::now(), 0); 8],
            bw_next: 0,
            bw_len: 0,
            bw_bps: None,
            rtprop_us: None,
            rtprop_at: None,
            pacing_bps: PACING_MIN_BPS,
            phase: BbrPhase::Startup,
            cycle_pos: 0,
            round_bw: None,
            drain_until: None,
            probe_rtt_until: None,
            round_at: Instant::now(),
        }
    }

    fn sample(&mut self, rtt: Duration) {
        let now = rtt.as_micros() as u64;
        match self.srtt_us {
            None => {
                self.srtt_us = Some(now);
                self.rttvar_us = now / 2;
            }
            Some(prev) => {
                let err = prev.abs_diff(now);
                self.rttvar_us = self.rttvar_us * 3 / 4 + err / 4;
                self.srtt_us = Some(prev * 7 / 8 + now / 8);
            }
        }
        let srtt = self.srtt_us.unwrap_or(now);
        self.rto_us = (srtt + self.rttvar_us * 4)
            .clamp(RTO_FLOOR.as_micros() as u64, RTO_MAX.as_micros() as u64);
    }

    fn rto(&self) -> Duration {
        Duration::from_micros(self.rto_us)
    }

    fn note_delivery(&mut self, rtt: Duration, bytes: usize, now: Instant) {
        self.sample(rtt);
        if bbr_disabled() {
            return;
        }
        let us = rtt.as_micros() as u64;
        let expired = match self.rtprop_at {
            Some(at) => now.saturating_duration_since(at) >= RTPROP_WINDOW,
            None => true,
        };
        if self.rtprop_us.is_none() || expired || us < self.rtprop_us.unwrap_or(u64::MAX) {
            self.rtprop_us = Some(us);
            self.rtprop_at = Some(now);
        }
        self.delivered_bytes += bytes as u64;
        let spaced = self
            .delivered_at
            .is_some_and(|at| now.saturating_duration_since(at) >= MIN_SAMPLE_INTERVAL);
        if self.delivered_at.is_none() || spaced {
            if spaced {
                let dt = now
                    .saturating_duration_since(self.delivered_at.expect("spaced implies some"))
                    .as_secs_f64();
                let rate = ((self.delivered_bytes - self.delivered_mark) as f64 / dt) as u64;
                self.bw_ring[self.bw_next] = (now, rate);
                self.bw_next = (self.bw_next + 1) % self.bw_ring.len();
                self.bw_len = (self.bw_len + 1).min(self.bw_ring.len());
                let newest =
                    self.bw_ring[(self.bw_next + self.bw_ring.len() - 1) % self.bw_ring.len()];
                self.bw_bps = self.bw_ring[..self.bw_len]
                    .iter()
                    .filter(|(at, _)| now.saturating_duration_since(*at) < BW_WINDOW)
                    .map(|&(_, rate)| rate)
                    .max()
                    .or(Some(newest.1));
                if self.phase == BbrPhase::Startup {
                    if let Some(previous) = self.round_bw {
                        let rate = self.bw_bps.unwrap_or(0) as f64;
                        if rate > 0.0 && rate < previous as f64 * STARTUP_EXIT_GROWTH {
                            self.phase = BbrPhase::Drain;
                            self.drain_until =
                                Some(now + Duration::from_micros(self.round_period_us()));
                        }
                    }
                    self.round_bw = self.bw_bps;
                }
            }
            self.delivered_at = Some(now);
            self.delivered_mark = self.delivered_bytes;
        }
        self.advance(now);
    }

    fn phase_name(&self) -> &'static str {
        match self.phase {
            BbrPhase::Startup => "startup",
            BbrPhase::Drain => "drain",
            BbrPhase::ProbeBw => "probe_bw",
            BbrPhase::ProbeRtt => "probe_rtt",
        }
    }

    fn pacing_gain(&self) -> f64 {
        match self.phase {
            BbrPhase::Startup => STARTUP_PACING_GAIN,
            BbrPhase::Drain => DRAIN_PACING_GAIN,
            BbrPhase::ProbeBw => PROBE_BW_CYCLE[self.cycle_pos],
            BbrPhase::ProbeRtt => 1.0,
        }
    }

    fn cwnd_gain(&self) -> f64 {
        match self.phase {
            BbrPhase::Drain => 1.0,
            _ => BDP_GAIN,
        }
    }

    fn round_period_us(&self) -> u64 {
        self.srtt_us
            .unwrap_or(RTO_FLOOR.as_micros() as u64)
            .max(MIN_SAMPLE_INTERVAL.as_micros() as u64)
    }

    fn advance(&mut self, now: Instant) {
        if bbr_disabled() {
            return;
        }
        match self.phase {
            BbrPhase::Drain => {
                if self.drain_until.is_some_and(|until| now >= until) {
                    self.phase = BbrPhase::ProbeBw;
                    self.cycle_pos = 0;
                    self.round_at = now;
                }
            }
            BbrPhase::ProbeBw => {
                if self
                    .rtprop_at
                    .is_some_and(|at| now.saturating_duration_since(at) >= RTPROP_WINDOW)
                {
                    self.phase = BbrPhase::ProbeRtt;
                    self.probe_rtt_until = Some(now + PROBE_RTT_DURATION);
                } else if now.saturating_duration_since(self.round_at).as_micros() as u64
                    >= self.round_period_us()
                {
                    self.cycle_pos = (self.cycle_pos + 1) % PROBE_BW_CYCLE.len();
                    self.round_at = now;
                }
            }
            BbrPhase::ProbeRtt => {
                if self.probe_rtt_until.is_some_and(|until| now >= until) {
                    self.phase = BbrPhase::ProbeBw;
                    self.cycle_pos = 0;
                    self.round_at = now;
                    self.rtprop_at = Some(now);
                }
            }
            BbrPhase::Startup => {}
        }
        let bw = self.bw_bps.unwrap_or(0) as f64;
        self.pacing_bps = if bw > 0.0 {
            (self.pacing_gain() * bw).clamp(PACING_MIN_BPS, PACING_MAX_BPS)
        } else {
            PACING_MIN_BPS
        };
        if bw > 0.0 {
            if let Some(prop_us) = self.rtprop_us {
                let block_bytes = (chunk::SEG_MAX * 256) as f64;
                let bdp_blocks = (bw * prop_us as f64 / 1_000_000.0 / block_bytes) as usize;
                let target = ((bdp_blocks as f64 * self.cwnd_gain()) as usize)
                    .clamp(RELY_WINDOW_MIN, RELY_BDP_MAX);
                match self.phase {
                    BbrPhase::ProbeRtt => self.cwnd = PROBE_RTT_CWND,
                    BbrPhase::Drain => self.cwnd = self.cwnd.min(target).max(RELY_WINDOW_MIN),
                    _ => {
                        if target > self.cwnd {
                            self.cwnd = target;
                        }
                    }
                }
            }
        }
    }

    fn on_clean(&mut self, gained: usize) {
        if gained == 0 {
            return;
        }
        match self.ssthresh {
            Some(threshold) if self.cwnd >= threshold => {
                self.cwnd = (self.cwnd + gained).min(RELY_WINDOW_MAX);
            }
            _ => self.cwnd = (self.cwnd * 2).min(RELY_WINDOW_MAX),
        }
    }

    fn on_loss(&mut self) {
        let cut = (self.cwnd / 2).max(RELY_WINDOW_MIN);
        self.ssthresh = Some(cut);
        self.cwnd = cut;
    }

    fn info(&self) -> FlowInfo {
        FlowInfo {
            cwnd: self.cwnd,
            srtt: self.srtt_us.map(Duration::from_micros),
            bw_mbps: self.bw_bps.map(|bw| bw as f64 / 1_000_000.0),
            phase: self.phase_name(),
        }
    }
}

fn reader_loop(shared: Arc<Shared>, link: Arc<dyn Link>, transport: Transport) {
    link.set_read_timeout(Some(Duration::from_millis(200))).ok();
    let mut buf = vec![0u8; MAX_DATAGRAM + 64];
    while shared.running.load(Ordering::Relaxed) {
        match link.recv_from(&mut buf) {
            Ok((n, from)) => {
                shared.rx_bytes.fetch_add(n as u64, Ordering::Relaxed);
                shared.handle_incoming(&mut buf[..n], from, transport);
            }
            Err(error) if error.kind() == ErrorKind::TimedOut => {}
            Err(error) if error.kind() == ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(2));
            }
            Err(_) => std::thread::sleep(Duration::from_millis(20)),
        }
    }
}

fn hello_loop(shared: Arc<Shared>, peers: Vec<BootPeer>, period: Duration) {
    let guarded = shared.relay_token.is_some() && shared.key.is_none();
    while shared.running.load(Ordering::Relaxed) {
        if !guarded {
            for multicast in shared.multicast_addrs.clone() {
                shared.send_hello(multicast);
            }
        }
        let targets: Vec<SocketAddr> = shared
            .table
            .lock()
            .unwrap()
            .list()
            .into_iter()
            .map(|peer| peer.addr)
            .collect();
        for addr in targets {
            shared.send_hello(addr);
        }
        for peer in &peers {
            match peer.transport {
                Some(transport) => shared.send_hello_over(peer.addr, transport),
                None => {
                    shared.send_hello_over(peer.addr, Transport::Udp);
                    if shared.has_transport(Transport::Tcp) {
                        shared.send_hello_over(peer.addr, Transport::Tcp);
                    }
                }
            }
        }
        for (wid, addr, transport) in shared
            .table
            .lock()
            .unwrap()
            .stale_paths(period, PROBE_BUDGET)
        {
            shared.send_path_ping(wid, addr, transport);
        }
        let mut slept = Duration::ZERO;
        while slept < period && shared.running.load(Ordering::Relaxed) {
            let step = Duration::from_millis(100);
            std::thread::sleep(step);
            slept += step;
        }
    }
}

fn sweeper_loop(shared: Arc<Shared>) {
    while shared.running.load(Ordering::Relaxed) {
        std::thread::sleep(SWEEP_PERIOD);
        let removed = shared.table.lock().unwrap().sweep();
        for wid in removed {
            let _ = shared.events.send(Event::PeerDown { wid });
        }
        if shared.reload_certificate() {
            let targets: Vec<SocketAddr> = shared
                .table
                .lock()
                .unwrap()
                .list()
                .iter()
                .map(|peer| peer.addr)
                .collect();
            for addr in targets {
                shared.send_hello(addr);
            }
        }
        {
            let expired: Vec<(Wid, SocketAddr, Transport)> = {
                let mut pings = shared.pings.lock().unwrap();
                let stale: Vec<u32> = pings
                    .iter()
                    .filter(|(_, (_, _, _, _, sent))| sent.elapsed() >= PONG_LOSS_TIMEOUT)
                    .map(|(seq, _)| *seq)
                    .collect();
                stale
                    .iter()
                    .filter_map(|seq| pings.remove(seq))
                    .map(|(_, wid, addr, transport, _)| (wid, addr, transport))
                    .collect()
            };
            if !expired.is_empty() {
                let mut table = shared.table.lock().unwrap();
                for (wid, addr, transport) in expired {
                    table.note_loss(wid, addr, transport);
                }
            }
        }
        {
            let mut partials = shared.partial.lock().unwrap();
            let expired: Vec<(Wid, u32)> = partials
                .iter()
                .filter(|(_, partial)| partial.last.elapsed() >= PARTIAL_TTL)
                .map(|(key, _)| *key)
                .collect();
            for key in expired {
                if let Some(removed) = partials.remove(&key) {
                    shared
                        .partial_budget
                        .fetch_sub(removed.reserved, Ordering::Relaxed);
                }
            }
        }
        shared
            .delivered
            .lock()
            .unwrap()
            .retain(|_, at| at.elapsed() < PARTIAL_TTL);
        shared
            .hello_seen
            .lock()
            .unwrap()
            .retain(|_, at| at.elapsed() < PARTIAL_TTL);
        let known: Vec<Wid> = shared
            .table
            .lock()
            .unwrap()
            .list()
            .into_iter()
            .map(|peer| peer.wid)
            .collect();
        shared
            .flows
            .lock()
            .unwrap()
            .retain(|wid, _| known.contains(wid));
        shared
            .sessions
            .lock()
            .unwrap()
            .retain(|wid, _| known.contains(wid));
        shared
            .cert_floor
            .lock()
            .unwrap()
            .retain(|wid, _| known.contains(wid));
    }
}

impl Shared {
    fn reload_certificate(&self) -> bool {
        let Some(reload) = &self.cert_reload else {
            return false;
        };
        let due = self
            .cert
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(|certificate| {
                crypto::now_secs() + CERT_RENEW_BEFORE_SECS >= certificate.until
            });
        if !due {
            return false;
        }
        let Some(candidate) = reload() else {
            return false;
        };
        let mut slot = self.cert.lock().unwrap();
        if slot
            .as_ref()
            .is_some_and(|current| candidate.until <= current.until)
        {
            return false;
        }
        *slot = Some(candidate);
        true
    }

    fn handle_incoming(&self, bytes: &mut [u8], from: SocketAddr, transport: Transport) {
        self.transports.lock().unwrap().insert(from, transport);
        let peeked = match Packet::peek(bytes) {
            Some(peeked) => peeked,
            None => return,
        };
        if peeked.src == self.wid {
            return;
        }
        if self.relay && peeked.dst != self.wid && peeked.dst != Wid::BROADCAST {
            if self.key.is_some() && !self.table.lock().unwrap().knows(peeked.src) {
                return;
            }
            if let Some((addr, hop_transport)) = self
                .table
                .lock()
                .unwrap()
                .route(peeked.dst)
                .first()
                .copied()
            {
                if addr != from {
                    self.raw_send_over(addr, hop_transport, &*bytes);
                }
            }
            return;
        }
        if self.key.is_some()
            && peeked.kind != Kind::Hello
            && !self.table.lock().unwrap().knows(peeked.src)
        {
            return;
        }
        if peeked.kind == Kind::Data {
            if peeked.dst != self.wid {
                return;
            }
            let len = bytes.len();
            if len < winw_core::packet::HEADER_LEN + 5 {
                return;
            }
            if self.key.is_some() && !self.decrypt_data_in_place(bytes, &peeked) {
                return;
            }
            let body = &bytes[winw_core::packet::HEADER_LEN..];
            let seg_index = u16::from_be_bytes([body[0], body[1]]);
            let seg_count = u16::from_be_bytes([body[2], body[3]]);
            let payload_end = if self.key.is_some() {
                len - winw_core::packet::HEADER_LEN - crypto::TAG_LEN
            } else {
                len - winw_core::packet::HEADER_LEN
            };
            let payload = &body[4..payload_end];
            self.handle_data_plain(&peeked, payload, seg_index, seg_count, from, transport);
            return;
        }
        let packet = match Packet::decode(bytes) {
            Ok(packet) => packet,
            Err(_) => return,
        };
        match packet.kind {
            Kind::Hello => self.handle_hello(bytes, &packet, from, transport),
            Kind::Data => {}
            Kind::Ack => self.handle_ack(&packet, from, transport),
            Kind::Ping => {
                let pong = Packet::new(
                    Kind::Pong,
                    false,
                    self.wid,
                    packet.src,
                    packet.seq,
                    Body::Pong,
                );
                self.send_packet_over(from, transport, &pong);
            }
            Kind::Pong => {
                let now = Instant::now();
                let entry = self
                    .pings
                    .lock()
                    .unwrap()
                    .get(&packet.seq)
                    .map(|(tx, wid, addr, transport, sent)| {
                        (tx.clone(), *wid, *addr, *transport, *sent)
                    });
                if let Some((tx, wid, addr, transport, sent)) = entry {
                    let rtt_us = (now - sent).as_micros() as u64;
                    self.table
                        .lock()
                        .unwrap()
                        .note_rtt(wid, addr, transport, rtt_us);
                    let _ = tx.send(now);
                }
            }
            Kind::Bye => {
                let gone = self.table.lock().unwrap().remove(packet.src);
                if gone {
                    let _ = self.events.send(Event::PeerDown { wid: packet.src });
                }
            }
        }
    }

    fn decrypt_data_in_place(&self, bytes: &mut [u8], peeked: &PacketPeek) -> bool {
        let Some(session) = self.sessions.lock().unwrap().get(&peeked.src).copied() else {
            return false;
        };
        let len = bytes.len();
        if len < winw_core::packet::HEADER_LEN + 4 + crypto::TAG_LEN + 1 {
            return false;
        }
        let seg_index = u16::from_be_bytes([
            bytes[winw_core::packet::HEADER_LEN],
            bytes[winw_core::packet::HEADER_LEN + 1],
        ]);
        let nonce = crypto::data_nonce(
            peeked.src,
            peeked.dst,
            peeked.seq,
            seg_index,
            peeked.compressed,
        );
        let head = winw_core::packet::HEADER_LEN + 4;
        let (body, tag) = bytes[head..].split_at_mut(len - head - crypto::TAG_LEN);
        let epoch = crypto::epoch_of(crypto::now_secs());
        for candidate in [epoch, epoch.wrapping_sub(1)] {
            let key = crypto::rotated_key(&session, candidate);
            if crypto::open_in_place_detached(&key, nonce, body, tag) {
                return true;
            }
        }
        false
    }

    fn handle_hello(
        &self,
        _bytes: &[u8],
        packet: &Packet<'_>,
        from: SocketAddr,
        transport: Transport,
    ) {
        let Body::Hello {
            alias,
            nonce,
            auth,
            eph,
            id_pub,
            cert,
            sig,
            cert_from,
            cert_until,
            ttl,
        } = &packet.body
        else {
            return;
        };
        let raw_alias: &str = alias;
        if let Some(token) = &self.relay_token {
            if self.key.is_none()
                && *auth != crypto::relay_auth(token, nonce, packet.src, packet.dst)
            {
                return;
            }
        }
        if let Some(ca) = &self.ca {
            let Ok(id) = VerifyingKey::from_bytes(id_pub) else {
                return;
            };
            if !crypto::cert_in_window(*cert_from, *cert_until, crypto::now_secs()) {
                return;
            }
            if !crypto::verify_cert(ca, packet.src, id_pub, *cert_from, *cert_until, cert) {
                return;
            }
            if !crypto::cert_supersedes(
                self.cert_floor.lock().unwrap().get(&packet.src).copied(),
                *cert_from,
            ) {
                return;
            }
            self.cert_floor
                .lock()
                .unwrap()
                .insert(packet.src, *cert_from);
            if !crypto::verify_hello_sig(&id, packet.src, packet.dst, nonce, alias, eph, sig) {
                return;
            }
        } else if let Some(key) = &self.key {
            let expected = crypto::hello_auth(key, packet.src, packet.dst, nonce, alias, eph);
            if !crypto::auth_matches(&expected, auth) {
                return;
            }
        }
        let keyed = self.ca.is_some() || self.key.is_some();
        let admitted = if keyed {
            self.handshakes.lock().unwrap().admit(packet.src, nonce)
        } else {
            false
        };
        let via_gateway = self.gateways.contains(&from);
        let alias = alias.chars().take(ALIAS_MAX).collect::<String>();
        let fresh = self.table.lock().unwrap().note(
            packet.src,
            alias.clone(),
            from,
            via_gateway,
            transport,
        );
        if fresh {
            let _ = self.events.send(Event::PeerUp {
                wid: packet.src,
                alias,
            });
        }
        if keyed && admitted {
            let session = match (&self.ca, &self.key) {
                (Some(_), _) => crypto::session_key_pki(&self.eph_sec, eph, packet.src, self.wid),
                (None, Some(key)) => {
                    crypto::session_key(key, &self.eph_sec, eph, packet.src, self.wid)
                }
                _ => None,
            };
            let Some(session) = session else {
                return;
            };
            self.sessions.lock().unwrap().insert(packet.src, session);
        }
        if packet.dst == Wid::BROADCAST {
            if self.relay {
                let fresh = self
                    .hello_seen
                    .lock()
                    .unwrap()
                    .insert((packet.src, *nonce), Instant::now())
                    .is_none();
                if fresh && *ttl > 1 {
                    let forward = Packet::new(
                        Kind::Hello,
                        false,
                        packet.src,
                        packet.dst,
                        0,
                        Body::Hello {
                            alias: raw_alias,
                            nonce: *nonce,
                            auth: *auth,
                            eph: *eph,
                            id_pub: *id_pub,
                            cert: *cert,
                            sig: *sig,
                            cert_from: *cert_from,
                            cert_until: *cert_until,
                            ttl: ttl - 1,
                        },
                    );
                    PACKET_SCRATCH.with(|scratch| {
                        let mut buf = scratch.borrow_mut();
                        if forward.encode_into_buf(&mut buf).is_ok() {
                            let targets: Vec<SocketAddr> = self
                                .table
                                .lock()
                                .unwrap()
                                .list()
                                .iter()
                                .map(|peer| peer.addr)
                                .filter(|addr| *addr != from)
                                .collect();
                            for addr in targets {
                                self.raw_send(addr, &buf);
                            }
                        }
                    })
                }
            }
            if !keyed || admitted {
                let reply = Packet::new(
                    Kind::Hello,
                    false,
                    self.wid,
                    packet.src,
                    0,
                    self.hello_body(packet.src),
                );
                self.send_packet(from, &reply);
            }
        }
    }

    fn handle_data_plain(
        &self,
        peeked: &PacketPeek,
        payload: &[u8],
        seg_index: u16,
        seg_count: u16,
        from: SocketAddr,
        transport: Transport,
    ) {
        if seg_count == 0 || seg_count as usize > chunk::MAX_SEGS {
            return;
        }
        if payload.len() > chunk::SEG_MAX {
            return;
        }
        self.table.lock().unwrap().touch(
            peeked.src,
            from,
            self.gateways.contains(&from),
            transport,
        );
        let block = chunk::block_index(seg_index);
        let start = chunk::block_start(block);
        let count = chunk::block_len(seg_count, block);
        let key = (peeked.src, peeked.seq);
        if self.delivered.lock().unwrap().contains_key(&key) {
            if peeked.rely {
                let bitmap = chunk::bitmap(|_| true, start, count);
                self.send_ack(from, peeked.src, peeked.seq, block, bitmap);
            }
            return;
        }
        let outcome = {
            let mut partials = self.partial.lock().unwrap();
            let entry = match partials.entry(key) {
                std::collections::hash_map::Entry::Occupied(slot) => slot.into_mut(),
                std::collections::hash_map::Entry::Vacant(slot) => {
                    let reserved = seg_count as usize * chunk::SEG_MAX;
                    if self.partial_budget.load(Ordering::Relaxed) + reserved > PARTIAL_BUDGET {
                        return;
                    }
                    self.partial_budget.fetch_add(reserved, Ordering::Relaxed);
                    slot.insert(Partial {
                        reassembler: Reassembler::new(seg_count),
                        seg_count,
                        last: Instant::now(),
                        ack_times: HashMap::new(),
                        compressed: peeked.compressed,
                        reserved,
                    })
                }
            };
            if entry.seg_count != seg_count {
                None
            } else {
                entry.last = Instant::now();
                entry.reassembler.insert(seg_index, payload);
                let done = entry.reassembler.complete();
                let ack = if peeked.rely {
                    let bitmap = chunk::bitmap(|i| entry.reassembler.has(i), start, count);
                    let settled = chunk::missing_segments(&bitmap, start, count).is_empty();
                    let due = entry
                        .ack_times
                        .get(&block)
                        .map_or(true, |at| at.elapsed() >= ACK_COALESCE);
                    if due || settled {
                        entry.ack_times.insert(block, Instant::now());
                        Some(bitmap)
                    } else {
                        None
                    }
                } else {
                    None
                };
                let compressed = entry.compressed;
                let finished = done.is_some();
                Some((done, ack, compressed, finished))
            }
        };
        if let Some((done, ack, compressed, finished)) = outcome {
            if let Some(bitmap) = ack {
                self.send_ack(from, peeked.src, peeked.seq, block, bitmap);
            }
            if finished {
                if let Some(removed) = self.partial.lock().unwrap().remove(&key) {
                    self.partial_budget
                        .fetch_sub(removed.reserved, Ordering::Relaxed);
                }
                self.delivered
                    .lock()
                    .unwrap()
                    .insert((peeked.src, peeked.seq), Instant::now());
                if let Some(data) = done {
                    let decoded = if compressed {
                        decompress_message(&data)
                    } else {
                        Some(data)
                    };
                    if let Some(data) = decoded {
                        let _ = self.events.send(Event::Message {
                            src: peeked.src,
                            data,
                        });
                    }
                }
            }
        }
    }

    fn send_ack(&self, to: SocketAddr, src: Wid, seq: u32, block: u16, bitmap: Vec<u8>) {
        let reply = Packet::new(
            Kind::Ack,
            true,
            self.wid,
            src,
            seq,
            Body::Ack {
                block_index: block,
                bitmap: &bitmap,
            },
        );
        self.send_packet(to, &reply);
    }

    fn handle_ack(&self, packet: &Packet<'_>, from: SocketAddr, transport: Transport) {
        let Body::Ack {
            block_index,
            bitmap,
        } = &packet.body
        else {
            return;
        };
        self.table.lock().unwrap().touch(
            packet.src,
            from,
            self.gateways.contains(&from),
            transport,
        );
        let key = (packet.src, packet.seq, *block_index);
        if let Some(tx) = self.acks.lock().unwrap().get(&key) {
            let _ = tx.send((*block_index, bitmap.to_vec()));
        }
    }

    fn hello_body(&self, to: Wid) -> Body<'_> {
        let nonce = crypto::handshake_nonce();
        if let Some(identity) = &self.identity {
            let sig =
                crypto::sign_hello(identity, self.wid, to, &nonce, &self.alias, &self.eph_pub);
            let id_pub = identity.verifying_key().to_bytes();
            let (cert, cert_from, cert_until) = match &*self.cert.lock().unwrap() {
                Some(certificate) => (certificate.sig, certificate.from, certificate.until),
                None => ([0u8; 64], 0, 0),
            };
            Body::Hello {
                alias: &self.alias,
                nonce,
                auth: [0u8; HANDSHAKE_AUTH_LEN],
                eph: self.eph_pub,
                id_pub,
                cert,
                sig,
                cert_from,
                cert_until,
                ttl: MAX_RELAY_HOPS,
            }
        } else {
            let auth = match &self.key {
                Some(key) => {
                    crypto::hello_auth(key, self.wid, to, &nonce, &self.alias, &self.eph_pub)
                }
                None => match &self.relay_token {
                    Some(token) => crypto::relay_auth(token, &nonce, self.wid, to),
                    None => [0u8; HANDSHAKE_AUTH_LEN],
                },
            };
            Body::Hello {
                alias: &self.alias,
                nonce,
                auth,
                eph: self.eph_pub,
                id_pub: [0u8; 32],
                cert: [0u8; 64],
                sig: [0u8; 64],
                cert_from: 0,
                cert_until: 0,
                ttl: MAX_RELAY_HOPS,
            }
        }
    }

    fn send_path_ping(&self, to_wid: Wid, addr: SocketAddr, transport: Transport) {
        let nonce = self.seq.fetch_add(1, Ordering::Relaxed);
        let (tx, _rx) = channel::<Instant>();
        self.pings
            .lock()
            .unwrap()
            .insert(nonce, (tx, to_wid, addr, transport, Instant::now()));
        let packet = Packet::new(Kind::Ping, false, self.wid, to_wid, nonce, Body::Ping);
        self.send_packet_over(addr, transport, &packet);
    }

    fn send_hello(&self, to: SocketAddr) {
        let transport = self
            .transports
            .lock()
            .unwrap()
            .get(&to)
            .copied()
            .unwrap_or(Transport::Udp);
        self.send_hello_over(to, transport);
    }

    fn send_hello_over(&self, to: SocketAddr, transport: Transport) {
        let hello = Packet::new(
            Kind::Hello,
            false,
            self.wid,
            Wid::BROADCAST,
            0,
            self.hello_body(Wid::BROADCAST),
        );
        self.send_packet_over(to, transport, &hello);
    }

    fn link_for(&self, addr: SocketAddr, transport: Transport) -> &Arc<dyn Link> {
        self.data_links
            .iter()
            .find(|(is_v4, tag, _)| *is_v4 == addr.is_ipv4() && *tag == transport)
            .or_else(|| {
                self.data_links
                    .iter()
                    .find(|(is_v4, _, _)| *is_v4 == addr.is_ipv4())
            })
            .map(|(_, _, link)| link)
            .unwrap_or(&self.data_links[0].2)
    }

    fn has_transport(&self, transport: Transport) -> bool {
        self.data_links.iter().any(|(_, tag, _)| *tag == transport)
    }

    fn resolve_transport(&self, addr: SocketAddr) -> Transport {
        self.transports
            .lock()
            .unwrap()
            .get(&addr)
            .copied()
            .unwrap_or(Transport::Udp)
    }

    fn send_packet(&self, to: SocketAddr, packet: &Packet) {
        let transport = self.resolve_transport(to);
        self.send_packet_over(to, transport, packet);
    }

    fn send_packet_over(&self, to: SocketAddr, transport: Transport, packet: &Packet) {
        PACKET_SCRATCH.with(|scratch| {
            let mut buf = scratch.borrow_mut();
            if packet.encode_into_buf(&mut buf).is_ok() {
                self.tx_bytes.fetch_add(buf.len() as u64, Ordering::Relaxed);
                let link = self.link_for(to, transport);
                let _ = link.send_to(to, &buf);
            }
        });
    }

    fn raw_send(&self, to: SocketAddr, bytes: &[u8]) {
        let transport = self.resolve_transport(to);
        self.tx_bytes
            .fetch_add(bytes.len() as u64, Ordering::Relaxed);
        let link = self.link_for(to, transport);
        let _ = link.send_to(to, bytes);
    }

    fn raw_send_over(&self, to: SocketAddr, transport: Transport, bytes: &[u8]) {
        self.tx_bytes
            .fetch_add(bytes.len() as u64, Ordering::Relaxed);
        let link = self.link_for(to, transport);
        let _ = link.send_to(to, bytes);
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compression_roundtrips_and_skips_when_bigger() {
        use rand_core::RngCore as _;
        let text = vec![b'a'; 5000];
        let (payload, compressed) = compress_message(&text);
        assert!(compressed);
        assert!(payload.len() < text.len());
        assert_eq!(decompress_message(&payload).expect("decompresses"), text);
        let mut random = vec![0u8; 5000];
        rand_core::OsRng.fill_bytes(&mut random);
        let (_, compressed) = compress_message(&random);
        assert!(!compressed);
        let (_, compressed) = compress_message(b"tiny");
        assert!(!compressed);
    }

    #[test]
    fn decompress_rejects_bombs_and_junk() {
        let mut bomb = Vec::new();
        bomb.extend_from_slice(&u32::MAX.to_le_bytes());
        bomb.extend_from_slice(&[0u8; 16]);
        assert!(decompress_message(&bomb).is_none());
        assert!(decompress_message(&[1, 2, 3]).is_none());
        assert!(decompress_message(&[0xff; 64]).is_none());
    }

    #[test]
    fn flow_tracks_rtt_and_bounds_rto() {
        let mut flow = Flow::new();
        assert_eq!(flow.rto(), RTO_INITIAL);
        flow.sample(Duration::from_millis(20));
        assert_eq!(flow.srtt_us, Some(20_000));
        flow.sample(Duration::from_millis(60));
        let srtt = flow.srtt_us.expect("srtt known");
        assert!(srtt > 20_000 && srtt < 60_000);
        assert!(flow.rto() >= RTO_FLOOR);
        assert!(flow.rto() <= RTO_MAX);
    }

    #[test]
    fn flow_window_doubles_then_adds_after_loss() {
        let mut flow = Flow::new();
        flow.on_clean(4);
        assert_eq!(flow.cwnd, RELY_WINDOW_MIN * 2);
        for _ in 0..5 {
            flow.on_clean(1);
        }
        assert_eq!(flow.cwnd, RELY_WINDOW_MAX);
        flow.on_loss();
        assert_eq!(flow.cwnd, RELY_WINDOW_MAX / 2);
        assert_eq!(flow.ssthresh, Some(RELY_WINDOW_MAX / 2));
        flow.on_clean(1);
        assert_eq!(flow.cwnd, RELY_WINDOW_MAX / 2 + 1);
    }

    #[test]
    fn flow_does_not_grow_without_progress() {
        let mut flow = Flow::new();
        flow.on_clean(0);
        assert_eq!(flow.cwnd, RELY_WINDOW_MIN);
        flow.on_loss();
        flow.on_clean(0);
        assert_eq!(flow.cwnd, RELY_WINDOW_MIN);
    }

    #[test]
    fn flow_estimates_bandwidth_and_raises_cwnd_for_bdp() {
        let mut flow = Flow::new();
        let base = Instant::now();
        for step in 0..8u32 {
            let at = base + Duration::from_millis(step as u64 * 25);
            flow.note_delivery(Duration::from_millis(50), 10 * 1024 * 1024, at);
        }
        let bw = flow.bw_bps.expect("bandwidth estimated");
        assert!(
            bw > 300_000_000 && bw < 500_000_000,
            "ten megabytes per twenty-five milliseconds is about 400 MB/s, got {bw}"
        );
        assert!(
            flow.pacing_bps > PACING_MIN_BPS,
            "pacing must exceed the static floor on a fast path"
        );
        assert!(
            flow.cwnd > RELY_WINDOW_MAX,
            "fat pipe with 50 ms rtt raises the window past the fixed cap"
        );
        assert!(flow.cwnd <= RELY_BDP_MAX);
    }

    #[test]
    fn flow_keeps_static_pacing_without_estimates() {
        let mut flow = Flow::new();
        assert_eq!(flow.pacing_bps, PACING_MIN_BPS);
        let base = Instant::now();
        flow.note_delivery(Duration::from_millis(5), 1024, base);
        assert_eq!(flow.pacing_bps, PACING_MIN_BPS, "first delivery only marks");
        flow.note_delivery(
            Duration::from_millis(5),
            16 * 1024,
            base + Duration::from_millis(25),
        );
        let bw = flow.bw_bps.expect("spaced delivery produces a rate");
        assert!(bw > 0);
        assert!(flow.pacing_bps >= PACING_MIN_BPS);
        assert!(flow.pacing_bps <= PACING_MAX_BPS, "pacing respects the cap");
    }

    #[test]
    fn flow_startup_exits_to_drain_on_bw_plateau() {
        let mut flow = Flow::new();
        let base = Instant::now();
        for step in 0..3u64 {
            flow.note_delivery(
                Duration::from_millis(50),
                10 * 1024 * 1024,
                base + Duration::from_millis(step * 25),
            );
        }
        assert_eq!(flow.phase_name(), "drain");
        let bw = flow.bw_bps.expect("bandwidth known");
        assert_eq!(
            flow.pacing_bps,
            (DRAIN_PACING_GAIN * bw as f64).clamp(PACING_MIN_BPS, PACING_MAX_BPS)
        );
        assert!(
            (70..=90).contains(&flow.cwnd),
            "drain pulls the window toward one bdp, got {}",
            flow.cwnd
        );
        flow.advance(base + Duration::from_millis(101));
        assert_eq!(flow.phase_name(), "probe_bw");
        assert_eq!(flow.cycle_pos, 0);
        assert_eq!(
            flow.pacing_bps,
            (PROBE_BW_CYCLE[0] * bw as f64).clamp(PACING_MIN_BPS, PACING_MAX_BPS)
        );
    }

    #[test]
    fn flow_probe_bw_cycles_pacing_gains_per_rtt() {
        let mut flow = Flow::new();
        let base = Instant::now();
        for step in 0..3u64 {
            flow.note_delivery(
                Duration::from_millis(50),
                4_000_000,
                base + Duration::from_millis(step * 25),
            );
        }
        flow.advance(base + Duration::from_millis(101));
        assert_eq!(flow.phase_name(), "probe_bw");
        let bw = flow.bw_bps.expect("bandwidth known");
        assert!(bw > 159_000_000 && bw < 161_000_000, "bw is {bw}");
        flow.advance(base + Duration::from_millis(152));
        assert_eq!(flow.cycle_pos, 1);
        assert_eq!(
            flow.pacing_bps,
            (PROBE_BW_CYCLE[1] * bw as f64).clamp(PACING_MIN_BPS, PACING_MAX_BPS)
        );
    }

    #[test]
    fn flow_probe_rtt_collapses_window_when_rtprop_stales() {
        let mut flow = Flow::new();
        let base = Instant::now();
        for step in 0..3u64 {
            flow.note_delivery(
                Duration::from_millis(50),
                10 * 1024 * 1024,
                base + Duration::from_millis(step * 25),
            );
        }
        flow.advance(base + Duration::from_millis(101));
        assert_eq!(flow.phase_name(), "probe_bw");
        assert!(flow.cwnd > PROBE_RTT_CWND);
        flow.rtprop_at = Some(base - Duration::from_secs(11));
        flow.advance(base + Duration::from_millis(110));
        assert_eq!(flow.phase_name(), "probe_rtt");
        assert_eq!(flow.cwnd, PROBE_RTT_CWND);
        flow.advance(base + Duration::from_millis(320));
        assert_eq!(flow.phase_name(), "probe_bw");
        assert!(flow.cwnd > PROBE_RTT_CWND);
    }

    #[test]
    fn flow_window_stays_within_bounds_across_phases() {
        let mut flow = Flow::new();
        let base = Instant::now();
        for step in 0..3u64 {
            flow.note_delivery(
                Duration::from_millis(50),
                10 * 1024 * 1024,
                base + Duration::from_millis(step * 25),
            );
        }
        for extra in 0..40u64 {
            flow.advance(base + Duration::from_millis(101 + extra * 50));
        }
        assert!(flow.cwnd >= RELY_WINDOW_MIN);
        assert!(flow.cwnd <= RELY_BDP_MAX);
        assert!(flow.pacing_bps >= PACING_MIN_BPS);
        assert!(flow.pacing_bps <= PACING_MAX_BPS);
    }

    #[test]
    fn pacer_follows_rate_updates() {
        let mut pacer = Pacer::new(1024.0 * 1024.0);
        pacer.set_rate(200.0 * 1024.0 * 1024.0);
        assert_eq!(pacer.rate_bps, 200.0 * 1024.0 * 1024.0);
        pacer.set_rate(0.0);
        assert_eq!(pacer.rate_bps, 200.0 * 1024.0 * 1024.0);
    }

    #[test]
    fn pacer_holds_rate_and_never_blocks_forever() {
        let mut fast = Pacer::new(200.0 * 1024.0 * 1024.0);
        let started = Instant::now();
        for _ in 0..64 {
            fast.wait();
        }
        assert!(
            started.elapsed() < Duration::from_millis(50),
            "64 segments at 200 MB/s fit in one burst"
        );
        let mut slow = Pacer::new(1024.0 * 1024.0);
        let started = Instant::now();
        for _ in 0..64 {
            slow.wait();
        }
        let elapsed = started.elapsed();
        assert!(
            elapsed >= Duration::from_millis(8),
            "64 segments at 1 MB/s must cross several bursts"
        );
        assert!(elapsed < Duration::from_millis(300), "pacing is bounded");
    }
}
