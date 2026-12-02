use std::collections::HashMap;
use std::fmt;
use std::io::ErrorKind;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::crypto::{self, KEY_LEN};
use crate::link::{Link, UdpLink, MULTICAST_ADDR};
use crate::table::{PeerInfo, PeerTable};
use winw_core::chunk::{self, Reassembler};
use winw_core::packet::{Body, Kind, Packet, ALIAS_MAX, MAX_DATAGRAM};
use winw_core::wid::Wid;

pub const HELLO_PERIOD: Duration = Duration::from_secs(3);
pub const SWEEP_PERIOD: Duration = Duration::from_secs(2);
pub const PARTIAL_TTL: Duration = Duration::from_secs(30);
pub const RTO_INITIAL: Duration = Duration::from_millis(150);
pub const RTO_MAX: Duration = Duration::from_secs(3);
pub const BLOCK_DEADLINE: Duration = Duration::from_secs(30);
pub const RELY_WINDOW_MIN: usize = 8;
pub const RELY_WINDOW_MAX: usize = 64;
pub const ACK_COALESCE: Duration = Duration::from_millis(10);
pub const PACING_BURST: usize = 128;
pub const PACING_PAUSE: Duration = Duration::from_millis(1);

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
}

type AckRegistry = HashMap<(Wid, u32, u16), Sender<(u16, Vec<u8>)>>;

struct Shared {
    wid: Wid,
    alias: String,
    data_link: Arc<dyn Link>,
    table: Arc<Mutex<PeerTable>>,
    partial: Arc<Mutex<HashMap<(Wid, u32), Partial>>>,
    delivered: Arc<Mutex<HashMap<(Wid, u32), Instant>>>,
    acks: Arc<Mutex<AckRegistry>>,
    pings: Arc<Mutex<HashMap<u32, Sender<Instant>>>>,
    key: Option<[u8; KEY_LEN]>,
    events: Sender<Event>,
    running: Arc<AtomicBool>,
    seq: AtomicU32,
    tx_bytes: AtomicU64,
    rx_bytes: AtomicU64,
}

pub struct NodeBuilder {
    pub wid: Wid,
    pub alias: String,
    pub port: u16,
    pub peer: Option<SocketAddr>,
    pub discovery: bool,
    pub hello_period: Duration,
    pub link: Option<Arc<dyn Link>>,
    pub key: Option<[u8; KEY_LEN]>,
}

pub struct Node {
    shared: Arc<Shared>,
    events: Receiver<Event>,
}

impl Node {
    pub fn start(builder: NodeBuilder) -> Result<Node, std::io::Error> {
        let data_link: Arc<dyn Link> = match builder.link {
            Some(link) => link,
            None => Arc::new(UdpLink::bind_data(builder.port)?),
        };
        let discovery_link: Option<Arc<dyn Link>> = if builder.discovery {
            Some(Arc::new(UdpLink::bind_discovery()?))
        } else {
            None
        };
        let (events_tx, events_rx) = channel::<Event>();
        let shared = Arc::new(Shared {
            wid: builder.wid,
            alias: builder.alias.chars().take(ALIAS_MAX).collect(),
            data_link,
            table: Arc::new(Mutex::new(PeerTable::default())),
            partial: Arc::new(Mutex::new(HashMap::new())),
            delivered: Arc::new(Mutex::new(HashMap::new())),
            acks: Arc::new(Mutex::new(HashMap::new())),
            pings: Arc::new(Mutex::new(HashMap::new())),
            key: builder.key,
            events: events_tx,
            running: Arc::new(AtomicBool::new(true)),
            seq: AtomicU32::new(1),
            tx_bytes: AtomicU64::new(0),
            rx_bytes: AtomicU64::new(0),
        });
        if let Some(discovery) = discovery_link {
            let s = shared.clone();
            std::thread::Builder::new()
                .name("winw-discovery".into())
                .spawn(move || reader_loop(s, discovery))?;
        }
        {
            let s = shared.clone();
            let data = shared.data_link.clone();
            std::thread::Builder::new()
                .name("winw-reader".into())
                .spawn(move || reader_loop(s, data))?;
        }
        {
            let s = shared.clone();
            let peer = builder.peer;
            let period = builder.hello_period;
            std::thread::Builder::new()
                .name("winw-hello".into())
                .spawn(move || hello_loop(s, peer, period))?;
        }
        {
            let s = shared.clone();
            std::thread::Builder::new()
                .name("winw-sweeper".into())
                .spawn(move || sweeper_loop(s))?;
        }
        shared.send_hello(MULTICAST_ADDR);
        if let Some(peer) = builder.peer {
            shared.send_hello(peer);
        }
        Ok(Node {
            shared,
            events: events_rx,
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
        self.shared.data_link.local_addr().ok()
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

    pub fn ping(&self, peer: PeerInfo, timeout: Duration) -> Option<Duration> {
        let nonce = self.shared.seq.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = channel::<Instant>();
        self.shared.pings.lock().unwrap().insert(nonce, tx);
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
        let segs = chunk::seg_count(data.len());
        if segs > chunk::MAX_SEGS || segs > u16::MAX as usize {
            return Err(NetError::TooBig);
        }
        let seg_count = segs as u16;
        let msg_id = self.shared.seq.fetch_add(1, Ordering::Relaxed);
        match mode {
            Mode::Fast => {
                for index in 0..seg_count {
                    self.send_seg(&peer, msg_id, seg_count, index, data, false);
                }
                Ok(())
            }
            Mode::Rely => self.send_reliable(&peer, msg_id, data, seg_count),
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
        self.shared.send_packet(MULTICAST_ADDR, &bye);
        for peer in self.peers() {
            self.shared.send_packet(peer.addr, &bye);
        }
    }

    fn send_seg(
        &self,
        peer: &PeerInfo,
        msg_id: u32,
        seg_count: u16,
        index: u16,
        data: &[u8],
        rely: bool,
    ) {
        let plain = chunk::slice_seg(data, index);
        let payload = match self.shared.key {
            Some(key) => crypto::seal(
                &key,
                crypto::data_nonce(self.shared.wid, peer.wid, msg_id, index),
                plain,
            ),
            None => plain.to_vec(),
        };
        let packet = Packet::new(
            Kind::Data,
            rely,
            self.shared.wid,
            peer.wid,
            msg_id,
            Body::Data {
                seg_index: index,
                seg_count,
                payload,
            },
        );
        self.shared.send_packet(peer.addr, &packet);
    }

    fn send_reliable(
        &self,
        peer: &PeerInfo,
        msg_id: u32,
        data: &[u8],
        seg_count: u16,
    ) -> Result<(), NetError> {
        let total_blocks = chunk::blocks(seg_count);
        let (tx, rx) = channel::<(u16, Vec<u8>)>();
        {
            let mut registry = self.shared.acks.lock().unwrap();
            for block in 0..total_blocks {
                registry.insert((peer.wid, msg_id, block), tx.clone());
            }
        }
        let deadline = Instant::now() + BLOCK_DEADLINE;
        let mut flights: Vec<BlockFlight> =
            Vec::with_capacity(RELY_WINDOW_MIN.min(total_blocks as usize));
        let mut cwnd = RELY_WINDOW_MIN;
        let mut launched = 0u16;
        let mut pace = 0usize;
        let mut outcome = Ok(());
        while outcome.is_ok() && (launched < total_blocks || !flights.is_empty()) {
            while flights.len() < cwnd && launched < total_blocks {
                let flight = BlockFlight::new(launched, seg_count);
                for seg in 0..flight.count {
                    self.paced_send_seg(
                        peer,
                        msg_id,
                        seg_count,
                        flight.start + seg,
                        data,
                        &mut pace,
                    );
                }
                flights.push(flight);
                launched += 1;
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
                    if let Some(flight) = flights.iter_mut().find(|f| f.block == block) {
                        if flight.note(bitmap) {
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
            let now = Instant::now();
            let mut done: Vec<u16> = Vec::new();
            for flight in flights.iter_mut() {
                if flight.complete() {
                    done.push(flight.block);
                } else if now >= flight.next_rto_at {
                    lost = true;
                    flight.repair_round = true;
                    for seg in flight.missing() {
                        self.paced_send_seg(peer, msg_id, seg_count, seg, data, &mut pace);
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
            cwnd = if lost {
                (cwnd / 2).max(RELY_WINDOW_MIN)
            } else {
                (cwnd + gained).min(RELY_WINDOW_MAX)
            };
        }
        self.shared
            .acks
            .lock()
            .unwrap()
            .retain(|(wid, id, _), _| *wid != peer.wid || *id != msg_id);
        outcome
    }

    fn paced_send_seg(
        &self,
        peer: &PeerInfo,
        msg_id: u32,
        seg_count: u16,
        seg: u16,
        data: &[u8],
        pace: &mut usize,
    ) {
        self.send_seg(peer, msg_id, seg_count, seg, data, true);
        *pace += 1;
        if *pace % PACING_BURST == 0 {
            std::thread::sleep(PACING_PAUSE);
        }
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
}

impl BlockFlight {
    fn new(block: u16, seg_count: u16) -> Self {
        BlockFlight {
            block,
            start: chunk::block_start(block),
            count: chunk::block_len(seg_count, block),
            latest: None,
            rto: RTO_INITIAL,
            next_rto_at: Instant::now() + RTO_INITIAL,
            repair_round: false,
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

    fn note(&mut self, bitmap: Vec<u8>) -> bool {
        let gapped = !chunk::missing_segments(&bitmap, self.start, self.count).is_empty();
        let improved = match &self.latest {
            Some(old) => acked_segs(&bitmap) > acked_segs(old),
            None => true,
        };
        if improved {
            self.rto = RTO_INITIAL;
            self.next_rto_at = Instant::now() + self.rto;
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

fn reader_loop(shared: Arc<Shared>, link: Arc<dyn Link>) {
    link.set_read_timeout(Some(Duration::from_millis(200))).ok();
    let mut buf = vec![0u8; MAX_DATAGRAM + 64];
    while shared.running.load(Ordering::Relaxed) {
        match link.recv_from(&mut buf) {
            Ok((n, from)) => {
                shared.rx_bytes.fetch_add(n as u64, Ordering::Relaxed);
                shared.handle_incoming(&buf[..n], from);
            }
            Err(error) if error.kind() == ErrorKind::TimedOut => {}
            Err(error) if error.kind() == ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(2));
            }
            Err(_) => std::thread::sleep(Duration::from_millis(20)),
        }
    }
}

fn hello_loop(shared: Arc<Shared>, peer: Option<SocketAddr>, period: Duration) {
    while shared.running.load(Ordering::Relaxed) {
        shared.send_hello(MULTICAST_ADDR);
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
        if let Some(peer) = peer {
            shared.send_hello(peer);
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
        shared
            .partial
            .lock()
            .unwrap()
            .retain(|_, partial| partial.last.elapsed() < PARTIAL_TTL);
        shared
            .delivered
            .lock()
            .unwrap()
            .retain(|_, at| at.elapsed() < PARTIAL_TTL);
    }
}

impl Shared {
    fn handle_incoming(&self, bytes: &[u8], from: SocketAddr) {
        let packet = match Packet::decode(bytes) {
            Ok(packet) => packet,
            Err(_) => return,
        };
        if packet.src == self.wid {
            return;
        }
        match packet.kind {
            Kind::Hello => self.handle_hello(&packet, from),
            Kind::Data => self.handle_data(&packet, from),
            Kind::Ack => self.handle_ack(&packet),
            Kind::Ping => {
                let pong = Packet::new(
                    Kind::Pong,
                    false,
                    self.wid,
                    packet.src,
                    packet.seq,
                    Body::Pong,
                );
                self.send_packet(from, &pong);
            }
            Kind::Pong => {
                if let Some(tx) = self.pings.lock().unwrap().get(&packet.seq) {
                    let _ = tx.send(Instant::now());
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

    fn handle_hello(&self, packet: &Packet, from: SocketAddr) {
        let Body::Hello { alias } = &packet.body else {
            return;
        };
        let alias = alias.chars().take(ALIAS_MAX).collect::<String>();
        let fresh = self
            .table
            .lock()
            .unwrap()
            .note(packet.src, alias.clone(), from);
        if fresh {
            let _ = self.events.send(Event::PeerUp {
                wid: packet.src,
                alias,
            });
        }
        if packet.dst == Wid::BROADCAST {
            let reply = Packet::new(
                Kind::Hello,
                false,
                self.wid,
                packet.src,
                0,
                Body::Hello {
                    alias: self.alias.clone(),
                },
            );
            self.send_packet(from, &reply);
        }
    }

    fn handle_data(&self, packet: &Packet, from: SocketAddr) {
        let Body::Data {
            seg_index,
            seg_count,
            payload,
        } = &packet.body
        else {
            return;
        };
        if *seg_count == 0 || *seg_count as usize > chunk::MAX_SEGS {
            return;
        }
        let payload = match self.key {
            Some(key) => match crypto::open(
                &key,
                crypto::data_nonce(packet.src, packet.dst, packet.seq, *seg_index),
                payload,
            ) {
                Some(plain) => plain,
                None => return,
            },
            None => payload.clone(),
        };
        let block = chunk::block_index(*seg_index);
        let start = chunk::block_start(block);
        let count = chunk::block_len(*seg_count, block);
        let key = (packet.src, packet.seq);
        if self.delivered.lock().unwrap().contains_key(&key) {
            if packet.rely {
                let bitmap = chunk::bitmap(|_| true, start, count);
                self.send_ack(from, packet, block, bitmap);
            }
            return;
        }
        let outcome = {
            let mut partials = self.partial.lock().unwrap();
            let entry = partials.entry(key).or_insert_with(|| Partial {
                reassembler: Reassembler::new(*seg_count),
                seg_count: *seg_count,
                last: Instant::now(),
                ack_times: HashMap::new(),
            });
            if entry.seg_count != *seg_count {
                None
            } else {
                entry.last = Instant::now();
                entry.reassembler.insert(*seg_index, payload);
                let done = entry.reassembler.complete();
                let ack = if packet.rely {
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
                if done.is_some() {
                    partials.remove(&key);
                }
                Some((done, ack))
            }
        };
        if let Some((done, ack)) = outcome {
            if let Some(bitmap) = ack {
                self.send_ack(from, packet, block, bitmap);
            }
            if let Some(data) = done {
                self.delivered
                    .lock()
                    .unwrap()
                    .insert((packet.src, packet.seq), Instant::now());
                let _ = self.events.send(Event::Message {
                    src: packet.src,
                    data,
                });
            }
        }
    }

    fn send_ack(&self, to: SocketAddr, packet: &Packet, block: u16, bitmap: Vec<u8>) {
        let reply = Packet::new(
            Kind::Ack,
            true,
            self.wid,
            packet.src,
            packet.seq,
            Body::Ack {
                block_index: block,
                bitmap,
            },
        );
        self.send_packet(to, &reply);
    }

    fn handle_ack(&self, packet: &Packet) {
        let Body::Ack {
            block_index,
            bitmap,
        } = &packet.body
        else {
            return;
        };
        let key = (packet.src, packet.seq, *block_index);
        if let Some(tx) = self.acks.lock().unwrap().get(&key) {
            let _ = tx.send((*block_index, bitmap.clone()));
        }
    }

    fn send_hello(&self, to: SocketAddr) {
        let hello = Packet::new(
            Kind::Hello,
            false,
            self.wid,
            Wid::BROADCAST,
            0,
            Body::Hello {
                alias: self.alias.clone(),
            },
        );
        self.send_packet(to, &hello);
    }

    fn send_packet(&self, to: SocketAddr, packet: &Packet) {
        if let Ok(bytes) = packet.encode_to_vec() {
            self.tx_bytes
                .fetch_add(bytes.len() as u64, Ordering::Relaxed);
            let _ = self.data_link.send_to(to, &bytes);
        }
    }
}
