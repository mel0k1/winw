use std::collections::HashMap;
use std::fmt;
use std::io::ErrorKind;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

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
pub const RTO_MAX_TRIES: u32 = 5;
pub const BLOCK_DEADLINE: Duration = Duration::from_secs(30);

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
}

type AckRegistry = HashMap<(Wid, u32, u16), Sender<Vec<u8>>>;

struct Shared {
    wid: Wid,
    alias: String,
    data_link: Arc<dyn Link>,
    table: Arc<Mutex<PeerTable>>,
    partial: Arc<Mutex<HashMap<(Wid, u32), Partial>>>,
    acks: Arc<Mutex<AckRegistry>>,
    pings: Arc<Mutex<HashMap<u32, Sender<Instant>>>>,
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
            acks: Arc::new(Mutex::new(HashMap::new())),
            pings: Arc::new(Mutex::new(HashMap::new())),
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
        let payload = chunk::slice_seg(data, index);
        let packet = Packet::new(
            Kind::Data,
            rely,
            self.shared.wid,
            peer.wid,
            msg_id,
            Body::Data {
                seg_index: index,
                seg_count,
                payload: payload.to_vec(),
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
        for block in 0..total_blocks {
            let start = chunk::block_start(block);
            let count = chunk::block_len(seg_count, block);
            if count == 0 {
                continue;
            }
            let job = BlockJob {
                peer,
                msg_id,
                seg_count,
                data,
                block,
                start,
                count,
            };
            self.send_block(&job)?;
        }
        Ok(())
    }

    fn send_block(&self, job: &BlockJob) -> Result<(), NetError> {
        let BlockJob {
            peer,
            msg_id,
            seg_count,
            data,
            block,
            start,
            count,
        } = *job;
        let key = (peer.wid, msg_id, block);
        let (tx, rx) = channel::<Vec<u8>>();
        self.shared.acks.lock().unwrap().insert(key, tx);
        let deadline = Instant::now() + BLOCK_DEADLINE;
        let mut latest: Option<Vec<u8>> = None;
        let mut tries: u32 = 0;
        let mut rto = RTO_INITIAL;
        for seg in 0..count {
            self.send_seg(peer, msg_id, seg_count, start + seg, data, true);
        }
        let outcome = loop {
            if Instant::now() >= deadline {
                break Err(NetError::Timeout);
            }
            let complete = latest
                .as_ref()
                .is_some_and(|bitmap| chunk::missing_segments(bitmap, start, count).is_empty());
            if complete {
                break Ok(());
            }
            match rx.recv_timeout(rto) {
                Ok(bitmap) => {
                    let mut newest = bitmap;
                    while let Ok(pending) = rx.try_recv() {
                        newest = pending;
                    }
                    let improved = match &latest {
                        Some(old) => acked_segs(&newest) > acked_segs(old),
                        None => true,
                    };
                    if improved {
                        tries = 0;
                        rto = RTO_INITIAL;
                    }
                    latest = Some(newest);
                }
                Err(RecvTimeoutError::Timeout) => {
                    let missing = match &latest {
                        Some(bitmap) => chunk::missing_segments(bitmap, start, count),
                        None => (0..count).collect(),
                    };
                    if missing.is_empty() {
                        break Ok(());
                    }
                    tries += 1;
                    if tries > RTO_MAX_TRIES {
                        break Err(NetError::Timeout);
                    }
                    rto = (rto * 2).min(RTO_MAX);
                    for seg in missing {
                        self.send_seg(peer, msg_id, seg_count, seg, data, true);
                    }
                }
                Err(RecvTimeoutError::Disconnected) => break Err(NetError::Timeout),
            }
        };
        self.shared.acks.lock().unwrap().remove(&key);
        outcome
    }
}

struct BlockJob<'a> {
    peer: &'a PeerInfo,
    msg_id: u32,
    seg_count: u16,
    data: &'a [u8],
    block: u16,
    start: u16,
    count: u16,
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
        let block = chunk::block_index(*seg_index);
        let start = chunk::block_start(block);
        let count = chunk::block_len(*seg_count, block);
        let key = (packet.src, packet.seq);
        let outcome = {
            let mut partials = self.partial.lock().unwrap();
            let entry = partials.entry(key).or_insert_with(|| Partial {
                reassembler: Reassembler::new(*seg_count),
                seg_count: *seg_count,
                last: Instant::now(),
            });
            if entry.seg_count != *seg_count {
                None
            } else {
                entry.last = Instant::now();
                entry.reassembler.insert(*seg_index, payload.clone());
                let done = entry.reassembler.complete();
                let ack = packet
                    .rely
                    .then(|| chunk::bitmap(|i| entry.reassembler.has(i), start, count));
                if done.is_some() {
                    partials.remove(&key);
                }
                Some((done, ack))
            }
        };
        if let Some((done, ack)) = outcome {
            if let Some(bitmap) = ack {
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
                self.send_packet(from, &reply);
            }
            if let Some(data) = done {
                let _ = self.events.send(Event::Message {
                    src: packet.src,
                    data,
                });
            }
        }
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
            let _ = tx.send(bitmap.clone());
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
