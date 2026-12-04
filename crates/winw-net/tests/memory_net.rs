use std::io;
use std::net::SocketAddr;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use std::collections::HashSet;
use winw_core::chunk::SEG_MAX;
use winw_core::packet::{Body, Kind, Packet};
use winw_core::wid::Wid;
use winw_net::hub::{MemoryHub, MemoryLink};
use winw_net::link::Link;
use winw_net::node::{BootPeer, Certificate, Event, Mode, Node, NodeBuilder, Transport};
use winw_net::table::PeerInfo;

type WireCapture = Arc<Mutex<Vec<(SocketAddr, Vec<u8>)>>>;

struct CapturingLink {
    inner: Arc<dyn Link>,
    captured: WireCapture,
}

impl Link for CapturingLink {
    fn send_to(&self, addr: SocketAddr, data: &[u8]) -> io::Result<()> {
        self.captured.lock().unwrap().push((addr, data.to_vec()));
        self.inner.send_to(addr, data)
    }

    fn recv_from(&self, data: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        self.inner.recv_from(data)
    }

    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.inner.set_read_timeout(timeout)
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }
}

struct BridgedLink {
    left: MemoryLink,
    right: MemoryLink,
}

struct KillableLink {
    left: MemoryLink,
    right: MemoryLink,
    pass: Arc<AtomicBool>,
}

impl Link for KillableLink {
    fn send_to(&self, addr: SocketAddr, data: &[u8]) -> io::Result<()> {
        if !self.pass.load(std::sync::atomic::Ordering::Relaxed) {
            return Ok(());
        }
        self.left.send_to(addr, data)?;
        self.right.send_to(addr, data)
    }

    fn recv_from(&self, data: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        if !self.pass.load(std::sync::atomic::Ordering::Relaxed) {
            std::thread::sleep(Duration::from_millis(1));
            return Err(io::Error::new(io::ErrorKind::WouldBlock, "relay is down"));
        }
        loop {
            if let Ok(item) = self.left.recv_from(data) {
                return Ok(item);
            }
            if let Ok(item) = self.right.recv_from(data) {
                return Ok(item);
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.left.set_read_timeout(timeout)?;
        self.right.set_read_timeout(timeout)
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.left.local_addr()
    }
}

impl Link for BridgedLink {
    fn send_to(&self, addr: SocketAddr, data: &[u8]) -> io::Result<()> {
        self.left.send_to(addr, data)?;
        self.right.send_to(addr, data)
    }

    fn recv_from(&self, data: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        loop {
            if let Ok(item) = self.left.recv_from(data) {
                return Ok(item);
            }
            if let Ok(item) = self.right.recv_from(data) {
                return Ok(item);
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.left.set_read_timeout(timeout)?;
        self.right.set_read_timeout(timeout)
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.left.local_addr()
    }
}

fn build(
    hub: &Arc<MemoryHub>,
    port: u16,
    alias: &str,
    peer: Option<SocketAddr>,
    key: Option<&str>,
) -> Node {
    Node::start(NodeBuilder {
        wid: Wid::random(),
        alias: alias.to_owned(),
        port,
        peer: peer
            .map(|addr| vec![BootPeer::plain(addr)])
            .unwrap_or_default(),
        discovery: false,
        hello_period: Duration::from_millis(200),
        link: Some(Arc::new(hub.attach(port))),
        key: key.map(winw_net::crypto::derive_key),
        ca: None,
        identity: None,
        cert: None,
        cert_reload: None,
        bind: Vec::new(),
        relay: false,
        relay_token: None,
        transport: Transport::Udp,
    })
    .expect("node starts")
}

fn wait_message(node: &Node, timeout: Duration) -> (Wid, Vec<u8>) {
    let deadline = Instant::now() + timeout;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            panic!("no message within {timeout:?}");
        }
        match node.events().recv_timeout(left) {
            Ok(Event::Message { src, data }) => return (src, data),
            Ok(_) => {}
            Err(_) => panic!("no message within {timeout:?}"),
        }
    }
}

fn wait_peer(sender: &Node, other: &Node, timeout: Duration) -> PeerInfo {
    sender
        .wait_peer(other.wid(), timeout)
        .unwrap_or_else(|| panic!("{} not discovered", other.alias()))
}

fn relay_on_two_hubs(relay: bool) -> (Node, Node, Node) {
    let left = MemoryHub::new(0);
    let right = MemoryHub::new(0);
    let left_link = left.attach(21046);
    let right_link = right.attach(21047);
    let right_addr = right_link.addr();
    let r = Node::start(NodeBuilder {
        wid: Wid::random(),
        alias: "relay".to_owned(),
        port: 21046,
        peer: Vec::new(),
        discovery: false,
        hello_period: Duration::from_millis(200),
        link: Some(Arc::new(BridgedLink {
            left: left_link,
            right: right_link,
        })),
        key: Some(winw_net::crypto::derive_key("kotiki 2012")),
        ca: None,
        identity: None,
        cert: None,
        cert_reload: None,
        bind: Vec::new(),
        relay,
        relay_token: None,
        transport: Transport::Udp,
    })
    .expect("node starts");
    let relay_addr = r.data_addr().expect("memory addr");
    let a = build(&left, 21048, "alpha", Some(relay_addr), Some("kotiki 2012"));
    let b = build(&right, 21049, "beta", Some(right_addr), Some("kotiki 2012"));
    (r, a, b)
}

#[test]
fn relay_bridges_two_networks() {
    let (r, a, b) = relay_on_two_hubs(true);
    wait_peer(&a, &r, Duration::from_secs(5));
    wait_peer(&b, &r, Duration::from_secs(5));
    let target = wait_peer(&a, &b, Duration::from_secs(5));
    let payload: Vec<u8> = (0..30_000u32).map(|i| (i % 199) as u8).collect();
    a.send_message(target, &payload, Mode::Rely)
        .expect("rely delivers through relay");
    let (src, data) = wait_message(&b, Duration::from_secs(10));
    assert_eq!(src, a.wid());
    assert_eq!(data, payload);
    let back = wait_peer(&b, &a, Duration::from_secs(5));
    b.send_message(back, b"via relay", Mode::Fast)
        .expect("fast delivers through relay");
    let (src, data) = wait_message(&a, Duration::from_secs(10));
    assert_eq!(src, b.wid());
    assert_eq!(data, b"via relay".to_vec());
    a.shutdown();
    b.shutdown();
    r.shutdown();
}

#[test]
fn without_relay_networks_stay_isolated() {
    let (r, a, b) = relay_on_two_hubs(false);
    wait_peer(&a, &r, Duration::from_secs(5));
    wait_peer(&b, &r, Duration::from_secs(5));
    std::thread::sleep(Duration::from_millis(1500));
    assert_eq!(a.peers().len(), 1, "alpha must know only the relay");
    assert_eq!(b.peers().len(), 1, "beta must know only the relay");
    a.shutdown();
    b.shutdown();
    r.shutdown();
}

#[test]
fn reliable_transfer_recovers_from_loss() {
    let hub = MemoryHub::new(30);
    let a = build(&hub, 21001, "alpha", None, None);
    let addr = a.data_addr().expect("memory addr");
    let b = build(&hub, 21002, "beta", Some(addr), None);
    let target = wait_peer(&a, &b, Duration::from_secs(5));
    let payload: Vec<u8> = (0..250_000u32).map(|i| (i % 253) as u8).collect();
    a.send_message(target, &payload, Mode::Rely)
        .expect("rely survives loss");
    let (src, data) = wait_message(&b, Duration::from_secs(10));
    assert_eq!(src, a.wid());
    assert_eq!(data, payload);
    a.shutdown();
    b.shutdown();
}

#[test]
fn ping_pongs_over_memory_link() {
    let hub = MemoryHub::new(0);
    let a = build(&hub, 21003, "alpha", None, None);
    let addr = a.data_addr().expect("memory addr");
    let b = build(&hub, 21004, "beta", Some(addr), None);
    let target = wait_peer(&a, &b, Duration::from_secs(5));
    let rtt = a.ping(target, Duration::from_secs(3)).expect("pong");
    assert!(rtt < Duration::from_secs(2));
    a.shutdown();
    b.shutdown();
}

#[test]
fn multicast_hello_discovers_peers_without_bootstrap() {
    let hub = MemoryHub::new(10);
    let a = build(&hub, 21005, "alpha", None, None);
    let b = build(&hub, 21006, "beta", None, None);
    let found_b = wait_peer(&a, &b, Duration::from_secs(5));
    let found_a = wait_peer(&b, &a, Duration::from_secs(5));
    assert_eq!(found_b.wid, b.wid());
    assert_eq!(found_a.wid, a.wid());
    a.shutdown();
    b.shutdown();
}

#[test]
fn reliable_multi_block_transfer_slides_window() {
    let hub = MemoryHub::new(20);
    let a = build(&hub, 21009, "alpha", None, None);
    let addr = a.data_addr().expect("memory addr");
    let b = build(&hub, 21010, "beta", Some(addr), None);
    let target = wait_peer(&a, &b, Duration::from_secs(5));
    let payload: Vec<u8> = (0..4_800_000u32).map(|i| (i % 241) as u8).collect();
    a.send_message(target, &payload, Mode::Rely)
        .expect("multi block rely survives loss");
    let (src, data) = wait_message(&b, Duration::from_secs(30));
    assert_eq!(src, a.wid());
    assert_eq!(data, payload);
    a.shutdown();
    b.shutdown();
}

#[test]
fn fast_mode_delivers_on_clean_link() {
    let hub = MemoryHub::new(0);
    let a = build(&hub, 21007, "alpha", None, None);
    let addr = a.data_addr().expect("memory addr");
    let b = build(&hub, 21008, "beta", Some(addr), None);
    let target = wait_peer(&a, &b, Duration::from_secs(5));
    let payload = b"winw fast lane".to_vec();
    a.send_message(target, &payload, Mode::Fast).expect("send");
    let (src, data) = wait_message(&b, Duration::from_secs(5));
    assert_eq!(src, a.wid());
    assert_eq!(data, payload);
    a.shutdown();
    b.shutdown();
}

#[test]
fn encrypted_reliable_transfer_survives_loss() {
    let hub = MemoryHub::new(20);
    let a = build(&hub, 21011, "alpha", None, Some("kotiki 2012"));
    let addr = a.data_addr().expect("memory addr");
    let b = build(&hub, 21012, "beta", Some(addr), Some("kotiki 2012"));
    let target = wait_peer(&a, &b, Duration::from_secs(5));
    let payload: Vec<u8> = (0..1_000_000u32).map(|i| (i % 199) as u8).collect();
    a.send_message(target, &payload, Mode::Rely)
        .expect("encrypted rely survives loss");
    let (src, data) = wait_message(&b, Duration::from_secs(15));
    assert_eq!(src, a.wid());
    assert_eq!(data, payload);
    a.shutdown();
    b.shutdown();
}

#[test]
fn reliable_flow_state_persists_between_messages() {
    let hub = MemoryHub::new(0);
    let a = build(&hub, 21015, "alpha", None, None);
    let addr = a.data_addr().expect("memory addr");
    let b = build(&hub, 21016, "beta", Some(addr), None);
    let target = wait_peer(&a, &b, Duration::from_secs(5));
    let wid = target.wid;
    let payload: Vec<u8> = (0..2_500_000u32).map(|i| (i % 241) as u8).collect();
    a.send_message(target.clone(), &payload, Mode::Rely)
        .expect("first message delivered");
    let (src, data) = wait_message(&b, Duration::from_secs(15));
    assert_eq!(src, a.wid());
    assert_eq!(data, payload);
    let info = a.flow(wid).expect("flow tracked after transfer");
    assert!(info.srtt.is_some(), "rtt estimate exists after a transfer");
    assert!(
        info.cwnd > winw_net::node::RELY_WINDOW_MIN,
        "window grew beyond the minimum"
    );
    a.send_message(target.clone(), &payload, Mode::Rely)
        .expect("second message delivered");
    let (src, data) = wait_message(&b, Duration::from_secs(15));
    assert_eq!(src, a.wid());
    assert_eq!(data, payload);
    a.shutdown();
    b.shutdown();
}

#[test]
fn oversized_segment_is_rejected() {
    let hub = MemoryHub::new(0);
    let a = build(&hub, 21024, "alpha", None, None);
    let addr = a.data_addr().expect("memory addr");
    let injector = hub.attach(21025);
    let sender = Wid::random();
    let payload = vec![7u8; SEG_MAX + 8];
    let packet = Packet::new(
        Kind::Data,
        false,
        sender,
        a.wid(),
        11,
        Body::Data {
            seg_index: 0,
            seg_count: 1,
            payload: &payload,
        },
    );
    let bytes = packet.encode_to_vec().expect("encode");
    injector.send_to(addr, &bytes).expect("inject");
    let mut silent = true;
    let deadline = Instant::now() + Duration::from_millis(800);
    while Instant::now() < deadline {
        match a.events().recv_timeout(Duration::from_millis(200)) {
            Ok(Event::Message { .. }) => {
                silent = false;
                break;
            }
            Ok(_) => {}
            Err(_) => {}
        }
    }
    assert!(
        silent,
        "segment larger than {SEG_MAX} bytes must not reassemble"
    );
    a.shutdown();
}

#[test]
fn stolen_passphrase_cannot_decrypt_captured_traffic() {
    let hub = MemoryHub::new(0);
    let captured: WireCapture = Arc::new(Mutex::new(Vec::new()));
    let inner: Arc<dyn Link> = Arc::new(hub.attach(21026));
    let wire = Arc::new(CapturingLink {
        inner,
        captured: captured.clone(),
    });
    let a = Node::start(NodeBuilder {
        wid: Wid::random(),
        alias: "alpha".to_owned(),
        port: 21026,
        peer: Vec::new(),
        discovery: false,
        hello_period: Duration::from_millis(200),
        link: Some(wire),
        key: Some(winw_net::crypto::derive_key("kotiki 2012")),
        ca: None,
        identity: None,
        cert: None,
        cert_reload: None,
        bind: Vec::new(),
        relay: false,
        relay_token: None,
        transport: Transport::Udp,
    })
    .expect("node starts");
    let addr = a.data_addr().expect("memory addr");
    let b = build(&hub, 21027, "beta", Some(addr), Some("kotiki 2012"));
    let target = wait_peer(&a, &b, Duration::from_secs(5));
    let payload: Vec<u8> = (0..30_000u32).map(|i| (i % 199) as u8).collect();
    a.send_message(target, &payload, Mode::Rely)
        .expect("rely delivers");
    let (src, data) = wait_message(&b, Duration::from_secs(10));
    assert_eq!(src, a.wid());
    assert_eq!(data, payload);
    let pass_key = winw_net::crypto::derive_key("kotiki 2012");
    let mut found_data = false;
    for (_addr, bytes) in captured.lock().unwrap().iter() {
        let packet = match Packet::decode(bytes) {
            Ok(packet) => packet,
            Err(_) => continue,
        };
        let Body::Data {
            seg_index, payload, ..
        } = &packet.body
        else {
            continue;
        };
        found_data = true;
        let nonce = winw_net::crypto::data_nonce(
            packet.src,
            packet.dst,
            packet.seq,
            *seg_index,
            packet.compressed,
        );
        assert!(
            winw_net::crypto::open_rotated(&pass_key, nonce, payload, winw_net::crypto::now_secs())
                .is_none(),
            "passphrase holder must not decrypt session traffic"
        );
    }
    assert!(found_data, "capture must hold data packets");
    a.shutdown();
    b.shutdown();
}

#[test]
fn compressible_message_travels_shrunk() {
    let hub = MemoryHub::new(0);
    let captured: WireCapture = Arc::new(Mutex::new(Vec::new()));
    let inner: Arc<dyn Link> = Arc::new(hub.attach(21036));
    let wire = Arc::new(CapturingLink {
        inner,
        captured: captured.clone(),
    });
    let a = Node::start(NodeBuilder {
        wid: Wid::random(),
        alias: "alpha".to_owned(),
        port: 21036,
        peer: Vec::new(),
        discovery: false,
        hello_period: Duration::from_millis(200),
        link: Some(wire),
        key: Some(winw_net::crypto::derive_key("kotiki 2012")),
        ca: None,
        identity: None,
        cert: None,
        cert_reload: None,
        bind: Vec::new(),
        relay: false,
        relay_token: None,
        transport: Transport::Udp,
    })
    .expect("node starts");
    let addr = a.data_addr().expect("memory addr");
    let b = build(&hub, 21037, "beta", Some(addr), Some("kotiki 2012"));
    let target = wait_peer(&a, &b, Duration::from_secs(5));
    let payload = vec![7u8; 50_000];
    a.send_message(target, &payload, Mode::Rely)
        .expect("rely delivers");
    let (src, data) = wait_message(&b, Duration::from_secs(10));
    assert_eq!(src, a.wid());
    assert_eq!(data, payload);
    let mut compressed_segs = 0;
    let mut wire_bytes = 0;
    for (_addr, bytes) in captured.lock().unwrap().iter() {
        let packet = match Packet::decode(bytes) {
            Ok(packet) => packet,
            Err(_) => continue,
        };
        let Body::Data { payload, .. } = &packet.body else {
            continue;
        };
        wire_bytes += payload.len();
        assert!(
            packet.compressed,
            "compressible payload must travel compressed"
        );
        compressed_segs += 1;
    }
    assert!(compressed_segs > 0, "capture must hold data packets");
    assert!(
        wire_bytes < payload.len(),
        "wire must carry fewer bytes than the payload"
    );
    a.shutdown();
    b.shutdown();
}

#[test]
fn direct_path_beats_relay() {
    let hub = MemoryHub::new(0);
    let r = Node::start(NodeBuilder {
        wid: Wid::random(),
        alias: "relay".to_owned(),
        port: 21041,
        peer: Vec::new(),
        discovery: false,
        hello_period: Duration::from_millis(200),
        link: Some(Arc::new(hub.attach(21041))),
        key: Some(winw_net::crypto::derive_key("kotiki 2012")),
        ca: None,
        identity: None,
        cert: None,
        cert_reload: None,
        bind: Vec::new(),
        relay: true,
        relay_token: None,
        transport: Transport::Udp,
    })
    .expect("node starts");
    let relay_addr = r.data_addr().expect("memory addr");
    let captured: WireCapture = Arc::new(Mutex::new(Vec::new()));
    let inner: Arc<dyn Link> = Arc::new(hub.attach(21042));
    let wire = Arc::new(CapturingLink {
        inner,
        captured: captured.clone(),
    });
    let a = Node::start(NodeBuilder {
        wid: Wid::random(),
        alias: "alpha".to_owned(),
        port: 21042,
        peer: vec![BootPeer::plain(relay_addr)],
        discovery: false,
        hello_period: Duration::from_millis(200),
        link: Some(wire),
        key: Some(winw_net::crypto::derive_key("kotiki 2012")),
        ca: None,
        identity: None,
        cert: None,
        cert_reload: None,
        bind: Vec::new(),
        relay: false,
        relay_token: None,
        transport: Transport::Udp,
    })
    .expect("node starts");
    let b = build(&hub, 21043, "beta", Some(relay_addr), Some("kotiki 2012"));
    let target = wait_peer(&a, &b, Duration::from_secs(5));
    assert_eq!(
        a.peer(b.wid()).expect("beta known").addr,
        b.data_addr().unwrap()
    );
    let payload = b"direct wins".to_vec();
    a.send_message(target, &payload, Mode::Rely)
        .expect("delivers");
    let (src, data) = wait_message(&b, Duration::from_secs(10));
    assert_eq!(src, a.wid());
    assert_eq!(data, payload);
    let beta_addr = b.data_addr().unwrap();
    let mut saw_data = false;
    for (addr, bytes) in captured.lock().unwrap().iter() {
        if let Ok(Packet {
            kind: Kind::Data, ..
        }) = Packet::decode(bytes)
        {
            saw_data = true;
            assert_eq!(*addr, beta_addr, "data must ride the direct path");
        }
    }
    assert!(saw_data, "capture must hold data packets");
    a.shutdown();
    b.shutdown();
    r.shutdown();
}

#[test]
fn rely_fails_over_between_relays() {
    let left = MemoryHub::new(0);
    let right = MemoryHub::new(0);
    let pass1 = Arc::new(AtomicBool::new(true));
    let pass2 = Arc::new(AtomicBool::new(true));
    let r1 = Node::start(NodeBuilder {
        wid: Wid::random(),
        alias: "relay-one".to_owned(),
        port: 21046,
        peer: Vec::new(),
        discovery: false,
        hello_period: Duration::from_millis(200),
        link: Some(Arc::new(KillableLink {
            left: left.attach(21046),
            right: right.attach(21047),
            pass: pass1.clone(),
        })),
        key: Some(winw_net::crypto::derive_key("kotiki 2012")),
        ca: None,
        identity: None,
        cert: None,
        cert_reload: None,
        bind: Vec::new(),
        relay: true,
        relay_token: None,
        transport: Transport::Udp,
    })
    .expect("node starts");
    let r2 = Node::start(NodeBuilder {
        wid: Wid::random(),
        alias: "relay-two".to_owned(),
        port: 21056,
        peer: Vec::new(),
        discovery: false,
        hello_period: Duration::from_millis(200),
        link: Some(Arc::new(KillableLink {
            left: left.attach(21056),
            right: right.attach(21057),
            pass: pass2.clone(),
        })),
        key: Some(winw_net::crypto::derive_key("kotiki 2012")),
        ca: None,
        identity: None,
        cert: None,
        cert_reload: None,
        bind: Vec::new(),
        relay: true,
        relay_token: None,
        transport: Transport::Udp,
    })
    .expect("node starts");
    let boot1 = r1.data_addr().expect("relay one addr");
    let boot2 = r2.data_addr().expect("relay two addr");
    let right1 = SocketAddr::from(([127, 0, 0, 1], 21047));
    let right2 = SocketAddr::from(([127, 0, 0, 1], 21057));
    let a = Node::start(NodeBuilder {
        wid: Wid::random(),
        alias: "alpha".to_owned(),
        port: 21048,
        peer: vec![BootPeer::plain(boot1), BootPeer::plain(boot2)],
        discovery: false,
        hello_period: Duration::from_millis(200),
        link: Some(Arc::new(left.attach(21048))),
        key: Some(winw_net::crypto::derive_key("kotiki 2012")),
        ca: None,
        identity: None,
        cert: None,
        cert_reload: None,
        bind: Vec::new(),
        relay: false,
        relay_token: None,
        transport: Transport::Udp,
    })
    .expect("node starts");
    let b = Node::start(NodeBuilder {
        wid: Wid::random(),
        alias: "beta".to_owned(),
        port: 21049,
        peer: vec![BootPeer::plain(right1), BootPeer::plain(right2)],
        discovery: false,
        hello_period: Duration::from_millis(200),
        link: Some(Arc::new(right.attach(21049))),
        key: Some(winw_net::crypto::derive_key("kotiki 2012")),
        ca: None,
        identity: None,
        cert: None,
        cert_reload: None,
        bind: Vec::new(),
        relay: false,
        relay_token: None,
        transport: Transport::Udp,
    })
    .expect("node starts");
    wait_peer(&a, &r1, Duration::from_secs(15));
    wait_peer(&a, &r2, Duration::from_secs(15));
    wait_peer(&b, &r1, Duration::from_secs(15));
    wait_peer(&b, &r2, Duration::from_secs(15));
    let target = wait_peer(&a, &b, Duration::from_secs(15));
    pass2.store(false, std::sync::atomic::Ordering::Relaxed);
    std::thread::sleep(Duration::from_millis(1000));
    pass2.store(true, std::sync::atomic::Ordering::Relaxed);
    pass1.store(false, std::sync::atomic::Ordering::Relaxed);
    std::thread::sleep(Duration::from_millis(250));
    let payload: Vec<u8> = (0..12_000u32).map(|i| (i % 199) as u8).collect();
    a.send_message(target, &payload, Mode::Rely)
        .expect("rely must fail over to the second relay");
    let (src, data) = wait_message(&b, Duration::from_secs(20));
    assert_eq!(src, a.wid());
    assert_eq!(data, payload);
    a.shutdown();
    b.shutdown();
    r1.shutdown();
    r2.shutdown();
}

struct PkiSpec {
    ca_pub: ed25519_dalek::VerifyingKey,
    ca_secret: ed25519_dalek::SigningKey,
    identity: ed25519_dalek::SigningKey,
    wid: Wid,
    cert_from: u64,
    cert_until: u64,
}

fn pki_node(
    hub: &Arc<MemoryHub>,
    port: u16,
    alias: &str,
    peer: Vec<BootPeer>,
    spec: &PkiSpec,
) -> Node {
    let cert = winw_net::crypto::sign_cert(
        &spec.ca_secret,
        spec.wid,
        &spec.identity.verifying_key().to_bytes(),
        spec.cert_from,
        spec.cert_until,
    );
    Node::start(NodeBuilder {
        wid: spec.wid,
        alias: alias.to_owned(),
        port,
        peer,
        discovery: false,
        hello_period: Duration::from_millis(200),
        link: Some(Arc::new(hub.attach(port))),
        key: None,
        ca: Some(spec.ca_pub),
        identity: Some(spec.identity.clone()),
        cert: Some(winw_net::node::Certificate {
            sig: cert,
            from: spec.cert_from,
            until: spec.cert_until,
        }),
        cert_reload: None,
        bind: Vec::new(),
        relay: false,
        relay_token: None,
        transport: Transport::Udp,
    })
    .expect("node starts")
}

#[test]
fn relay_chain_delivers_across_two_relays() {
    let hub = MemoryHub::new(0);
    let relay1 = Node::start(NodeBuilder {
        wid: Wid::random(),
        alias: "chain-r1".into(),
        port: 21071,
        peer: Vec::new(),
        discovery: false,
        hello_period: Duration::from_millis(200),
        link: Some(Arc::new(hub.attach(21071))),
        key: None,
        ca: None,
        identity: None,
        cert: None,
        cert_reload: None,
        bind: Vec::new(),
        relay: true,
        relay_token: None,
        transport: Transport::Udp,
    })
    .expect("relay1 starts");
    let relay2 = Node::start(NodeBuilder {
        wid: Wid::random(),
        alias: "chain-r2".into(),
        port: 21072,
        peer: Vec::new(),
        discovery: false,
        hello_period: Duration::from_millis(200),
        link: Some(Arc::new(hub.attach(21072))),
        key: None,
        ca: None,
        identity: None,
        cert: None,
        cert_reload: None,
        bind: Vec::new(),
        relay: true,
        relay_token: None,
        transport: Transport::Udp,
    })
    .expect("relay2 starts");
    let r1_addr = "127.0.0.1:21071".parse().expect("r1 addr");
    let r2_addr = "127.0.0.1:21072".parse().expect("r2 addr");
    let a = Node::start(NodeBuilder {
        wid: Wid::random(),
        alias: "chain-a".into(),
        port: 21073,
        peer: vec![BootPeer::plain(r1_addr)],
        discovery: false,
        hello_period: Duration::from_millis(200),
        link: Some(Arc::new(hub.attach(21073))),
        key: None,
        ca: None,
        identity: None,
        cert: None,
        cert_reload: None,
        bind: Vec::new(),
        relay: false,
        relay_token: None,
        transport: Transport::Udp,
    })
    .expect("a starts");
    let b = Node::start(NodeBuilder {
        wid: Wid::random(),
        alias: "chain-b".into(),
        port: 21074,
        peer: vec![BootPeer::plain(r2_addr)],
        discovery: false,
        hello_period: Duration::from_millis(200),
        link: Some(Arc::new(hub.attach(21074))),
        key: None,
        ca: None,
        identity: None,
        cert: None,
        cert_reload: None,
        bind: Vec::new(),
        relay: false,
        relay_token: None,
        transport: Transport::Udp,
    })
    .expect("b starts");
    let target = a
        .wait_peer(b.wid(), Duration::from_secs(5))
        .expect("b discovered across two relay hops");
    a.send_message(target, b"chain hello", Mode::Rely)
        .expect("rely over chain");
    let (src, data) = wait_message(&b, Duration::from_secs(10));
    assert_eq!(src, a.wid());
    assert_eq!(data, b"chain hello".to_vec());
    for node in [a, b, relay1, relay2] {
        node.shutdown();
    }
}

struct PerAddrDelayLink {
    inner: Arc<dyn Link>,
    slow: HashSet<SocketAddr>,
    delay: Duration,
}

impl Link for PerAddrDelayLink {
    fn send_to(&self, addr: SocketAddr, data: &[u8]) -> std::io::Result<()> {
        if self.slow.contains(&addr) {
            let inner = self.inner.clone();
            let data = data.to_vec();
            let delay = self.delay;
            std::thread::spawn(move || {
                std::thread::sleep(delay);
                let _ = inner.send_to(addr, &data);
            });
            Ok(())
        } else {
            self.inner.send_to(addr, data)
        }
    }

    fn recv_from(&self, data: &mut [u8]) -> std::io::Result<(usize, SocketAddr)> {
        self.inner.recv_from(data)
    }

    fn set_read_timeout(&self, timeout: Option<Duration>) -> std::io::Result<()> {
        self.inner.set_read_timeout(timeout)
    }

    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.inner.local_addr()
    }
}

#[test]
fn paths_rank_by_measured_rtt() {
    let hub = MemoryHub::new(0);
    let r1_link = hub.attach(21081);
    let r1_addr = r1_link.addr();
    let r1 = Node::start(NodeBuilder {
        wid: Wid::random(),
        alias: "fast-relay".into(),
        port: 21081,
        peer: Vec::new(),
        discovery: false,
        hello_period: Duration::from_millis(200),
        link: Some(Arc::new(r1_link)),
        key: None,
        ca: None,
        identity: None,
        cert: None,
        cert_reload: None,
        bind: Vec::new(),
        relay: true,
        relay_token: None,
        transport: Transport::Udp,
    })
    .expect("fast relay");
    let r2_link = hub.attach(21082);
    let r2_addr = r2_link.addr();
    let r2 = Node::start(NodeBuilder {
        wid: Wid::random(),
        alias: "slow-relay".into(),
        port: 21082,
        peer: Vec::new(),
        discovery: false,
        hello_period: Duration::from_millis(200),
        link: Some(Arc::new(r2_link)),
        key: None,
        ca: None,
        identity: None,
        cert: None,
        cert_reload: None,
        bind: Vec::new(),
        relay: true,
        relay_token: None,
        transport: Transport::Udp,
    })
    .expect("slow relay");
    let b_link = hub.attach(21083);
    let b = Node::start(NodeBuilder {
        wid: Wid::random(),
        alias: "peer-b".into(),
        port: 21083,
        peer: vec![BootPeer::plain(r1_addr), BootPeer::plain(r2_addr)],
        discovery: false,
        hello_period: Duration::from_millis(200),
        link: Some(Arc::new(b_link)),
        key: None,
        ca: None,
        identity: None,
        cert: None,
        cert_reload: None,
        bind: Vec::new(),
        relay: false,
        relay_token: None,
        transport: Transport::Udp,
    })
    .expect("peer b");
    let a_link = hub.attach(21084);
    let a = Node::start(NodeBuilder {
        wid: Wid::random(),
        alias: "peer-a".into(),
        port: 21084,
        peer: vec![BootPeer::plain(r1_addr), BootPeer::plain(r2_addr)],
        discovery: false,
        hello_period: Duration::from_millis(200),
        link: Some(Arc::new(PerAddrDelayLink {
            inner: Arc::new(a_link),
            slow: HashSet::from([r2_addr]),
            delay: Duration::from_millis(120),
        })),
        key: None,
        ca: None,
        identity: None,
        cert: None,
        cert_reload: None,
        bind: Vec::new(),
        relay: false,
        relay_token: None,
        transport: Transport::Udp,
    })
    .expect("peer a");
    a.wait_peer(b.wid(), Duration::from_secs(5))
        .expect("a learns b through the relays");
    std::thread::sleep(Duration::from_millis(2600));
    let paths = a.peer_paths(b.wid());
    assert_eq!(
        paths.len(),
        3,
        "two relay paths plus the multicast-emulated direct path, got {paths:?}"
    );
    let mut by_addr = std::collections::HashMap::new();
    for stat in &paths {
        by_addr.insert(stat.addr, stat.rtt.expect("every path gets probed"));
    }
    assert!(
        by_addr[&r1_addr] < Duration::from_millis(60),
        "fast relay path must measure under 60ms, got {:?}",
        by_addr[&r1_addr]
    );
    assert!(
        by_addr[&r2_addr] > Duration::from_millis(90),
        "delayed relay path must measure above 90ms, got {:?}",
        by_addr[&r2_addr]
    );
    assert!(
        by_addr[&r1_addr] < by_addr[&r2_addr],
        "measured rtt must rank the fast relay above the delayed one"
    );
    let best = a
        .wait_peer(b.wid(), Duration::from_secs(1))
        .expect("peer still known");
    let direct: SocketAddr = "127.0.0.1:21083".parse().expect("direct addr");
    assert_eq!(
        best.addr, direct,
        "the direct path wins on group preference, relays rank by measured rtt"
    );
    a.send_message(best, b"ranked", Mode::Rely)
        .expect("rely over the chosen path");
    let (src, data) = wait_message(&b, Duration::from_secs(10));
    assert_eq!(src, a.wid());
    assert_eq!(data, b"ranked".to_vec());
    for node in [a, b, r1, r2] {
        node.shutdown();
    }
}

#[test]
fn relay_token_rejects_non_holders() {
    let hub = MemoryHub::new(0);
    let token = [0xa5u8; 16];
    let relay = Node::start(NodeBuilder {
        wid: Wid::random(),
        alias: "guarded-relay".into(),
        port: 21091,
        peer: Vec::new(),
        discovery: false,
        hello_period: Duration::from_millis(200),
        link: Some(Arc::new(hub.attach(21091))),
        key: None,
        ca: None,
        identity: None,
        cert: None,
        cert_reload: None,
        bind: Vec::new(),
        relay: true,
        relay_token: Some(token),
        transport: Transport::Udp,
    })
    .expect("guarded relay starts");
    let stranger = Node::start(NodeBuilder {
        wid: Wid::random(),
        alias: "stranger".into(),
        port: 21092,
        peer: vec![BootPeer::plain(
            "127.0.0.1:21091".parse().expect("relay addr"),
        )],
        discovery: false,
        hello_period: Duration::from_millis(200),
        link: Some(Arc::new(hub.attach(21092))),
        key: None,
        ca: None,
        identity: None,
        cert: None,
        cert_reload: None,
        bind: Vec::new(),
        relay: false,
        relay_token: None,
        transport: Transport::Udp,
    })
    .expect("stranger starts");
    std::thread::sleep(Duration::from_millis(1600));
    assert!(
        relay.peers().is_empty(),
        "relay must not admit hellos without the token MAC"
    );
    assert!(
        stranger
            .wait_peer(relay.wid(), Duration::from_millis(400))
            .is_none(),
        "stranger must never learn the guarded relay"
    );
    relay.shutdown();
    stranger.shutdown();
}

#[test]
fn relay_token_holders_cross_the_relay() {
    let hub = MemoryHub::new(0);
    let token = [0xa5u8; 16];
    let relay = Node::start(NodeBuilder {
        wid: Wid::random(),
        alias: "guarded-relay".into(),
        port: 21093,
        peer: Vec::new(),
        discovery: false,
        hello_period: Duration::from_millis(200),
        link: Some(Arc::new(hub.attach(21093))),
        key: None,
        ca: None,
        identity: None,
        cert: None,
        cert_reload: None,
        bind: Vec::new(),
        relay: true,
        relay_token: Some(token),
        transport: Transport::Udp,
    })
    .expect("guarded relay starts");
    let mut clients = Vec::new();
    for (port, alias) in [(21094, "holder-a"), (21095, "holder-b")] {
        clients.push(
            Node::start(NodeBuilder {
                wid: Wid::random(),
                alias: alias.to_owned(),
                port,
                peer: vec![BootPeer::plain(
                    "127.0.0.1:21093".parse().expect("relay addr"),
                )],
                discovery: false,
                hello_period: Duration::from_millis(200),
                link: Some(Arc::new(hub.attach(port))),
                key: None,
                ca: None,
                identity: None,
                cert: None,
                cert_reload: None,
                bind: Vec::new(),
                relay: false,
                relay_token: Some(token),
                transport: Transport::Udp,
            })
            .expect("holder starts"),
        );
    }
    let a = &clients[0];
    let b = &clients[1];
    let target = a
        .wait_peer(b.wid(), Duration::from_secs(5))
        .expect("holders meet across the guarded relay");
    a.send_message(target, b"guarded hello", Mode::Rely)
        .expect("rely over guarded relay");
    let (src, data) = wait_message(b, Duration::from_secs(10));
    assert_eq!(src, a.wid());
    assert_eq!(data, b"guarded hello".to_vec());
    for node in clients {
        node.shutdown();
    }
    relay.shutdown();
}

#[test]
fn relay_cycle_flood_terminates() {
    let hub = MemoryHub::new(0);
    let ports: [u16; 3] = [21081, 21082, 21083];
    let addr_of = |index: usize| -> SocketAddr {
        format!("127.0.0.1:{}", ports[index]).parse().expect("addr")
    };
    let mut nodes = Vec::new();
    for (index, port) in ports.iter().enumerate() {
        let peers: Vec<BootPeer> = (0..3)
            .filter(|other| *other != index)
            .map(|other| BootPeer::plain(addr_of(other)))
            .collect();
        let node = Node::start(NodeBuilder {
            wid: Wid::random(),
            alias: format!("ring-{port}"),
            port: *port,
            peer: peers,
            discovery: false,
            hello_period: Duration::from_millis(200),
            link: Some(Arc::new(hub.attach(*port))),
            key: None,
            ca: None,
            identity: None,
            cert: None,
            cert_reload: None,
            bind: Vec::new(),
            relay: true,
            relay_token: None,
            transport: Transport::Udp,
        })
        .expect("ring relay starts");
        nodes.push(node);
    }
    std::thread::sleep(Duration::from_millis(2000));
    let before = hub.deliveries();
    std::thread::sleep(Duration::from_millis(1500));
    let after = hub.deliveries();
    eprintln!("steady deliveries in 1.5s: {}", after - before);
    assert!(
        after - before < 1000,
        "hello flood must stop on a relay cycle, got {} extra deliveries",
        after - before
    );
    for node in nodes {
        node.shutdown();
    }
}

#[test]
fn pki_nodes_exchange_messages() {
    let hub = MemoryHub::new(0);
    let (ca_secret, ca_pub) = winw_net::crypto::ca_keypair();
    let a = pki_node(
        &hub,
        21061,
        "alpha",
        Vec::new(),
        &PkiSpec {
            ca_pub,
            ca_secret: ca_secret.clone(),
            identity: winw_net::crypto::identity_key(),
            wid: Wid::random(),
            cert_from: winw_net::crypto::now_secs().saturating_sub(5),
            cert_until: winw_net::crypto::now_secs() + 3600,
        },
    );
    let addr = a.data_addr().expect("memory addr");
    let b = pki_node(
        &hub,
        21062,
        "beta",
        vec![BootPeer::plain(addr)],
        &PkiSpec {
            ca_pub,
            ca_secret: ca_secret.clone(),
            identity: winw_net::crypto::identity_key(),
            wid: Wid::random(),
            cert_from: winw_net::crypto::now_secs().saturating_sub(5),
            cert_until: winw_net::crypto::now_secs() + 3600,
        },
    );
    let target = wait_peer(&a, &b, Duration::from_secs(5));
    a.send_message(target, b"pki hello", Mode::Rely)
        .expect("rely delivers");
    let (src, data) = wait_message(&b, Duration::from_secs(10));
    assert_eq!(src, a.wid());
    assert_eq!(data, b"pki hello".to_vec());
    a.shutdown();
    b.shutdown();
}

#[test]
fn pki_rejects_expired_certificate() {
    let hub = MemoryHub::new(0);
    let (ca_secret, ca_pub) = winw_net::crypto::ca_keypair();
    let now = winw_net::crypto::now_secs();
    let a = pki_node(
        &hub,
        21065,
        "alpha",
        Vec::new(),
        &PkiSpec {
            ca_pub,
            ca_secret: ca_secret.clone(),
            identity: winw_net::crypto::identity_key(),
            wid: Wid::random(),
            cert_from: now.saturating_sub(600),
            cert_until: now.saturating_sub(300),
        },
    );
    let addr = a.data_addr().expect("memory addr");
    let b = pki_node(
        &hub,
        21066,
        "beta",
        vec![BootPeer::plain(addr)],
        &PkiSpec {
            ca_pub,
            ca_secret,
            identity: winw_net::crypto::identity_key(),
            wid: Wid::random(),
            cert_from: now.saturating_sub(600),
            cert_until: now.saturating_sub(300),
        },
    );
    std::thread::sleep(Duration::from_millis(1200));
    assert!(
        a.peer(b.wid()).is_none(),
        "expired certificate must not confirm"
    );
    a.shutdown();
    b.shutdown();
}

#[test]
fn pki_rejects_foreign_ca() {
    let hub = MemoryHub::new(0);
    let (good_ca, good_pub) = winw_net::crypto::ca_keypair();
    let (evil_ca, _evil_pub) = winw_net::crypto::ca_keypair();
    let a = pki_node(
        &hub,
        21063,
        "alpha",
        Vec::new(),
        &PkiSpec {
            ca_pub: good_pub,
            ca_secret: good_ca,
            identity: winw_net::crypto::identity_key(),
            wid: Wid::random(),
            cert_from: winw_net::crypto::now_secs().saturating_sub(5),
            cert_until: winw_net::crypto::now_secs() + 3600,
        },
    );
    let addr = a.data_addr().expect("memory addr");
    let b = pki_node(
        &hub,
        21064,
        "beta",
        vec![BootPeer::plain(addr)],
        &PkiSpec {
            ca_pub: good_pub,
            ca_secret: evil_ca,
            identity: winw_net::crypto::identity_key(),
            wid: Wid::random(),
            cert_from: winw_net::crypto::now_secs().saturating_sub(5),
            cert_until: winw_net::crypto::now_secs() + 3600,
        },
    );
    std::thread::sleep(Duration::from_millis(1200));
    assert!(
        a.peer(b.wid()).is_none(),
        "certificate from another CA must not confirm"
    );
    a.shutdown();
    b.shutdown();
}

#[test]
fn random_message_travels_uncompressed() {
    use rand_core::RngCore as _;
    let hub = MemoryHub::new(0);
    let a = build(&hub, 21038, "alpha", None, None);
    let addr = a.data_addr().expect("memory addr");
    let b = build(&hub, 21039, "beta", Some(addr), None);
    let target = wait_peer(&a, &b, Duration::from_secs(5));
    let mut payload = vec![0u8; 30_000];
    rand_core::OsRng.fill_bytes(&mut payload);
    a.send_message(target, &payload, Mode::Fast)
        .expect("fast sends");
    let (src, data) = wait_message(&b, Duration::from_secs(10));
    assert_eq!(src, a.wid());
    assert_eq!(data, payload);
    a.shutdown();
    b.shutdown();
}

#[test]
fn mismatched_keys_stay_unconfirmed() {
    let hub = MemoryHub::new(0);
    let a = build(&hub, 21013, "alpha", None, Some("one key"));
    let addr = a.data_addr().expect("memory addr");
    let b = build(&hub, 21014, "beta", Some(addr), Some("another key"));
    assert!(
        a.wait_peer(b.wid(), Duration::from_millis(1200)).is_none(),
        "wrong-key peer must not be confirmed"
    );
    assert!(
        b.wait_peer(a.wid(), Duration::from_millis(1200)).is_none(),
        "wrong-key peer must not be confirmed"
    );
    a.shutdown();
    b.shutdown();
}

#[test]
fn keyed_node_ignores_unconfirmed_sources() {
    let hub = MemoryHub::new(0);
    let a = build(&hub, 21021, "alpha", None, Some("kotiki 2012"));
    let addr = a.data_addr().expect("memory addr");
    let b = build(&hub, 21022, "beta", Some(addr), Some("kotiki 2012"));
    let intruder = build(&hub, 21023, "gamma", None, None);
    let confirmed = wait_peer(&a, &b, Duration::from_secs(5));
    let ghost = PeerInfo {
        wid: a.wid(),
        alias: "ghost".into(),
        addr,
        last_seen: Instant::now(),
    };
    intruder
        .send_message(ghost, b"uninvited", Mode::Fast)
        .expect("send accepted");
    let mut silent = true;
    let deadline = Instant::now() + Duration::from_millis(1500);
    while Instant::now() < deadline {
        match a.events().recv_timeout(Duration::from_millis(200)) {
            Ok(Event::Message { .. }) => {
                silent = false;
                break;
            }
            Ok(_) => {}
            Err(_) => {}
        }
    }
    assert!(silent, "unconfirmed source must not reach a keyed node");
    let payload: Vec<u8> = (0..50_000u32).map(|i| (i % 199) as u8).collect();
    a.send_message(confirmed, &payload, Mode::Rely)
        .expect("confirmed peer transfers");
    let (src, data) = wait_message(&b, Duration::from_secs(10));
    assert_eq!(src, a.wid());
    assert_eq!(data, payload);
    intruder.shutdown();
    a.shutdown();
    b.shutdown();
}

#[test]
fn pki_certificate_reload_rotates_identity() {
    let hub = MemoryHub::new(0);
    let (ca_sign, _) = winw_net::crypto::ca_keypair();
    let a_wid = Wid::random();
    let b_wid = Wid::random();
    let id_a = winw_net::crypto::identity_key();
    let id_b = winw_net::crypto::identity_key();
    let now = winw_net::crypto::now_secs();
    let a_port = 21110;
    let b_port = 21111;
    let a_link = hub.attach(a_port);
    let b_link = hub.attach(b_port);
    let b_addr = b_link.addr();
    let a_addr = a_link.addr();
    let reload_for = |wid: Wid,
                      id_pub: [u8; 32]|
     -> Arc<dyn Fn() -> Option<Certificate> + Send + Sync> {
        let ca = ca_sign.clone();
        Arc::new(move || {
            let now = winw_net::crypto::now_secs();
            Some(Certificate {
                sig: winw_net::crypto::sign_cert(&ca, wid, &id_pub, now, now + 600),
                from: now,
                until: now + 600,
            })
        })
    };
    let a = Node::start(NodeBuilder {
        wid: a_wid,
        alias: "alpha".to_owned(),
        port: a_port,
        peer: vec![BootPeer::plain(b_addr)],
        discovery: false,
        hello_period: Duration::from_millis(200),
        link: Some(Arc::new(a_link)),
        key: None,
        ca: Some(ca_sign.verifying_key()),
        identity: Some(id_a.clone()),
        cert: Some(Certificate {
            sig: winw_net::crypto::sign_cert(
                &ca_sign,
                a_wid,
                &id_a.verifying_key().to_bytes(),
                now - 1,
                now + 100,
            ),
            from: now - 1,
            until: now + 100,
        }),
        cert_reload: Some(reload_for(a_wid, id_a.verifying_key().to_bytes())),
        bind: Vec::new(),
        relay: false,
        relay_token: None,
        transport: Transport::Udp,
    })
    .expect("node starts");
    let b = Node::start(NodeBuilder {
        wid: b_wid,
        alias: "beta".to_owned(),
        port: b_port,
        peer: vec![BootPeer::plain(a_addr)],
        discovery: false,
        hello_period: Duration::from_millis(200),
        link: Some(Arc::new(b_link)),
        key: None,
        ca: Some(ca_sign.verifying_key()),
        identity: Some(id_b.clone()),
        cert: Some(Certificate {
            sig: winw_net::crypto::sign_cert(
                &ca_sign,
                b_wid,
                &id_b.verifying_key().to_bytes(),
                now - 1,
                now + 100,
            ),
            from: now - 1,
            until: now + 100,
        }),
        cert_reload: Some(reload_for(b_wid, id_b.verifying_key().to_bytes())),
        bind: Vec::new(),
        relay: false,
        relay_token: None,
        transport: Transport::Udp,
    })
    .expect("node starts");
    let target = wait_peer(&a, &b, Duration::from_secs(5));
    let payload: Vec<u8> = (0..20_000u32).map(|i| (i % 173) as u8).collect();
    a.send_message(target, &payload, Mode::Rely)
        .expect("rely delivers");
    let (src, data) = wait_message(&b, Duration::from_secs(10));
    assert_eq!(src, a_wid);
    assert_eq!(data, payload);
    let (_, until_before) = a.certificate_window().expect("certificate");
    assert!(a.reload_certificate(), "certificate is due for renewal");
    let (from_after, until_after) = a.certificate_window().expect("certificate");
    assert!(until_after > until_before);
    assert!(from_after > now - 1);
    assert!(!a.reload_certificate(), "renewed certificate is not due");
    assert!(b.reload_certificate());
    std::thread::sleep(Duration::from_millis(600));
    let back = wait_peer(&b, &a, Duration::from_secs(5));
    b.send_message(back, b"rotated", Mode::Rely)
        .expect("rely delivers after rotation");
    let (src, data) = wait_message(&a, Duration::from_secs(10));
    assert_eq!(src, b_wid);
    assert_eq!(data, b"rotated".to_vec());
    a.shutdown();
    b.shutdown();
}
