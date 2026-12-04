use std::time::{Duration, Instant};

use winw_core::wid::Wid;
use winw_net::node::{BootPeer, Event, Mode, Node, NodeBuilder, Transport};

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

fn builder(
    alias: &str,
    port: u16,
    peer: Vec<BootPeer>,
    relay: bool,
    transport: Transport,
) -> NodeBuilder {
    NodeBuilder {
        wid: Wid::random(),
        alias: alias.to_owned(),
        port,
        peer,
        discovery: false,
        hello_period: Duration::from_millis(200),
        link: None,
        key: None,
        ca: None,
        identity: None,
        cert: None,
        cert_reload: None,
        bind: Vec::new(),
        relay,
        relay_token: None,
        transport,
    }
}

#[test]
fn both_transport_serves_udp_and_tcp_peers() {
    let a = Node::start(builder("dual-a", 0, Vec::new(), false, Transport::Both)).expect("node a");
    let addr_a = a.data_addr().expect("a addr");
    let b = Node::start(builder(
        "udp-b",
        0,
        vec![BootPeer::plain(addr_a)],
        false,
        Transport::Udp,
    ))
    .expect("udp-only peer");
    let c = Node::start(builder(
        "tcp-c",
        0,
        vec![BootPeer::plain(addr_a)],
        false,
        Transport::Tcp,
    ))
    .expect("tcp-only peer");
    let target_b = a
        .wait_peer(b.wid(), Duration::from_secs(10))
        .expect("udp peer discovered");
    let target_c = a
        .wait_peer(c.wid(), Duration::from_secs(10))
        .expect("tcp peer discovered");
    let paths_b = a.peer_paths(b.wid());
    let paths_c = a.peer_paths(c.wid());
    assert!(
        !paths_b.is_empty() && paths_b.iter().all(|path| path.transport == Transport::Udp),
        "every path to the udp-only peer must be udp, got {paths_b:?}"
    );
    assert!(
        !paths_c.is_empty() && paths_c.iter().all(|path| path.transport == Transport::Tcp),
        "every path to the tcp-only peer must be tcp, got {paths_c:?}"
    );
    let payload: Vec<u8> = (0..100_000u32).map(|i| (i % 249) as u8).collect();
    a.send_message(target_b, &payload, Mode::Rely)
        .expect("rely to the udp peer");
    let (src, data) = wait_message(&b, Duration::from_secs(10));
    assert_eq!(src, a.wid());
    assert_eq!(data, payload);
    a.send_message(target_c, &payload, Mode::Rely)
        .expect("rely to the tcp peer");
    let (src, data) = wait_message(&c, Duration::from_secs(10));
    assert_eq!(src, a.wid());
    assert_eq!(data, payload);
    a.shutdown();
    b.shutdown();
    c.shutdown();
}

#[test]
fn mixed_relay_bridges_transports() {
    let relay =
        Node::start(builder("dual-relay", 0, Vec::new(), true, Transport::Both)).expect("relay");
    let addr_relay = relay.data_addr().expect("relay addr");
    let a = Node::start(builder(
        "udp-a",
        0,
        vec![BootPeer::plain(addr_relay)],
        false,
        Transport::Udp,
    ))
    .expect("udp client");
    let b = Node::start(builder(
        "tcp-b",
        0,
        vec![BootPeer::plain(addr_relay)],
        false,
        Transport::Tcp,
    ))
    .expect("tcp client");
    let target = a
        .wait_peer(b.wid(), Duration::from_secs(10))
        .expect("clients meet through the mixed relay");
    let payload: Vec<u8> = (0..80_000u32).map(|i| (i % 251) as u8).collect();
    a.send_message(target, &payload, Mode::Rely)
        .expect("rely across the transport bridge");
    let (src, data) = wait_message(&b, Duration::from_secs(10));
    assert_eq!(src, a.wid());
    assert_eq!(data, payload);
    let back = b
        .wait_peer(a.wid(), Duration::from_secs(10))
        .expect("b knows a");
    b.send_message(back, &payload, Mode::Rely)
        .expect("rely back across the bridge");
    let (src, data) = wait_message(&a, Duration::from_secs(10));
    assert_eq!(src, b.wid());
    assert_eq!(data, payload);
    a.shutdown();
    b.shutdown();
    relay.shutdown();
}

#[test]
fn peer_scheme_hint_tcp() {
    const PORT: u16 = 28720;
    let addr_b: std::net::SocketAddr = "127.0.0.1:28720".parse().expect("b addr");
    let b = Node::start(builder("tcp-only", PORT, Vec::new(), false, Transport::Tcp))
        .expect("tcp-only listener");
    let a = Node::start(builder(
        "dual-a",
        0,
        vec![BootPeer::over(addr_b, Transport::Tcp)],
        false,
        Transport::Both,
    ))
    .expect("dual node with a hinted boot peer");
    let _ = a
        .wait_peer(b.wid(), Duration::from_secs(10))
        .expect("discovered over the hinted transport");
    let paths = a.peer_paths(b.wid());
    assert!(
        paths.iter().any(|path| path.transport == Transport::Tcp),
        "hinted tcp boot must produce a tcp path, got {paths:?}"
    );
    a.shutdown();
    b.shutdown();
}
