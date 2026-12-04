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

#[test]
fn two_real_nodes_over_udp() {
    let a = Node::start(NodeBuilder {
        wid: Wid::random(),
        alias: "udp-a".into(),
        port: 0,
        peer: Vec::new(),
        discovery: false,
        hello_period: Duration::from_millis(200),
        link: None,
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
    .expect("node a");
    let addr_a = a.data_addr().expect("bound addr");
    let b = Node::start(NodeBuilder {
        wid: Wid::random(),
        alias: "udp-b".into(),
        port: 0,
        peer: vec![BootPeer::plain(addr_a)],
        discovery: false,
        hello_period: Duration::from_millis(200),
        link: None,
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
    .expect("node b");
    let target = a
        .wait_peer(b.wid(), Duration::from_secs(5))
        .expect("b discovered by a");
    let rtt = a
        .ping(target.clone(), Duration::from_secs(3))
        .expect("pong");
    assert!(rtt < Duration::from_secs(2));
    let payload: Vec<u8> = (0..300_000u32).map(|i| (i % 249) as u8).collect();
    a.send_message(target, &payload, Mode::Rely)
        .expect("rely over udp");
    let (src, data) = wait_message(&b, Duration::from_secs(10));
    assert_eq!(src, a.wid());
    assert_eq!(data, payload);
    a.shutdown();
    b.shutdown();
}

#[test]
fn ipv6_loopback_peers_exchange_messages() {
    let bind6 = "::1".parse().expect("v6 addr");
    let a = Node::start(NodeBuilder {
        wid: Wid::random(),
        alias: "udp6-a".into(),
        port: 27811,
        peer: Vec::new(),
        discovery: false,
        hello_period: Duration::from_millis(200),
        link: None,
        key: None,
        ca: None,
        identity: None,
        cert: None,
        cert_reload: None,
        bind: vec![bind6],
        relay: false,
        relay_token: None,
        transport: Transport::Udp,
    })
    .expect("v6 node a");
    let addr_a = a.data_addr().expect("bound addr");
    assert!(addr_a.is_ipv6(), "data addr must be v6");
    let b = Node::start(NodeBuilder {
        wid: Wid::random(),
        alias: "udp6-b".into(),
        port: 27812,
        peer: vec![BootPeer::plain(addr_a)],
        discovery: false,
        hello_period: Duration::from_millis(200),
        link: None,
        key: None,
        ca: None,
        identity: None,
        cert: None,
        cert_reload: None,
        bind: vec![bind6],
        relay: false,
        relay_token: None,
        transport: Transport::Udp,
    })
    .expect("v6 node b");
    let target = a
        .wait_peer(b.wid(), Duration::from_secs(5))
        .expect("b discovered over ipv6");
    a.send_message(target, b"hello v6", Mode::Rely)
        .expect("rely over ipv6");
    let (src, data) = wait_message(&b, Duration::from_secs(10));
    assert_eq!(src, a.wid());
    assert_eq!(data, b"hello v6".to_vec());
    a.shutdown();
    b.shutdown();
}

#[test]
fn dual_stack_relay_bridges_families() {
    let relay = Node::start(NodeBuilder {
        wid: Wid::random(),
        alias: "dual-relay".into(),
        port: 27821,
        peer: Vec::new(),
        discovery: false,
        hello_period: Duration::from_millis(200),
        link: None,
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
    .expect("dual-stack relay starts");
    let addrs = relay.data_addrs();
    let v4 = addrs.iter().find(|addr| addr.is_ipv4()).expect("v4 addr");
    let v6 = addrs.iter().find(|addr| addr.is_ipv6()).expect("v6 addr");
    let v4_only = Node::start(NodeBuilder {
        wid: Wid::random(),
        alias: "v4-side".into(),
        port: 27822,
        peer: vec![BootPeer::plain(*v4)],
        discovery: false,
        hello_period: Duration::from_millis(200),
        link: None,
        key: None,
        ca: None,
        identity: None,
        cert: None,
        cert_reload: None,
        bind: vec!["0.0.0.0".parse().expect("v4 bind")],
        relay: false,
        relay_token: None,
        transport: Transport::Udp,
    })
    .expect("v4-only node starts");
    let v6_only = Node::start(NodeBuilder {
        wid: Wid::random(),
        alias: "v6-side".into(),
        port: 27823,
        peer: vec![BootPeer::plain(*v6)],
        discovery: false,
        hello_period: Duration::from_millis(200),
        link: None,
        key: None,
        ca: None,
        identity: None,
        cert: None,
        cert_reload: None,
        bind: vec!["::1".parse().expect("v6 bind")],
        relay: false,
        relay_token: None,
        transport: Transport::Udp,
    })
    .expect("v6-only node starts");
    let target = v4_only
        .wait_peer(v6_only.wid(), Duration::from_secs(5))
        .expect("v6 side discovered across families");
    v4_only
        .send_message(target, b"across families", Mode::Rely)
        .expect("rely across families");
    let (src, data) = wait_message(&v6_only, Duration::from_secs(10));
    assert_eq!(src, v4_only.wid());
    assert_eq!(data, b"across families".to_vec());
    v4_only.shutdown();
    v6_only.shutdown();
    relay.shutdown();
}

#[test]
fn mixed_family_peers_are_accepted() {
    let node = Node::start(NodeBuilder {
        wid: Wid::random(),
        alias: "dual".into(),
        port: 27813,
        peer: vec![
            BootPeer::plain("127.0.0.1:27814".parse().expect("v4 peer")),
            BootPeer::plain("[::1]:27814".parse().expect("v6 peer")),
        ],
        discovery: false,
        hello_period: Duration::from_millis(200),
        link: None,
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
    .expect("dual-stack node starts with mixed peers");
    let addrs = node.data_addrs();
    node.shutdown();
    assert!(!addrs.is_empty());
}
