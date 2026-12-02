use std::time::{Duration, Instant};

use winw_core::wid::Wid;
use winw_net::node::{Event, Mode, Node, NodeBuilder};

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
        bind: None,
        relay: false,
    })
    .expect("node a");
    let addr_a = a.data_addr().expect("bound addr");
    let b = Node::start(NodeBuilder {
        wid: Wid::random(),
        alias: "udp-b".into(),
        port: 0,
        peer: vec![addr_a],
        discovery: false,
        hello_period: Duration::from_millis(200),
        link: None,
        key: None,
        ca: None,
        identity: None,
        cert: None,
        bind: None,
        relay: false,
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
        bind: Some(bind6),
        relay: false,
    })
    .expect("v6 node a");
    let addr_a = a.data_addr().expect("bound addr");
    assert!(addr_a.is_ipv6(), "data addr must be v6");
    let b = Node::start(NodeBuilder {
        wid: Wid::random(),
        alias: "udp6-b".into(),
        port: 27812,
        peer: vec![addr_a],
        discovery: false,
        hello_period: Duration::from_millis(200),
        link: None,
        key: None,
        ca: None,
        identity: None,
        cert: None,
        bind: Some(bind6),
        relay: false,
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
fn family_mismatch_is_rejected() {
    let result = Node::start(NodeBuilder {
        wid: Wid::random(),
        alias: "mismatch".into(),
        port: 27813,
        peer: vec!["[::1]:27814".parse().expect("v6 peer")],
        discovery: false,
        hello_period: Duration::from_millis(200),
        link: None,
        key: None,
        ca: None,
        identity: None,
        cert: None,
        bind: Some("0.0.0.0".parse().expect("v4 addr")),
        relay: false,
    });
    let error = match result {
        Err(error) => error,
        Ok(_) => panic!("family mismatch must fail"),
    };
    assert!(error.to_string().contains("bind address family"));
}
