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

fn builder(alias: &str, port: u16, peer: Vec<BootPeer>, relay: bool) -> NodeBuilder {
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
        transport: Transport::Tcp,
    }
}

#[test]
fn two_real_nodes_over_tcp() {
    let a = Node::start(builder("tcp-a", 0, Vec::new(), false)).expect("node a");
    let addr_a = a.data_addr().expect("bound addr");
    assert!(addr_a.port() != 0, "tcp listener must report its real port");
    let b = Node::start(builder("tcp-b", 0, vec![BootPeer::plain(addr_a)], false)).expect("node b");
    let target = a
        .wait_peer(b.wid(), Duration::from_secs(5))
        .expect("b discovered by a");
    let rtt = a
        .ping(target.clone(), Duration::from_secs(3))
        .expect("pong");
    assert!(rtt < Duration::from_secs(2));
    let payload: Vec<u8> = (0..300_000u32).map(|i| (i % 249) as u8).collect();
    a.send_message(target.clone(), &payload, Mode::Rely)
        .expect("rely over tcp");
    let (src, data) = wait_message(&b, Duration::from_secs(10));
    assert_eq!(src, a.wid());
    assert_eq!(data, payload);
    let fast = b
        .wait_peer(a.wid(), Duration::from_secs(5))
        .expect("a discovered by b");
    b.send_message(fast, &payload, Mode::Fast)
        .expect("fast over tcp");
    let (src, data) = wait_message(&a, Duration::from_secs(10));
    assert_eq!(src, b.wid());
    assert_eq!(data, payload);
    a.shutdown();
    b.shutdown();
}

#[test]
fn tcp_relay_forwards_between_clients() {
    let relay = Node::start(builder("tcp-relay", 0, Vec::new(), true)).expect("relay");
    let addr_relay = relay.data_addr().expect("relay addr");
    let a = Node::start(builder(
        "tcp-a",
        0,
        vec![BootPeer::plain(addr_relay)],
        false,
    ))
    .expect("node a");
    let b = Node::start(builder(
        "tcp-b",
        0,
        vec![BootPeer::plain(addr_relay)],
        false,
    ))
    .expect("node b");
    let target = a
        .wait_peer(b.wid(), Duration::from_secs(5))
        .expect("b meets a through the tcp relay");
    let payload: Vec<u8> = (0..150_000u32).map(|i| (i % 251) as u8).collect();
    a.send_message(target, &payload, Mode::Rely)
        .expect("rely through tcp relay");
    let (src, data) = wait_message(&b, Duration::from_secs(10));
    assert_eq!(src, a.wid());
    assert_eq!(data, payload);
    a.shutdown();
    b.shutdown();
    relay.shutdown();
}

#[test]
fn tcp_reconnects_after_peer_restart() {
    const PORT: u16 = 28601;
    let addr: std::net::SocketAddr = "127.0.0.1:28601".parse().expect("fixed addr");
    let a = Node::start(builder("tcp-a", 0, vec![BootPeer::plain(addr)], false)).expect("node a");
    let first = Node::start(builder("tcp-b1", PORT, Vec::new(), false)).expect("node b1");
    let learned = a
        .wait_peer(first.wid(), Duration::from_secs(5))
        .expect("b1 discovered");
    assert_eq!(learned.addr.port(), PORT);
    first.shutdown();
    let second = Node::start(builder("tcp-b2", PORT, Vec::new(), false)).expect("node b2");
    std::thread::sleep(Duration::from_millis(700));
    let target = a
        .wait_peer(second.wid(), Duration::from_secs(10))
        .expect("b2 discovered after b1 died");
    let payload: Vec<u8> = (0..40_000u32).map(|i| (i % 253) as u8).collect();
    a.send_message(target, &payload, Mode::Rely)
        .expect("rely to the restarted peer");
    let (src, data) = wait_message(&second, Duration::from_secs(10));
    assert_eq!(src, a.wid());
    assert_eq!(data, payload);
    a.shutdown();
    second.shutdown();
}

#[test]
fn tcp_ipv6_nodes_exchange_messages() {
    let bind6 = vec!["::1".parse().expect("v6 addr")];
    let mut b_builder = builder("tcp-b6", 0, Vec::new(), false);
    b_builder.bind = bind6.clone();
    let b = Node::start(b_builder).expect("node b");
    let addr_b = b.data_addr().expect("v6 addr");
    assert!(addr_b.is_ipv6(), "tcp listener must be v6");
    let mut a_builder = builder("tcp-a6", 0, vec![BootPeer::plain(addr_b)], false);
    a_builder.bind = bind6;
    let a = Node::start(a_builder).expect("node a");
    let target = a
        .wait_peer(b.wid(), Duration::from_secs(5))
        .expect("v6 discovery");
    let payload: Vec<u8> = (0..60_000u32).map(|i| (i % 247) as u8).collect();
    a.send_message(target, &payload, Mode::Rely)
        .expect("rely over v6 tcp");
    let (src, data) = wait_message(&b, Duration::from_secs(10));
    assert_eq!(src, a.wid());
    assert_eq!(data, payload);
    a.shutdown();
    b.shutdown();
}
