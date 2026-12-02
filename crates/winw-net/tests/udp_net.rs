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
