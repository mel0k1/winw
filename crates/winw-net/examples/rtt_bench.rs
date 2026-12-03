use std::collections::VecDeque;
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use winw_core::wid::Wid;
use winw_net::hub::MemoryHub;
use winw_net::link::Link;
use winw_net::node::{Event, Mode, Node, NodeBuilder};

const PAYLOAD_BYTES: usize = 4 * 1024 * 1024;
const ONE_WAY_DELAY: Duration = Duration::from_millis(10);

type DelayQueue = Arc<Mutex<VecDeque<(Instant, SocketAddr, Vec<u8>)>>>;

struct DelayedLink {
    inner: Arc<dyn Link>,
    delay: Duration,
    queue: DelayQueue,
}

impl DelayedLink {
    fn new(inner: Arc<dyn Link>, delay: Duration) -> Self {
        let queue: DelayQueue = Arc::new(Mutex::new(VecDeque::new()));
        let pump_queue = queue.clone();
        let pump_inner = inner.clone();
        std::thread::spawn(move || pump_loop(pump_queue, pump_inner));
        DelayedLink {
            inner,
            delay,
            queue,
        }
    }
}

fn pump_loop(queue: DelayQueue, inner: Arc<dyn Link>) {
    loop {
        let mut due: Vec<(SocketAddr, Vec<u8>)> = Vec::new();
        let now = Instant::now();
        {
            let mut guard = queue.lock().unwrap();
            let mut index = 0;
            while index < guard.len() {
                if guard[index].0 <= now {
                    let (_, addr, data) = guard.remove(index).expect("entry exists");
                    due.push((addr, data));
                } else {
                    index += 1;
                }
            }
        }
        for (addr, data) in due {
            let _ = inner.send_to(addr, &data);
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}

impl Link for DelayedLink {
    fn send_to(&self, addr: SocketAddr, data: &[u8]) -> io::Result<()> {
        let at = Instant::now() + self.delay;
        self.queue
            .lock()
            .unwrap()
            .push_back((at, addr, data.to_vec()));
        Ok(())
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

fn start_node(hub: &Arc<MemoryHub>, port: u16, alias: &str, peer: Option<SocketAddr>) -> Node {
    let inner: Arc<dyn Link> = Arc::new(hub.attach(port));
    Node::start(NodeBuilder {
        wid: Wid::random(),
        alias: alias.to_owned(),
        port,
        peer: peer.map(|addr| vec![addr]).unwrap_or_default(),
        discovery: false,
        hello_period: Duration::from_millis(200),
        link: Some(Arc::new(DelayedLink::new(inner, ONE_WAY_DELAY))),
        key: None,
        ca: None,
        identity: None,
        cert: None,
        bind: Vec::new(),
        relay: false,
    })
    .expect("node starts")
}

fn wait_message(node: &Node, timeout: Duration) -> Vec<u8> {
    let deadline = Instant::now() + timeout;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        match node.events().recv_timeout(left) {
            Ok(Event::Message { data, .. }) => return data,
            Ok(_) => {}
            Err(_) => panic!("message did not arrive in time"),
        }
    }
}

fn main() {
    let hub = MemoryHub::new(0);
    let a = start_node(&hub, 24001, "bench-a", None);
    let addr = a.data_addr().expect("data addr");
    let b = start_node(&hub, 24002, "bench-b", Some(addr));
    let target = a
        .wait_peer(b.wid(), Duration::from_secs(5))
        .expect("peer discovered");
    let wid = target.wid;
    let payload: Vec<u8> = (0..PAYLOAD_BYTES).map(|i| (i % 251) as u8).collect();
    for round in 1..=3 {
        let started = Instant::now();
        a.send_message(target.clone(), &payload, Mode::Rely)
            .expect("rely delivers");
        let elapsed = started.elapsed();
        let mbps = PAYLOAD_BYTES as f64 * 8.0 / elapsed.as_secs_f64() / 1_000_000.0;
        let data = wait_message(&b, Duration::from_secs(60));
        assert_eq!(data, payload);
        println!("rely round {round}: 4 MiB over a 20 ms rtt link: {elapsed:.2?} = {mbps:.1} Mbps");
        if let Some(info) = a.flow(wid) {
            let srtt = info
                .srtt
                .map(|value| format!("{:.1} ms", value.as_secs_f64() * 1000.0))
                .unwrap_or_else(|| "unknown".to_owned());
            println!("  window: {} blocks, srtt: {}", info.cwnd, srtt);
        }
    }
    b.shutdown();
    a.shutdown();
}
