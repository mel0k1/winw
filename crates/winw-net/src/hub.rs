use crate::link::{Link, MULTICAST_GROUP};
use std::collections::VecDeque;
use std::io::{self, ErrorKind};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

struct Member {
    addr: SocketAddr,
    queue: DeliveryQueue,
}

type DeliveryQueue = Arc<Mutex<VecDeque<(SocketAddr, Vec<u8>)>>>;

pub struct MemoryHub {
    members: Mutex<Vec<Member>>,
    loss_percent: u8,
    rng: Mutex<u64>,
    delivered: AtomicU64,
}

impl MemoryHub {
    pub fn new(loss_percent: u8) -> Arc<Self> {
        Arc::new(MemoryHub {
            members: Mutex::new(Vec::new()),
            loss_percent,
            rng: Mutex::new(0x9e37_79b9_7f4a_7c15),
            delivered: AtomicU64::new(0),
        })
    }

    pub fn attach(self: &Arc<Self>, port: u16) -> MemoryLink {
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let queue = Arc::new(Mutex::new(VecDeque::new()));
        self.members.lock().unwrap().push(Member {
            addr,
            queue: queue.clone(),
        });
        MemoryLink {
            hub: self.clone(),
            addr,
            queue,
        }
    }

    pub fn deliveries(&self) -> u64 {
        self.delivered.load(Ordering::Relaxed)
    }

    fn deliver(&self, from: SocketAddr, to: SocketAddr, data: &[u8]) {
        if self.loss_percent > 0 {
            let mut rng = self.rng.lock().unwrap();
            *rng ^= *rng << 13;
            *rng ^= *rng >> 7;
            *rng ^= *rng << 17;
            if (*rng >> 33) % 100 < self.loss_percent as u64 {
                return;
            }
        }
        if to.ip() == MULTICAST_GROUP {
            let members = self.members.lock().unwrap();
            for member in members.iter() {
                if member.addr == from {
                    continue;
                }
                member
                    .queue
                    .lock()
                    .unwrap()
                    .push_back((from, data.to_vec()));
                self.delivered.fetch_add(1, Ordering::Relaxed);
            }
            return;
        }
        let members = self.members.lock().unwrap();
        for member in members.iter() {
            if member.addr == to {
                member
                    .queue
                    .lock()
                    .unwrap()
                    .push_back((from, data.to_vec()));
                self.delivered.fetch_add(1, Ordering::Relaxed);
                return;
            }
        }
    }
}

pub struct MemoryLink {
    hub: Arc<MemoryHub>,
    addr: SocketAddr,
    queue: DeliveryQueue,
}

impl MemoryLink {
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }
}

impl Link for MemoryLink {
    fn send_to(&self, addr: SocketAddr, data: &[u8]) -> io::Result<()> {
        self.hub.deliver(self.addr, addr, data);
        Ok(())
    }

    fn recv_from(&self, data: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let item = self.queue.lock().unwrap().pop_front();
        match item {
            Some((from, payload)) => {
                let len = payload.len().min(data.len());
                data[..len].copy_from_slice(&payload[..len]);
                Ok((len, from))
            }
            None => Err(io::Error::new(ErrorKind::WouldBlock, "empty queue")),
        }
    }

    fn set_read_timeout(&self, _timeout: Option<Duration>) -> io::Result<()> {
        Ok(())
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.addr)
    }
}
