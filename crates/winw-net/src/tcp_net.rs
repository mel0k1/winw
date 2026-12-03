use socket2::{Domain, Protocol, Socket, Type};
use std::collections::{HashMap, VecDeque};
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crate::link::Link;
use winw_core::packet::MAX_DATAGRAM;

const FRAME_PREFIX: usize = 2;
const FRAME_MAX: usize = MAX_DATAGRAM;
const QUEUE_LIMIT: usize = 1024;

struct Conn {
    stream: Mutex<TcpStream>,
    alive: AtomicBool,
}

struct Inner {
    queue: Mutex<VecDeque<(Vec<u8>, SocketAddr)>>,
    signal: Condvar,
    conns: Mutex<HashMap<SocketAddr, Arc<Conn>>>,
    listeners: Mutex<Vec<Arc<TcpListener>>>,
    accept_thread: Mutex<Option<JoinHandle<()>>>,
    read_timeout: Mutex<Duration>,
    local: SocketAddr,
    dropped: AtomicU64,
}

#[derive(Clone)]
pub struct TcpLink {
    inner: Arc<Inner>,
}

fn stream_options(stream: &TcpStream) {
    stream.set_nodelay(true).ok();
    stream.set_nonblocking(false).ok();
}

impl TcpLink {
    pub fn bind(host: IpAddr, port: u16) -> io::Result<Self> {
        let domain = if host.is_ipv6() {
            Domain::IPV6
        } else {
            Domain::IPV4
        };
        let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
        socket.set_reuse_address(true)?;
        if host.is_ipv6() {
            socket.set_only_v6(true)?;
        }
        socket.bind(&SocketAddr::new(host, port).into())?;
        socket.listen(64)?;
        socket.set_nonblocking(true)?;
        let listener = Arc::new(TcpListener::from(socket));
        let local = listener.local_addr()?;
        let inner = Arc::new(Inner {
            queue: Mutex::new(VecDeque::new()),
            signal: Condvar::new(),
            conns: Mutex::new(HashMap::new()),
            listeners: Mutex::new(vec![listener]),
            accept_thread: Mutex::new(None),
            read_timeout: Mutex::new(Duration::from_millis(200)),
            local,
            dropped: AtomicU64::new(0),
        });
        let accept_inner = inner.clone();
        let handle = thread::spawn(move || accept_loop(accept_inner));
        *inner.accept_thread.lock().unwrap() = Some(handle);
        Ok(TcpLink { inner })
    }

    pub fn close(&self) {
        self.inner.listeners.lock().unwrap().clear();
        for (_, conn) in self.inner.conns.lock().unwrap().drain() {
            if let Ok(stream) = conn.stream.lock() {
                let _ = stream.shutdown(std::net::Shutdown::Both);
            }
            conn.alive.store(false, Ordering::Relaxed);
        }
        self.inner.signal.notify_all();
        if let Some(handle) = self.inner.accept_thread.lock().unwrap().take() {
            let _ = handle.join();
        }
    }

    pub fn dropped_frames(&self) -> u64 {
        self.inner.dropped.load(Ordering::Relaxed)
    }

    fn get_conn(&self, addr: SocketAddr) -> io::Result<Arc<Conn>> {
        {
            let conns = self.inner.conns.lock().unwrap();
            if let Some(conn) = conns.get(&addr) {
                if conn.alive.load(Ordering::Relaxed) {
                    return Ok(conn.clone());
                }
            }
        }
        let stream = TcpStream::connect(addr)?;
        stream_options(&stream);
        let conn = Arc::new(Conn {
            stream: Mutex::new(stream),
            alive: AtomicBool::new(true),
        });
        let reader_inner = self.inner.clone();
        let reader_addr = addr;
        let reader_conn = conn.clone();
        thread::spawn(move || read_loop(reader_inner, reader_addr, reader_conn));
        self.inner.conns.lock().unwrap().insert(addr, conn.clone());
        Ok(conn)
    }

    fn drop_conn(&self, addr: SocketAddr, conn: &Arc<Conn>) {
        conn.alive.store(false, Ordering::Relaxed);
        let mut conns = self.inner.conns.lock().unwrap();
        if conns
            .get(&addr)
            .is_some_and(|current| Arc::ptr_eq(current, conn))
        {
            conns.remove(&addr);
        }
    }
}

fn accept_loop(inner: Arc<Inner>) {
    loop {
        let Some(listener) = inner.listeners.lock().unwrap().first().cloned() else {
            return;
        };
        match listener.accept() {
            Ok((stream, peer)) => {
                stream_options(&stream);
                let conn = Arc::new(Conn {
                    stream: Mutex::new(stream),
                    alive: AtomicBool::new(true),
                });
                let replaced = inner.conns.lock().unwrap().insert(peer, conn.clone());
                if let Some(old) = replaced {
                    old.alive.store(false, Ordering::Relaxed);
                    if let Ok(stream) = old.stream.lock() {
                        let _ = stream.shutdown(std::net::Shutdown::Both);
                    }
                }
                let reader_inner = inner.clone();
                let reader_conn = conn.clone();
                thread::spawn(move || read_loop(reader_inner, peer, reader_conn));
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(_) => {
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    }
}

fn read_loop(inner: Arc<Inner>, addr: SocketAddr, conn: Arc<Conn>) {
    let mut stream = match conn.stream.lock() {
        Ok(stream) => match stream.try_clone() {
            Ok(clone) => clone,
            Err(_) => return,
        },
        Err(_) => return,
    };
    let mut prefix = [0u8; FRAME_PREFIX];
    loop {
        if stream.read_exact(&mut prefix).is_err() {
            break;
        }
        let len = u16::from_be_bytes(prefix) as usize;
        if len == 0 {
            continue;
        }
        if len > FRAME_MAX {
            break;
        }
        let mut frame = vec![0u8; len];
        if stream.read_exact(&mut frame).is_err() {
            break;
        }
        let mut queue = inner.queue.lock().unwrap();
        if queue.len() >= QUEUE_LIMIT {
            inner.dropped.fetch_add(1, Ordering::Relaxed);
            continue;
        }
        queue.push_back((frame, addr));
        inner.signal.notify_one();
    }
    let mut conns = inner.conns.lock().unwrap();
    if conns
        .get(&addr)
        .is_some_and(|current| Arc::ptr_eq(current, &conn))
    {
        conns.remove(&addr);
    }
    conn.alive.store(false, Ordering::Relaxed);
}

impl Link for TcpLink {
    fn send_to(&self, addr: SocketAddr, data: &[u8]) -> io::Result<()> {
        if data.is_empty() || data.len() > FRAME_MAX {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "tcp frame size out of range",
            ));
        }
        let mut frame = [0u8; FRAME_PREFIX + FRAME_MAX];
        frame[0] = (data.len() >> 8) as u8;
        frame[1] = (data.len() & 0xff) as u8;
        frame[FRAME_PREFIX..FRAME_PREFIX + data.len()].copy_from_slice(data);
        let mut attempt = 0;
        loop {
            let conn = self.get_conn(addr)?;
            let result = {
                let mut stream = conn.stream.lock().unwrap();
                stream.write_all(&frame[..FRAME_PREFIX + data.len()])
            };
            if result.is_ok() {
                return Ok(());
            }
            self.drop_conn(addr, &conn);
            attempt += 1;
            if attempt >= 2 {
                return Err(io::Error::new(
                    io::ErrorKind::NotConnected,
                    "tcp send failed after reconnect attempt",
                ));
            }
        }
    }

    fn recv_from(&self, data: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let timeout = *self.inner.read_timeout.lock().unwrap();
        let queue = self.inner.queue.lock().unwrap();
        let (queue, result) = self
            .inner
            .signal
            .wait_timeout_while(queue, timeout, |queue| queue.is_empty())
            .map_err(|_| io::Error::other("tcp queue poisoned"))?;
        let mut queue = queue;
        if result.timed_out() && queue.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "tcp recv timeout",
            ));
        }
        let Some((frame, from)) = queue.pop_front() else {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "tcp recv timeout",
            ));
        };
        let n = frame.len().min(data.len());
        data[..n].copy_from_slice(&frame[..n]);
        Ok((n, from))
    }

    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        *self.inner.read_timeout.lock().unwrap() = timeout.unwrap_or(Duration::from_secs(3600));
        Ok(())
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.inner.local)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn frames_roundtrip_between_two_links() {
        let a = TcpLink::bind(IpAddr::V4(Ipv4Addr::LOCALHOST), 0).expect("a binds");
        let b = TcpLink::bind(IpAddr::V4(Ipv4Addr::LOCALHOST), 0).expect("b binds");
        let b_addr = b.local_addr().expect("b addr");
        let payload = vec![7u8; 900];
        a.send_to(b_addr, &payload).expect("a sends");
        let mut buf = [0u8; MAX_DATAGRAM + 64];
        let (n, from) = b.recv_from(&mut buf).expect("b receives");
        assert_eq!(n, payload.len());
        assert_eq!(&buf[..n], &payload);
        assert_eq!(from.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert_ne!(from, b_addr);
        b.send_to(from, &[9u8; 64])
            .expect("b replies over the pool");
        let (n, back) = a.recv_from(&mut buf).expect("a receives the reply");
        assert_eq!(n, 64);
        assert_eq!(&buf[..n], &[9u8; 64]);
        assert_eq!(back, b_addr);
        assert!(a.send_to(b_addr, &[1u8; FRAME_MAX]).is_ok());
        assert!(a.send_to(b_addr, &[1u8; FRAME_MAX + 1]).is_err());
    }

    #[test]
    fn link_reconnects_after_peer_restart() {
        let a = TcpLink::bind(IpAddr::V4(Ipv4Addr::LOCALHOST), 0).expect("a binds");
        let port = 28677;
        let first = TcpLink::bind(IpAddr::V4(Ipv4Addr::LOCALHOST), port).expect("b1 binds");
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
        a.send_to(addr, &[1u8; 100]).expect("send to b1");
        let mut buf = [0u8; 1200];
        let (n, _) = first.recv_from(&mut buf).expect("b1 gets frame");
        assert_eq!(n, 100);
        first.close();
        let second = TcpLink::bind(IpAddr::V4(Ipv4Addr::LOCALHOST), port).expect("b2 rebinds");
        std::thread::sleep(Duration::from_millis(50));
        a.send_to(addr, &[2u8; 100]).expect("send to b2 reconnects");
        let (n, _) = second.recv_from(&mut buf).expect("b2 gets frame");
        assert_eq!(n, 100);
        second.close();
        a.close();
    }

    #[test]
    fn oversized_frames_kill_the_connection() {
        let a = TcpLink::bind(IpAddr::V4(Ipv4Addr::LOCALHOST), 0).expect("a binds");
        let b = TcpLink::bind(IpAddr::V4(Ipv4Addr::LOCALHOST), 0).expect("b binds");
        let b_addr = b.local_addr().expect("b addr");
        assert!(a.send_to(b_addr, &[0u8; FRAME_MAX + 1]).is_err());
    }
}
