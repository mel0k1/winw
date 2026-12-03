use socket2::{Domain, Protocol, Socket, Type};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::time::Duration;

pub const MULTICAST_GROUP: Ipv4Addr = Ipv4Addr::new(239, 87, 87, 87);
pub const V6_MULTICAST_GROUP: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0x87, 0x8787);
pub const DISCOVERY_PORT: u16 = 38787;
pub const MULTICAST_ADDR: SocketAddr = SocketAddr::new(IpAddr::V4(MULTICAST_GROUP), DISCOVERY_PORT);

pub fn multicast_addr(is_v6: bool) -> SocketAddr {
    if is_v6 {
        SocketAddr::new(IpAddr::V6(V6_MULTICAST_GROUP), DISCOVERY_PORT)
    } else {
        MULTICAST_ADDR
    }
}

pub trait Link: Send + Sync + 'static {
    fn send_to(&self, addr: SocketAddr, data: &[u8]) -> io::Result<()>;
    fn recv_from(&self, data: &mut [u8]) -> io::Result<(usize, SocketAddr)>;
    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()>;
    fn local_addr(&self) -> io::Result<SocketAddr>;
}

pub struct UdpLink {
    socket: UdpSocket,
}

impl UdpLink {
    pub fn bind_data(host: IpAddr, port: u16) -> io::Result<Self> {
        let domain = if host.is_ipv6() {
            Domain::IPV6
        } else {
            Domain::IPV4
        };
        let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
        socket.set_reuse_address(true)?;
        if host.is_ipv6() {
            socket.set_only_v6(true)?;
        }
        socket.bind(&SocketAddr::new(host, port).into())?;
        socket.set_nonblocking(false)?;
        let socket = UdpSocket::from(socket);
        if host.is_ipv6() {
            socket.set_multicast_loop_v6(true).ok();
        } else {
            socket.set_multicast_loop_v4(true).ok();
            socket.set_multicast_ttl_v4(4).ok();
        }
        Ok(UdpLink { socket })
    }

    pub fn bind_discovery(is_v6: bool) -> io::Result<Self> {
        let domain = if is_v6 { Domain::IPV6 } else { Domain::IPV4 };
        let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
        socket.set_reuse_address(true)?;
        #[cfg(unix)]
        socket.set_reuse_port(true).ok();
        let any = if is_v6 {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), DISCOVERY_PORT)
        } else {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), DISCOVERY_PORT)
        };
        socket.bind(&any.into())?;
        socket.set_nonblocking(false)?;
        let socket = UdpSocket::from(socket);
        if is_v6 {
            socket.join_multicast_v6(&V6_MULTICAST_GROUP, 0).ok();
            socket.set_multicast_loop_v6(true).ok();
        } else {
            socket
                .join_multicast_v4(&MULTICAST_GROUP, &Ipv4Addr::UNSPECIFIED)
                .ok();
            socket.set_multicast_loop_v4(true).ok();
        }
        Ok(UdpLink { socket })
    }
}

impl Link for UdpLink {
    fn send_to(&self, addr: SocketAddr, data: &[u8]) -> io::Result<()> {
        self.socket.send_to(data, addr).map(|_| ())
    }

    fn recv_from(&self, data: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        self.socket.recv_from(data)
    }

    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.socket.set_read_timeout(timeout)
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }
}
