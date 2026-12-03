pub mod crypto;
pub mod hub;
pub mod link;
pub mod node;
pub mod table;
pub mod tcp_net;

/// Wire transport of one link. `Both` is a builder-level choice: the node
/// binds UDP and TCP sockets together and picks per peer address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Transport {
    #[default]
    Udp,
    Tcp,
    Both,
}
