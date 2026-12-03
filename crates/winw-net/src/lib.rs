pub mod crypto;
pub mod hub;
pub mod link;
pub mod node;
pub mod table;
pub mod tcp_net;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Transport {
    #[default]
    Udp,
    Tcp,
    Both,
}
