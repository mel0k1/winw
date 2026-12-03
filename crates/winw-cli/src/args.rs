use clap::{Parser, Subcommand, ValueEnum};
use std::path::PathBuf;

pub const EPHEMERAL_PORT: u16 = 0;

#[derive(Parser)]
#[command(
    name = "winw",
    version,
    about = "tools for the WINW network stack",
    after_help = "WINW stands for Why Its Not Working"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ModeArg {
    Fast,
    Rely,
}

#[derive(Subcommand)]
pub enum Command {
    Ca {
        #[arg(long, default_value = "winw-ca.secret")]
        out: PathBuf,
    },
    Cert {
        #[arg(long)]
        ca: PathBuf,
        #[arg(long, default_value = "winw-node.state")]
        state: PathBuf,
        #[arg(long, default_value_t = 2592000)]
        ttl_secs: u64,
        #[arg(long)]
        rotate: bool,
    },
    Id {
        #[arg(long, default_value = "winw-node.state")]
        state: PathBuf,
    },
    Node {
        #[arg(long)]
        alias: Option<String>,
        #[arg(long, default_value_t = EPHEMERAL_PORT)]
        port: u16,
        #[arg(long, default_value = "winw-node.state")]
        state: PathBuf,
        #[arg(long)]
        peer: Vec<String>,
        #[arg(long, default_value_t = 3)]
        hello_secs: u64,
        #[arg(long)]
        no_discovery: bool,
        #[arg(long)]
        key: Option<String>,
        #[arg(long, conflicts_with = "key")]
        ca: Option<String>,
        #[arg(long)]
        bind: Vec<String>,
        #[arg(long)]
        relay: bool,
        #[arg(long)]
        relay_token: Option<String>,
        #[arg(long, default_value = "udp")]
        transport: String,
    },
    Ping {
        to: String,
        #[arg(long, default_value = "winw-node.state")]
        state: PathBuf,
        #[arg(long)]
        peer: Vec<String>,
        #[arg(long, default_value_t = 3000)]
        timeout_ms: u64,
        #[arg(long)]
        key: Option<String>,
        #[arg(long, conflicts_with = "key")]
        ca: Option<String>,
        #[arg(long, default_value = "udp")]
        transport: String,
        #[arg(long)]
        relay_token: Option<String>,
    },
    Send {
        to: String,
        text: String,
        #[arg(long, default_value = "rely")]
        mode: ModeArg,
        #[arg(long, default_value = "winw-node.state")]
        state: PathBuf,
        #[arg(long)]
        peer: Vec<String>,
        #[arg(long, default_value_t = 15000)]
        timeout_ms: u64,
        #[arg(long)]
        key: Option<String>,
        #[arg(long, conflicts_with = "key")]
        ca: Option<String>,
        #[arg(long, default_value = "udp")]
        transport: String,
        #[arg(long)]
        relay_token: Option<String>,
    },
    File {
        to: String,
        path: PathBuf,
        #[arg(long, default_value = "winw-node.state")]
        state: PathBuf,
        #[arg(long)]
        peer: Vec<String>,
        #[arg(long, default_value_t = 60000)]
        timeout_ms: u64,
        #[arg(long)]
        key: Option<String>,
        #[arg(long, conflicts_with = "key")]
        ca: Option<String>,
        #[arg(long, default_value = "udp")]
        transport: String,
        #[arg(long)]
        relay_token: Option<String>,
    },
    Bench {
        to: String,
        #[arg(long, default_value_t = 4)]
        megs: u64,
        #[arg(long, default_value = "rely")]
        mode: ModeArg,
        #[arg(long, default_value = "winw-node.state")]
        state: PathBuf,
        #[arg(long)]
        peer: Vec<String>,
        #[arg(long, default_value_t = 120000)]
        timeout_ms: u64,
        #[arg(long)]
        key: Option<String>,
        #[arg(long, conflicts_with = "key")]
        ca: Option<String>,
        #[arg(long, default_value = "udp")]
        transport: String,
        #[arg(long)]
        relay_token: Option<String>,
    },
    RelayToken {
        #[arg(long, default_value = "winw-node.state")]
        state: PathBuf,
        #[arg(long)]
        set: Option<String>,
        #[arg(long)]
        clear: bool,
    },
}
