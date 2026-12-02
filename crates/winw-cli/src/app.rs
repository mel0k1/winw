use std::net::SocketAddr;
use std::path::Path;
use std::time::{Duration, Instant};

use winw_core::chunk;
use winw_net::crypto;
use winw_net::node::{Mode, NetError, Node, NodeBuilder, HELLO_PERIOD};
use winw_net::table::PeerInfo;

use crate::args::{Command, ModeArg, EPHEMERAL_PORT};
use crate::common::{bench_frame, file_frame, mode_name, resolve, text_frame};
use crate::repl;
use crate::state::load_or_create;

#[derive(Debug)]
pub enum AppError {
    BadPeer(String),
    Io(String),
    TargetNotFound(String),
    Net(NetError),
    TooBig { got: usize, limit: usize },
}

impl std::fmt::Display for AppError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AppError::BadPeer(text) => write!(f, "bad --peer value {text:?}, expected ip:port"),
            AppError::Io(text) => f.write_str(text),
            AppError::TargetNotFound(target) => {
                write!(f, "peer {target} not found, is the node running?")
            }
            AppError::Net(error) => write!(f, "{error}"),
            AppError::TooBig { got, limit } => {
                write!(f, "payload is {got} bytes, the limit is {limit} bytes")
            }
        }
    }
}

impl std::error::Error for AppError {}

pub fn run(command: Command) -> Result<(), AppError> {
    match command {
        Command::Node {
            alias,
            port,
            state,
            peer,
            hello_secs,
            no_discovery,
            key,
            relay,
        } => {
            repl::run_node(repl::NodeOptions {
                alias,
                port,
                state,
                peer,
                hello_secs,
                discovery: !no_discovery,
                key: key.as_deref(),
                relay,
            });
            Ok(())
        }
        Command::Id { state } => {
            let node_state = load_or_create(&state, None);
            println!("{} {}", node_state.alias, node_state.wid);
            Ok(())
        }
        Command::Ping {
            to,
            peer,
            timeout_ms,
            key,
        } => {
            let node = spawn_node(peer.as_deref(), key.as_deref())?;
            let target = resolve_or_fail(&node, &to, timeout_ms)?;
            let (wid, alias) = (target.wid, target.alias.clone());
            let outcome = node.ping(target, Duration::from_millis(timeout_ms));
            node.shutdown();
            match outcome {
                Some(rtt) => {
                    let ms = rtt.as_secs_f64() * 1000.0;
                    println!("pong from {wid} alias={alias} rtt={ms:.1}ms");
                    Ok(())
                }
                None => Err(AppError::Net(NetError::Timeout)),
            }
        }
        Command::Send {
            to,
            text,
            mode,
            peer,
            timeout_ms,
            key,
        } => {
            let node = spawn_node(peer.as_deref(), key.as_deref())?;
            let target = resolve_or_fail(&node, &to, timeout_ms)?;
            let wid = target.wid;
            let frame = text_frame(&text);
            let net_mode = to_mode(mode);
            let sent = node.send_message(target, &frame, net_mode);
            node.shutdown();
            sent.map_err(AppError::Net)?;
            println!(
                "sent {} bytes to {wid} via {}",
                frame.len(),
                mode_name(net_mode)
            );
            Ok(())
        }
        Command::File {
            to,
            path,
            peer,
            timeout_ms,
            key,
        } => {
            let node = spawn_node(peer.as_deref(), key.as_deref())?;
            let target = resolve_or_fail(&node, &to, timeout_ms)?;
            let name = file_name(&path);
            let outcome = send_file(&node, target, &path, &name);
            node.shutdown();
            let bytes = outcome?;
            println!("file {name} sent ({bytes} bytes)");
            Ok(())
        }
        Command::Bench {
            to,
            megs,
            mode,
            peer,
            timeout_ms,
            key,
        } => {
            if megs == 0 || megs > 12 {
                return Err(AppError::Io(
                    "bench size must be between 1 and 12 MiB".into(),
                ));
            }
            let node = spawn_node(peer.as_deref(), key.as_deref())?;
            let target = resolve_or_fail(&node, &to, timeout_ms)?;
            let frame = bench_frame(megs as usize);
            let net_mode = to_mode(mode);
            let started = Instant::now();
            let sent = node.send_message(target, &frame, net_mode);
            let elapsed = started.elapsed();
            node.shutdown();
            sent.map_err(AppError::Net)?;
            let mbps = frame.len() as f64 * 8.0 / elapsed.as_secs_f64() / 1_000_000.0;
            let label = match net_mode {
                Mode::Rely => "confirmed goodput",
                Mode::Fast => "push rate, delivery not guaranteed",
            };
            println!(
                "{label}: {megs} MiB in {:.2}s = {mbps:.1} Mbps",
                elapsed.as_secs_f64()
            );
            Ok(())
        }
    }
}

fn send_file(node: &Node, target: PeerInfo, path: &Path, name: &str) -> Result<usize, AppError> {
    let content =
        std::fs::read(path).map_err(|e| AppError::Io(format!("{}: {e}", path.display())))?;
    let limit = chunk::MAX_SEGS * chunk::SEG_MAX;
    if content.len() > limit {
        node.shutdown();
        return Err(AppError::TooBig {
            got: content.len(),
            limit,
        });
    }
    let frame =
        file_frame(name, &content).ok_or_else(|| AppError::Io("file name is too long".into()))?;
    node.send_message(target, &frame, Mode::Rely)
        .map_err(AppError::Net)?;
    Ok(content.len())
}

fn to_mode(mode: ModeArg) -> Mode {
    match mode {
        ModeArg::Fast => Mode::Fast,
        ModeArg::Rely => Mode::Rely,
    }
}

fn spawn_node(peer: Option<&str>, key: Option<&str>) -> Result<Node, AppError> {
    let peer_addr = match peer {
        Some(text) => Some(
            text.parse::<SocketAddr>()
                .map_err(|_| AppError::BadPeer(text.to_owned()))?,
        ),
        None => None,
    };
    let node_state = load_or_create(Path::new("winw-node.state"), None);
    Node::start(NodeBuilder {
        wid: node_state.wid,
        alias: node_state.alias,
        port: EPHEMERAL_PORT,
        peer: peer_addr,
        discovery: false,
        hello_period: HELLO_PERIOD,
        link: None,
        key: key.map(crypto::derive_key),
        relay: false,
    })
    .map_err(|e| AppError::Io(format!("failed to start node: {e}")))
}

fn resolve_or_fail(node: &Node, target: &str, timeout_ms: u64) -> Result<PeerInfo, AppError> {
    let wait = Duration::from_millis(timeout_ms.clamp(1000, 4000));
    resolve(node, target, wait).ok_or_else(|| AppError::TargetNotFound(target.to_owned()))
}

fn file_name(path: &Path) -> String {
    path.file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".into())
}
