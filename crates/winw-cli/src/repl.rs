use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::mpsc::{channel, RecvTimeoutError};
use std::time::Duration;

use winw_core::chunk;
use winw_net::node::{CertReload, Event, Mode, Node, NodeBuilder};

use crate::common::{bench_frame, file_frame, resolve, text_frame};
use crate::state::load_or_create;

pub struct NodeOptions<'a> {
    pub alias: Option<String>,
    pub port: u16,
    pub state: PathBuf,
    pub peer: Vec<String>,
    pub hello_secs: u64,
    pub discovery: bool,
    pub key: Option<&'a str>,
    pub ca: Option<&'a str>,
    pub bind: Vec<std::net::IpAddr>,
    pub relay: bool,
    pub relay_token: Option<&'a str>,
    pub transport: &'a str,
}

pub fn run_node(options: NodeOptions<'_>) {
    let NodeOptions {
        alias,
        port,
        state,
        peer,
        hello_secs,
        discovery,
        key,
        ca,
        bind,
        relay,
        relay_token,
        transport,
    } = options;
    let node_state = load_or_create(&state, alias.as_deref());
    let mut peer_addrs = Vec::new();
    for text in &peer {
        match crate::app::parse_boot_peer(text) {
            Ok(peer) => peer_addrs.push(peer),
            Err(_) => {
                eprintln!("ignoring bad --peer value {text:?}, expected ip:port or tcp:ip:port")
            }
        }
    }
    let pki = match crate::app::pki_parts(ca, &node_state) {
        Ok(pki) => pki,
        Err(error) => {
            eprintln!("{error}");
            std::process::exit(1);
        }
    };
    let transport = crate::app::parse_transport(transport);
    let cert_reload: Option<CertReload> = if pki.ca.is_some() {
        let path = state.clone();
        Some(Arc::new(move || crate::state::load_cert(&path)))
    } else {
        None
    };
    let mut builder = NodeBuilder {
        wid: node_state.wid,
        alias: node_state.alias,
        port,
        peer: peer_addrs,
        discovery,
        hello_period: Duration::from_secs(hello_secs.max(1)),
        link: None,
        key: key.map(winw_net::crypto::derive_key),
        ca: pki.ca,
        identity: pki.identity,
        cert: pki.cert,
        cert_reload,
        bind,
        relay,
        relay_token: parse_relay_token(relay_token).or(node_state.relay_token),
        transport,
    };
    let encrypted = builder.key.is_some() || builder.ca.is_some();
    let discovery_enabled = builder.discovery;
    let boots = builder.peer.clone();
    let node = match Node::start(clone_builder(&builder)) {
        Ok(node) => node,
        Err(first_error) if discovery => {
            eprintln!(
                "multicast discovery unavailable ({first_error}), continuing with unicast only"
            );
            builder.discovery = false;
            match Node::start(builder) {
                Ok(node) => node,
                Err(error) => {
                    eprintln!("failed to start node: {error}");
                    std::process::exit(1);
                }
            }
        }
        Err(error) => {
            eprintln!("failed to start node: {error}");
            std::process::exit(1);
        }
    };
    println!("WINW node ready");
    println!("  alias: {}", node.alias());
    println!("  wid:   {}", node.wid());
    for addr in node.data_addrs() {
        println!("  data:  {addr}");
    }
    println!(
        "  discovery: {}",
        if discovery_enabled {
            "multicast 239.87.87.87:38787"
        } else {
            "off"
        }
    );
    println!(
        "  encryption: {}",
        if encrypted {
            "xchacha20-poly1305 on"
        } else {
            "off"
        }
    );
    for peer in &boots {
        match peer.transport {
            Some(transport) => println!("  bootstrap peer: {} over {transport:?}", peer.addr),
            None => println!("  bootstrap peer: {} over udp+tcp", peer.addr),
        }
    }
    println!("type help for commands");
    let (line_tx, line_rx) = channel::<String>();
    std::thread::spawn(move || {
        let stdin = io::stdin();
        let mut buf = String::new();
        loop {
            match stdin.read_line(&mut buf) {
                Ok(0) => break,
                Ok(_) => {
                    if line_tx.send(buf.trim_end().to_owned()).is_err() {
                        break;
                    }
                    buf.clear();
                }
                Err(_) => break,
            }
        }
    });
    loop {
        match node.events().recv_timeout(Duration::from_millis(150)) {
            Ok(Event::Message { src, data }) => handle_message(&node, src, data),
            Ok(Event::PeerUp { wid, alias }) => println!("[+] {alias} ({wid})"),
            Ok(Event::PeerDown { wid }) => println!("[-] {wid} left"),
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }
        while let Ok(line) = line_rx.try_recv() {
            if !exec_command(&node, &line) {
                node.shutdown();
                return;
            }
        }
    }
    node.shutdown();
}

fn clone_builder(builder: &NodeBuilder) -> NodeBuilder {
    NodeBuilder {
        wid: builder.wid,
        alias: builder.alias.clone(),
        port: builder.port,
        peer: builder.peer.clone(),
        discovery: builder.discovery,
        hello_period: builder.hello_period,
        link: None,
        key: builder.key,
        ca: builder.ca,
        identity: builder.identity.clone(),
        cert: builder.cert,
        cert_reload: builder.cert_reload.clone(),
        bind: builder.bind.clone(),
        relay: builder.relay,
        relay_token: builder.relay_token,
        transport: builder.transport,
    }
}

fn parse_relay_token(text: Option<&str>) -> Option<[u8; winw_net::crypto::RELAY_TOKEN_LEN]> {
    let text = text?;
    let bytes: Vec<u8> = (0..text.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&text[index..index + 2], 16))
        .collect::<Result<_, _>>()
        .ok()?;
    if bytes.len() != winw_net::crypto::RELAY_TOKEN_LEN {
        return None;
    }
    let mut token = [0u8; winw_net::crypto::RELAY_TOKEN_LEN];
    token.copy_from_slice(&bytes);
    Some(token)
}

fn handle_message(node: &Node, src: winw_core::wid::Wid, data: Vec<u8>) {
    let label = node
        .peer(src)
        .map(|peer| peer.alias)
        .unwrap_or_else(|| src.encode());
    match data.first() {
        Some(b'T') => {
            let text = String::from_utf8_lossy(&data[1..]);
            println!("[{label}] {text}");
        }
        Some(b'F') => {
            if data.len() >= 2 {
                let name_len = data[1] as usize;
                if data.len() >= 2 + name_len {
                    let name = String::from_utf8_lossy(&data[2..2 + name_len]).into_owned();
                    let content = &data[2 + name_len..];
                    match save_file(&name, content) {
                        Ok(path) => {
                            println!("[{label}] file {name} saved ({} bytes)", content.len());
                            let _ = path;
                        }
                        Err(error) => println!("[{label}] file {name} failed: {error}"),
                    }
                }
            }
        }
        Some(b'B') => println!(
            "[{label}] bench payload received ({} bytes)",
            data.len() - 1
        ),
        _ => println!("[{label}] {}", String::from_utf8_lossy(&data)),
    }
}

fn save_file(name: &str, content: &[u8]) -> io::Result<PathBuf> {
    let dir = Path::new("winw-files");
    fs::create_dir_all(dir)?;
    let safe = Path::new(name)
        .file_name()
        .map(|part| part.to_owned())
        .unwrap_or_default();
    let path = dir.join(safe);
    fs::write(&path, content)?;
    Ok(path)
}

fn exec_command(node: &Node, line: &str) -> bool {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return true;
    }
    let mut parts = trimmed.splitn(2, char::is_whitespace);
    let cmd = parts.next().unwrap_or("");
    let rest = parts.next().unwrap_or("").trim();
    match cmd {
        "who" => {
            let peers = node.peers();
            if peers.is_empty() {
                println!("no peers yet, waiting for hello packets");
            }
            for peer in peers {
                println!(
                    "{} {} {} age={}s",
                    peer.wid,
                    peer.alias,
                    peer.addr,
                    peer.age_secs()
                );
            }
        }
        "send" | "sendf" => {
            let mut split = rest.splitn(2, char::is_whitespace);
            let to = split.next().unwrap_or("").trim();
            let text = split.next().unwrap_or("");
            if to.is_empty() || text.is_empty() {
                println!("usage: {cmd} <to> <text>");
                return true;
            }
            let mode = if cmd == "send" {
                Mode::Rely
            } else {
                Mode::Fast
            };
            match resolve(node, to, Duration::from_secs(2)) {
                Some(peer) => {
                    let frame = text_frame(text);
                    let wid = peer.wid;
                    match node.send_message(peer, &frame, mode) {
                        Ok(()) => println!("sent to {wid}"),
                        Err(error) => println!("send failed: {error}"),
                    }
                }
                None => println!("peer {to} not found, try who"),
            }
        }
        "file" => {
            let mut split = rest.splitn(2, char::is_whitespace);
            let to = split.next().unwrap_or("").trim();
            let path_text = split.next().unwrap_or("").trim();
            if to.is_empty() || path_text.is_empty() {
                println!("usage: file <to> <path>");
                return true;
            }
            match resolve(node, to, Duration::from_secs(2)) {
                Some(peer) => match fs::read(path_text) {
                    Ok(content) => {
                        let limit = chunk::MAX_SEGS * chunk::SEG_MAX;
                        if content.len() > limit {
                            println!(
                                "file is {} bytes, the limit is {limit} bytes",
                                content.len()
                            );
                        } else {
                            let name = Path::new(path_text)
                                .file_name()
                                .map(|part| part.to_string_lossy().into_owned())
                                .unwrap_or_else(|| "file".into());
                            match file_frame(&name, &content) {
                                Some(frame) => {
                                    let wid = peer.wid;
                                    match node.send_message(peer, &frame, Mode::Rely) {
                                        Ok(()) => println!("file {name} sent to {wid}"),
                                        Err(error) => println!("send failed: {error}"),
                                    }
                                }
                                None => println!("file name is too long"),
                            }
                        }
                    }
                    Err(error) => println!("cannot read {path_text}: {error}"),
                },
                None => println!("peer {to} not found, try who"),
            }
        }
        "ping" => {
            let to = rest.trim();
            if to.is_empty() {
                println!("usage: ping <to>");
                return true;
            }
            match resolve(node, to, Duration::from_secs(2)) {
                Some(peer) => match node.ping(peer, Duration::from_secs(3)) {
                    Some(rtt) => {
                        let ms = rtt.as_secs_f64() * 1000.0;
                        println!("pong rtt={ms:.1}ms");
                    }
                    None => println!("no pong"),
                },
                None => println!("peer {to} not found, try who"),
            }
        }
        "bench" => {
            let mut split = rest.split_whitespace();
            let to = split.next().unwrap_or("").trim();
            let megs: usize = split.next().and_then(|v| v.parse().ok()).unwrap_or(4);
            if to.is_empty() {
                println!("usage: bench <to> [MiB]");
                return true;
            }
            if megs == 0 || megs > 12 {
                println!("bench size must be between 1 and 12 MiB");
                return true;
            }
            match resolve(node, to, Duration::from_secs(2)) {
                Some(peer) => {
                    let frame = bench_frame(megs);
                    let started = std::time::Instant::now();
                    match node.send_message(peer, &frame, Mode::Rely) {
                        Ok(()) => {
                            let elapsed = started.elapsed();
                            let mbps =
                                frame.len() as f64 * 8.0 / elapsed.as_secs_f64() / 1_000_000.0;
                            println!(
                                "confirmed goodput: {megs} MiB in {:.2}s = {mbps:.1} Mbps",
                                elapsed.as_secs_f64()
                            );
                        }
                        Err(error) => println!("bench failed: {error}"),
                    }
                }
                None => println!("peer {to} not found, try who"),
            }
        }
        "stats" => {
            let (tx, rx) = node.stats();
            println!("tx {tx} bytes, rx {rx} bytes");
        }
        "help" => print_help(),
        "quit" | "exit" => return false,
        other => println!("unknown command: {other} (try help)"),
    }
    true
}

fn print_help() {
    println!("commands:");
    println!("  who                 list known peers");
    println!("  send <to> <text>    reliable message");
    println!("  sendf <to> <text>   fast message, no delivery guarantee");
    println!("  file <to> <path>    send a file (up to 16 MiB)");
    println!("  ping <to>           measure round trip");
    println!("  bench <to> [MiB]    push data and print speed");
    println!("  stats               bytes sent and received");
    println!("  quit                leave");
}
