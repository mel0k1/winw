use std::net::SocketAddr;
use std::path::Path;
use std::time::{Duration, Instant};

use ed25519_dalek::{SigningKey, VerifyingKey};

use winw_core::chunk;
use winw_net::crypto;
use winw_net::node::{
    BootPeer, Certificate, Mode, NetError, Node, NodeBuilder, Transport, HELLO_PERIOD,
};
use winw_net::table::PeerInfo;

use crate::args::{Command, ModeArg, EPHEMERAL_PORT};
use crate::common::{bench_frame, file_frame, mode_name, resolve, text_frame};
use crate::repl;
use crate::state::{decode_hex32, encode_hex, load_or_create, save_identity};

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
        Command::Ca { out } => {
            let (ca, public) = crypto::ca_keypair();
            std::fs::write(&out, encode_hex(&ca.to_bytes())).map_err(|error| {
                AppError::Io(format!(
                    "failed to write CA secret {}: {error}",
                    out.display()
                ))
            })?;
            println!("CA public key: {}", encode_hex(&public.to_bytes()));
            println!("CA secret saved to {}", out.display());
            Ok(())
        }
        Command::Cert {
            ca,
            state,
            ttl_secs,
            rotate,
        } => {
            let secret_text = std::fs::read_to_string(&ca).map_err(|error| {
                AppError::Io(format!(
                    "failed to read CA secret {}: {error}",
                    ca.display()
                ))
            })?;
            let secret = decode_hex32(secret_text.trim())
                .ok_or_else(|| AppError::Io("CA secret file must hold 64 hex chars".into()))?;
            let ca_key = SigningKey::from_bytes(&secret);
            let node_state = load_or_create(&state, None);
            let id_secret = match node_state.id_secret {
                Some(secret) if !rotate => secret,
                _ => crypto::identity_key().to_bytes(),
            };
            let id_pub = SigningKey::from_bytes(&id_secret)
                .verifying_key()
                .to_bytes();
            let now = crypto::now_secs();
            let cert_from = now.saturating_sub(5);
            let cert_until = now.saturating_add(ttl_secs.max(60));
            let cert = crypto::sign_cert(&ca_key, node_state.wid, &id_pub, cert_from, cert_until);
            save_identity(
                &state,
                &node_state.wid,
                &node_state.alias,
                &id_secret,
                &cert,
                cert_from,
                cert_until,
            );
            let mode = if rotate {
                "rotated identity"
            } else {
                "certificate"
            };
            println!(
                "{mode} issued for {} ({}), valid {}..{} ({}s) into {}",
                node_state.wid,
                node_state.alias,
                cert_from,
                cert_until,
                cert_until - cert_from,
                state.display()
            );
            Ok(())
        }
        Command::Node {
            alias,
            port,
            state,
            peer,
            hello_secs,
            no_discovery,
            key,
            ca,
            bind,
            relay,
            relay_token,
            transport,
        } => {
            repl::run_node(repl::NodeOptions {
                alias,
                port,
                state,
                peer,
                hello_secs,
                discovery: !no_discovery,
                key: key.as_deref(),
                ca: ca.as_deref(),
                bind: bind.iter().filter_map(|text| text.parse().ok()).collect(),
                relay,
                relay_token: relay_token.as_deref(),
                transport: transport.as_str(),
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
            state,
            peer,
            timeout_ms,
            key,
            ca,
            transport,
            relay_token,
        } => {
            let node = spawn_node(
                &state,
                &peer,
                key.as_deref(),
                ca.as_deref(),
                &transport,
                relay_token.as_deref(),
            )?;
            let target = resolve_or_fail(&node, &to, timeout_ms)?;
            let (wid, alias) = (target.wid, target.alias.clone());
            let outcome = node.ping(target, Duration::from_millis(timeout_ms));
            node.shutdown();
            match outcome {
                Some(rtt) => {
                    let ms = rtt.as_secs_f64() * 1000.0;
                    println!("pong from {wid} alias={alias} rtt={ms:.1}ms");
                    for stat in node.peer_paths(wid) {
                        let rtt_note = stat
                            .rtt
                            .map(|rtt| format!("{:.1}ms", rtt.as_secs_f64() * 1000.0))
                            .unwrap_or_else(|| "unmeasured".to_owned());
                        let kind = if stat.via_gateway { "relay" } else { "direct" };
                        println!(
                            "path {} {kind} rtt={rtt_note} samples={} lost={}",
                            stat.addr, stat.samples, stat.lost
                        );
                    }
                    Ok(())
                }
                None => Err(AppError::Net(NetError::Timeout)),
            }
        }
        Command::Send {
            to,
            text,
            mode,
            state,
            peer,
            timeout_ms,
            key,
            ca,
            transport,
            relay_token,
        } => {
            let node = spawn_node(
                &state,
                &peer,
                key.as_deref(),
                ca.as_deref(),
                &transport,
                relay_token.as_deref(),
            )?;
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
            state,
            peer,
            timeout_ms,
            key,
            ca,
            transport,
            relay_token,
        } => {
            let node = spawn_node(
                &state,
                &peer,
                key.as_deref(),
                ca.as_deref(),
                &transport,
                relay_token.as_deref(),
            )?;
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
            state,
            peer,
            timeout_ms,
            key,
            ca,
            transport,
            relay_token,
        } => {
            if megs == 0 || megs > 12 {
                return Err(AppError::Io(
                    "bench size must be between 1 and 12 MiB".into(),
                ));
            }
            let node = spawn_node(
                &state,
                &peer,
                key.as_deref(),
                ca.as_deref(),
                &transport,
                relay_token.as_deref(),
            )?;
            let target = resolve_or_fail(&node, &to, timeout_ms)?;
            let warmup = bench_frame(4);
            node.send_message(target.clone(), &warmup, to_mode(mode))
                .map_err(AppError::Net)?;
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
        Command::RelayToken { state, set, clear } => {
            if set.is_some() == clear {
                return Err(AppError::Io(
                    "pass exactly one of --set <hex> or --clear".into(),
                ));
            }
            let node_state = load_or_create(&state, None);
            let token = match set {
                Some(text) => match parse_token_hex(&text) {
                    Some(token) => Some(token),
                    None => {
                        return Err(AppError::Io("--set expects 32 hex chars (16 bytes)".into()))
                    }
                },
                None => None,
            };
            crate::state::set_relay_token(&state, token);
            match token {
                Some(_) => println!("relay token stored for {}", node_state.wid),
                None => println!("relay token cleared for {}", node_state.wid),
            }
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

pub fn parse_transport(text: &str) -> Transport {
    match text {
        "tcp" => Transport::Tcp,
        "both" => Transport::Both,
        other => {
            if other != "udp" {
                eprintln!("unknown --transport {other:?}, using udp");
            }
            Transport::Udp
        }
    }
}

pub fn parse_token_hex(text: &str) -> Option<[u8; winw_net::crypto::RELAY_TOKEN_LEN]> {
    let bytes = crate::state::decode_hex(text.trim());
    let bytes = bytes?;
    if bytes.len() != winw_net::crypto::RELAY_TOKEN_LEN {
        return None;
    }
    let mut out = [0u8; winw_net::crypto::RELAY_TOKEN_LEN];
    out.copy_from_slice(&bytes);
    Some(out)
}

pub fn parse_boot_peer(text: &str) -> Result<BootPeer, AppError> {
    let (transport, rest) = if let Some(rest) = text.strip_prefix("tcp:") {
        (Some(Transport::Tcp), rest)
    } else if let Some(rest) = text.strip_prefix("udp:") {
        (Some(Transport::Udp), rest)
    } else {
        (None, text)
    };
    let addr = rest
        .parse::<SocketAddr>()
        .map_err(|_| AppError::BadPeer(text.to_owned()))?;
    Ok(match transport {
        Some(transport) => BootPeer::over(addr, transport),
        None => BootPeer::plain(addr),
    })
}

fn spawn_node(
    state: &Path,
    peer: &[String],
    key: Option<&str>,
    ca: Option<&str>,
    transport: &str,
    relay_token: Option<&str>,
) -> Result<Node, AppError> {
    let mut peer_addrs = Vec::new();
    for text in peer {
        peer_addrs.push(parse_boot_peer(text)?);
    }
    let node_state = load_or_create(state, None);
    let pki = pki_parts(ca, &node_state)?;
    let token = match relay_token {
        Some(text) => match parse_token_hex(text) {
            Some(token) => Some(token),
            None => {
                return Err(AppError::Io(
                    "--relay-token expects 32 hex chars (16 bytes)".into(),
                ))
            }
        },
        None => node_state.relay_token,
    };
    let cert_reload: Option<winw_net::node::CertReload> = pki.ca.map(|_| {
        let path = state.to_path_buf();
        let reload: winw_net::node::CertReload =
            std::sync::Arc::new(move || crate::state::load_cert(&path));
        reload
    });
    Node::start(NodeBuilder {
        wid: node_state.wid,
        alias: node_state.alias,
        port: EPHEMERAL_PORT,
        peer: peer_addrs,
        discovery: false,
        hello_period: HELLO_PERIOD,
        link: None,
        key: key.map(crypto::derive_key),
        ca: pki.ca,
        identity: pki.identity,
        cert: pki.cert,
        cert_reload,
        bind: Vec::new(),
        relay: false,
        relay_token: token,
        transport: parse_transport(transport),
    })
    .map_err(|e| AppError::Io(format!("failed to start node: {e}")))
}

pub struct PkiParts {
    pub ca: Option<VerifyingKey>,
    pub identity: Option<SigningKey>,
    pub cert: Option<Certificate>,
}

pub fn pki_parts(
    ca: Option<&str>,
    node_state: &crate::state::NodeState,
) -> Result<PkiParts, AppError> {
    let Some(text) = ca else {
        return Ok(PkiParts {
            ca: None,
            identity: None,
            cert: None,
        });
    };
    let bytes = decode_hex32(text)
        .ok_or_else(|| AppError::Io("--ca expects 64 hex chars of the CA public key".into()))?;
    let ca_key = VerifyingKey::from_bytes(&bytes)
        .map_err(|_| AppError::Io("--ca hex does not decode to an ed25519 key".into()))?;
    let Some(secret) = node_state.id_secret else {
        return Err(AppError::Io(
            "PKI mode needs a node identity, run `winw cert --ca <secret file>` first".into(),
        ));
    };
    let Some(cert) = node_state.cert else {
        return Err(AppError::Io(
            "PKI mode needs a certificate, run `winw cert --ca <secret file>` first".into(),
        ));
    };
    let Some(cert_from) = node_state.cert_from else {
        return Err(AppError::Io(
            "state file predates short-lived certificates, run `winw cert --ca <secret file>` again".into(),
        ));
    };
    let Some(cert_until) = node_state.cert_until else {
        return Err(AppError::Io(
            "state file predates short-lived certificates, run `winw cert --ca <secret file>` again".into(),
        ));
    };
    let now = crypto::now_secs();
    if now > cert_until.saturating_add(crypto::CERT_GRACE_SECS) {
        return Err(AppError::Io(format!(
            "certificate expired at {cert_until}, run `winw cert --ca <secret file>` to reissue"
        )));
    }
    if now + 86400 > cert_until {
        eprintln!(
            "warning: certificate expires in {} seconds, reissue with `winw cert` before it lapses",
            cert_until.saturating_sub(now)
        );
    }
    Ok(PkiParts {
        ca: Some(ca_key),
        identity: Some(SigningKey::from_bytes(&secret)),
        cert: Some(Certificate {
            sig: cert,
            from: cert_from,
            until: cert_until,
        }),
    })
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn boot_peer_scheme_parsing() {
        let plain = parse_boot_peer("127.0.0.1:4001").expect("plain parses");
        assert_eq!(plain.addr.port(), 4001);
        assert!(plain.transport.is_none());
        let hinted = parse_boot_peer("tcp:[::1]:4001").expect("tcp hint parses");
        assert_eq!(hinted.transport, Some(Transport::Tcp));
        assert_eq!(hinted.addr.port(), 4001);
        let udp = parse_boot_peer("udp:127.0.0.1:4001").expect("udp hint parses");
        assert_eq!(udp.transport, Some(Transport::Udp));
        assert!(parse_boot_peer("nonsense").is_err());
        assert_eq!(parse_transport("both"), Transport::Both);
        assert_eq!(parse_transport("tcp"), Transport::Tcp);
        assert_eq!(parse_transport("udp"), Transport::Udp);
    }
}
