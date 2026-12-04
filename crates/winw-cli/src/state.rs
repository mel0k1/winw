use std::fs;
use std::path::Path;

use winw_core::packet::ALIAS_MAX;
use winw_core::wid::Wid;
use winw_net::crypto::RELAY_TOKEN_LEN;

pub struct NodeState {
    pub wid: Wid,
    pub alias: String,
    pub id_secret: Option<[u8; 32]>,
    pub cert: Option<[u8; 64]>,
    pub cert_from: Option<u64>,
    pub cert_until: Option<u64>,
    pub relay_token: Option<[u8; RELAY_TOKEN_LEN]>,
}

const TOKEN_PREFIX: &str = "token:";

pub fn load_or_create(path: &Path, alias_override: Option<&str>) -> NodeState {
    if let Ok(text) = fs::read_to_string(path) {
        let mut lines = text.lines();
        if let Some(encoded) = lines.next() {
            if let Ok(wid) = Wid::decode(encoded.trim()) {
                let stored = lines.next().unwrap_or("").trim();
                let alias = clean_alias(alias_override.unwrap_or(stored), &wid);
                let id_secret = lines.next().and_then(|line| decode_hex32(line.trim()));
                let cert = lines.next().and_then(|line| decode_hex64(line.trim()));
                let cert_from = lines.next().and_then(|line| decode_hex_u64(line.trim()));
                let cert_until = lines.next().and_then(|line| decode_hex_u64(line.trim()));
                let relay_token = decode_token(&text);
                if alias_override.is_some() {
                    write_state(
                        path,
                        &wid,
                        &alias,
                        id_secret.as_ref(),
                        cert.as_ref(),
                        cert_from,
                        cert_until,
                    );
                }
                return NodeState {
                    wid,
                    alias,
                    id_secret,
                    cert,
                    cert_from,
                    cert_until,
                    relay_token,
                };
            }
        }
    }
    let wid = Wid::random();
    let alias = clean_alias(alias_override.unwrap_or(""), &wid);
    write_state(path, &wid, &alias, None, None, None, None);
    NodeState {
        wid,
        alias,
        id_secret: None,
        cert: None,
        cert_from: None,
        cert_until: None,
        relay_token: None,
    }
}

pub fn load_cert(path: &Path) -> Option<winw_net::node::Certificate> {
    let text = fs::read_to_string(path).ok()?;
    let mut lines = text.lines();
    lines.next()?;
    lines.next()?;
    let sig = lines.next().and_then(|line| decode_hex64(line.trim()))?;
    let from = lines.next().and_then(|line| decode_hex_u64(line.trim()))?;
    let until = lines.next().and_then(|line| decode_hex_u64(line.trim()))?;
    Some(winw_net::node::Certificate { sig, from, until })
}

pub fn set_relay_token(path: &Path, token: Option<[u8; RELAY_TOKEN_LEN]>) {
    let text = fs::read_to_string(path).unwrap_or_default();
    let kept: Vec<&str> = text
        .lines()
        .filter(|line| !line.trim().starts_with(TOKEN_PREFIX))
        .collect();
    let mut out = kept.join("\n");
    if !out.is_empty() {
        out.push('\n');
    }
    if let Some(token) = token {
        out.push_str(TOKEN_PREFIX);
        out.push_str(&encode_hex(&token));
        out.push('\n');
    }
    let _ = fs::write(path, out);
}

fn decode_token(text: &str) -> Option<[u8; RELAY_TOKEN_LEN]> {
    let line = text
        .lines()
        .find_map(|line| line.trim().strip_prefix(TOKEN_PREFIX))?;
    let bytes = decode_hex(line.trim())?;
    if bytes.len() != RELAY_TOKEN_LEN {
        return None;
    }
    let mut out = [0u8; RELAY_TOKEN_LEN];
    out.copy_from_slice(&bytes);
    Some(out)
}

#[allow(clippy::too_many_arguments)]
pub fn save_identity(
    path: &Path,
    wid: &Wid,
    alias: &str,
    id_secret: &[u8; 32],
    cert: &[u8; 64],
    cert_from: u64,
    cert_until: u64,
) {
    write_state(
        path,
        wid,
        alias,
        Some(id_secret),
        Some(cert),
        Some(cert_from),
        Some(cert_until),
    );
}

fn clean_alias(alias: &str, wid: &Wid) -> String {
    let trimmed = alias.trim();
    if trimmed.is_empty() {
        wid.encode().to_lowercase()
    } else {
        trimmed.chars().take(ALIAS_MAX).collect()
    }
}

fn write_state(
    path: &Path,
    wid: &Wid,
    alias: &str,
    id_secret: Option<&[u8; 32]>,
    cert: Option<&[u8; 64]>,
    cert_from: Option<u64>,
    cert_until: Option<u64>,
) {
    let mut text = format!("{}\n{}\n", wid.encode(), alias);
    if let Some(secret) = id_secret {
        text.push_str(&encode_hex(secret));
        text.push('\n');
        if let Some(cert) = cert {
            text.push_str(&encode_hex(cert));
            text.push('\n');
            if let Some(from) = cert_from {
                text.push_str(&encode_hex(&from.to_be_bytes()));
                text.push('\n');
                if let Some(until) = cert_until {
                    text.push_str(&encode_hex(&until.to_be_bytes()));
                    text.push('\n');
                }
            }
        }
    }
    let _ = fs::write(path, text);
}

pub fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

pub fn decode_hex32(text: &str) -> Option<[u8; 32]> {
    let bytes = decode_hex(text)?;
    if bytes.len() != 32 {
        return None;
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Some(out)
}

pub fn decode_hex_u64(text: &str) -> Option<u64> {
    let bytes = decode_hex(text)?;
    if bytes.len() != 8 {
        return None;
    }
    let mut out = [0u8; 8];
    out.copy_from_slice(&bytes);
    Some(u64::from_be_bytes(out))
}

pub fn decode_hex64(text: &str) -> Option<[u8; 64]> {
    let bytes = decode_hex(text)?;
    if bytes.len() != 64 {
        return None;
    }
    let mut out = [0u8; 64];
    out.copy_from_slice(&bytes);
    Some(out)
}

pub fn decode_hex(text: &str) -> Option<Vec<u8>> {
    if text.len() % 2 != 0 {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&text[index..index + 2], 16).ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_file_roundtrip() {
        let dir = std::env::temp_dir().join(format!("winw-state-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("node.state");
        let first = load_or_create(&path, Some("alpha"));
        let second = load_or_create(&path, None);
        assert_eq!(first.wid, second.wid);
        assert_eq!(second.alias, "alpha");
        let third = load_or_create(&path, Some("beta"));
        assert_eq!(third.alias, "beta");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn broken_state_file_regenerates() {
        let dir = std::env::temp_dir().join(format!("winw-state-test2-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("node.state");
        fs::write(&path, "????????\nbroken\n").unwrap();
        let state = load_or_create(&path, None);
        assert_eq!(state.wid.encode().len(), 8);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn identity_roundtrips_through_state() {
        let dir = std::env::temp_dir().join(format!("winw-state-test3-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("node.state");
        let mut state = load_or_create(&path, Some("alpha"));
        assert!(state.id_secret.is_none());
        let secret = [7u8; 32];
        let cert = [9u8; 64];
        save_identity(&path, &state.wid, &state.alias, &secret, &cert, 100, 200);
        state = load_or_create(&path, None);
        assert_eq!(state.id_secret, Some(secret));
        assert_eq!(state.cert, Some(cert));
        assert_eq!(state.cert_from, Some(100));
        assert_eq!(state.cert_until, Some(200));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn relay_token_roundtrips_and_survives_rewrites() {
        let dir = std::env::temp_dir().join(format!("winw-state-test4-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("node.state");
        let token = [0xabu8; RELAY_TOKEN_LEN];
        assert!(load_or_create(&path, None).relay_token.is_none());
        set_relay_token(&path, Some(token));
        let state = load_or_create(&path, Some("renamed"));
        assert_eq!(state.relay_token, Some(token));
        assert_eq!(state.alias, "renamed");
        fs::write(&path, format!("{}\ntoken:abcd\n", state.wid.encode())).unwrap();
        assert!(load_or_create(&path, None).relay_token.is_none());
        set_relay_token(&path, Some(token));
        assert_eq!(load_or_create(&path, None).relay_token, Some(token));
        set_relay_token(&path, None);
        assert!(load_or_create(&path, None).relay_token.is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn hex_helpers_reject_bad_input() {
        assert!(decode_hex32("zz").is_none());
        assert!(decode_hex32("abcd").is_none());
        assert!(decode_hex64(&"ab".repeat(64)).is_some());
        assert!(decode_hex_u64(&"ab".repeat(8)).is_some());
        assert!(decode_hex_u64("00000000000000ab").is_some());
        assert!(decode_hex_u64("00000000000000a").is_none());
    }
}
