use std::fs;
use std::path::Path;

use winw_core::packet::ALIAS_MAX;
use winw_core::wid::Wid;

pub struct NodeState {
    pub wid: Wid,
    pub alias: String,
    pub id_secret: Option<[u8; 32]>,
    pub cert: Option<[u8; 64]>,
}

pub fn load_or_create(path: &Path, alias_override: Option<&str>) -> NodeState {
    if let Ok(text) = fs::read_to_string(path) {
        let mut lines = text.lines();
        if let Some(encoded) = lines.next() {
            if let Ok(wid) = Wid::decode(encoded.trim()) {
                let stored = lines.next().unwrap_or("").trim();
                let alias = clean_alias(alias_override.unwrap_or(stored), &wid);
                let id_secret = lines.next().and_then(|line| decode_hex32(line.trim()));
                let cert = lines.next().and_then(|line| decode_hex64(line.trim()));
                if alias_override.is_some() {
                    write_state(path, &wid, &alias, id_secret.as_ref(), cert.as_ref());
                }
                return NodeState {
                    wid,
                    alias,
                    id_secret,
                    cert,
                };
            }
        }
    }
    let wid = Wid::random();
    let alias = clean_alias(alias_override.unwrap_or(""), &wid);
    write_state(path, &wid, &alias, None, None);
    NodeState {
        wid,
        alias,
        id_secret: None,
        cert: None,
    }
}

pub fn save_identity(path: &Path, wid: &Wid, alias: &str, id_secret: &[u8; 32], cert: &[u8; 64]) {
    write_state(path, wid, alias, Some(id_secret), Some(cert));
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
) {
    let mut text = format!("{}\n{}\n", wid.encode(), alias);
    if let Some(secret) = id_secret {
        text.push_str(&encode_hex(secret));
        text.push('\n');
        if let Some(cert) = cert {
            text.push_str(&encode_hex(cert));
            text.push('\n');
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

pub fn decode_hex64(text: &str) -> Option<[u8; 64]> {
    let bytes = decode_hex(text)?;
    if bytes.len() != 64 {
        return None;
    }
    let mut out = [0u8; 64];
    out.copy_from_slice(&bytes);
    Some(out)
}

fn decode_hex(text: &str) -> Option<Vec<u8>> {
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
        save_identity(&path, &state.wid, &state.alias, &secret, &cert);
        state = load_or_create(&path, None);
        assert_eq!(state.id_secret, Some(secret));
        assert_eq!(state.cert, Some(cert));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn hex_helpers_reject_bad_input() {
        assert!(decode_hex32("zz").is_none());
        assert!(decode_hex32("abcd").is_none());
        assert!(decode_hex64(&"ab".repeat(64)).is_some());
    }
}
