use chacha20poly1305::aead::{Aead, AeadInOut, KeyInit};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use sha2::{Digest, Sha256};
use std::time::{SystemTime, UNIX_EPOCH};
use winw_core::packet::{HANDSHAKE_AUTH_LEN, HANDSHAKE_NONCE_LEN};
use winw_core::wid::{Wid, WID_BYTES};

pub const KEY_LEN: usize = 32;
pub const TAG_LEN: usize = 16;
pub const NONCE_LEN: usize = 24;
pub const ROTATE_PERIOD_SECS: u64 = 600;

pub fn derive_key(passphrase: &str) -> [u8; KEY_LEN] {
    Sha256::digest(passphrase.as_bytes()).into()
}

pub fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn epoch_of(unix_secs: u64) -> u64 {
    unix_secs / ROTATE_PERIOD_SECS
}

pub fn rotated_key(base: &[u8; KEY_LEN], epoch: u64) -> [u8; KEY_LEN] {
    let mut input = [0u8; KEY_LEN + 8];
    input[..KEY_LEN].copy_from_slice(base);
    input[KEY_LEN..].copy_from_slice(&epoch.to_be_bytes());
    Sha256::digest(input).into()
}

pub fn handshake_nonce() -> [u8; HANDSHAKE_NONCE_LEN] {
    let mut bytes = [0u8; HANDSHAKE_NONCE_LEN];
    bytes[..WID_BYTES].copy_from_slice(&Wid::random().as_bytes());
    bytes[WID_BYTES..WID_BYTES * 2].copy_from_slice(&Wid::random().as_bytes());
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    bytes[WID_BYTES * 2..].copy_from_slice(&nanos.to_be_bytes());
    bytes
}

pub fn hello_auth(
    key: &[u8; KEY_LEN],
    src: Wid,
    dst: Wid,
    nonce: &[u8; HANDSHAKE_NONCE_LEN],
    alias: &str,
) -> [u8; HANDSHAKE_AUTH_LEN] {
    let mut hasher = Sha256::new();
    hasher.update(key);
    hasher.update(b"winw-hello-v2");
    hasher.update(src.as_bytes());
    hasher.update(dst.as_bytes());
    hasher.update(nonce);
    hasher.update(alias.as_bytes());
    hasher.finalize().into()
}

pub fn auth_matches(
    expected: &[u8; HANDSHAKE_AUTH_LEN],
    actual: &[u8; HANDSHAKE_AUTH_LEN],
) -> bool {
    let mut diff = 0u8;
    for (a, b) in expected.iter().zip(actual.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

pub fn data_nonce(src: Wid, dst: Wid, seq: u32, seg: u16) -> XNonce {
    let mut bytes = [0u8; NONCE_LEN];
    bytes[..WID_BYTES].copy_from_slice(&src.as_bytes());
    bytes[WID_BYTES..WID_BYTES * 2].copy_from_slice(&dst.as_bytes());
    bytes[WID_BYTES * 2..WID_BYTES * 2 + 4].copy_from_slice(&seq.to_be_bytes());
    bytes[WID_BYTES * 2 + 4..WID_BYTES * 2 + 6].copy_from_slice(&seg.to_be_bytes());
    XNonce::from(bytes)
}

pub fn seal(key: &[u8; KEY_LEN], nonce: XNonce, plain: &[u8]) -> Vec<u8> {
    let cipher = XChaCha20Poly1305::new(key.into());
    cipher
        .encrypt(&nonce, plain)
        .unwrap_or_else(|_| plain.to_vec())
}

pub fn open_in_place(key: &[u8; KEY_LEN], nonce: XNonce, sealed: &mut Vec<u8>) -> bool {
    let cipher = XChaCha20Poly1305::new(key.into());
    cipher.decrypt_in_place(&nonce, &[], sealed).is_ok()
}

pub fn open_rotated(
    base: &[u8; KEY_LEN],
    nonce: XNonce,
    sealed: &[u8],
    unix_secs: u64,
) -> Option<Vec<u8>> {
    let epoch = epoch_of(unix_secs);
    for candidate in [epoch, epoch.wrapping_sub(1)] {
        let key = rotated_key(base, candidate);
        let mut buf = sealed.to_vec();
        if open_in_place(&key, nonce, &mut buf) {
            return Some(buf);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_open_roundtrip() {
        let key = derive_key("kotiki");
        let nonce = data_nonce(Wid::random(), Wid::random(), 7, 3);
        let sealed = seal(&key, nonce, b"winw secret payload");
        assert_eq!(sealed.len(), 19 + TAG_LEN);
        let mut buf = sealed;
        assert!(open_in_place(&key, nonce, &mut buf));
        assert_eq!(&buf[..], &b"winw secret payload"[..]);
    }

    #[test]
    fn wrong_key_fails_to_open() {
        let key = derive_key("right");
        let other = derive_key("wrong");
        let nonce = data_nonce(Wid::random(), Wid::random(), 1, 0);
        let sealed = seal(&key, nonce, b"data");
        let mut buf = sealed;
        assert!(!open_in_place(&other, nonce, &mut buf));
    }

    #[test]
    fn nonce_binds_packet_fields() {
        let src = Wid::from_bytes([1; WID_BYTES]);
        let dst = Wid::from_bytes([2; WID_BYTES]);
        let a = data_nonce(src, dst, 5, 9);
        let b = data_nonce(src, dst, 5, 10);
        let c = data_nonce(dst, src, 5, 9);
        assert_ne!(a, b);
        assert_ne!(a, c);
        assert_eq!(a, data_nonce(src, dst, 5, 9));
    }

    #[test]
    fn epochs_slice_time_and_rotate_keys() {
        assert_eq!(epoch_of(0), 0);
        assert_eq!(epoch_of(599), 0);
        assert_eq!(epoch_of(600), 1);
        let base = derive_key("kotiki");
        assert_ne!(rotated_key(&base, 5), rotated_key(&base, 6));
        assert_ne!(rotated_key(&base, 5), base);
    }

    #[test]
    fn open_rotated_accepts_current_and_previous_epoch() {
        let base = derive_key("kotiki");
        let secs = 25 * ROTATE_PERIOD_SECS + 11;
        let epoch = epoch_of(secs);
        let nonce = data_nonce(Wid::random(), Wid::random(), 3, 1);
        let current = seal(&rotated_key(&base, epoch), nonce, b"fresh");
        assert_eq!(
            open_rotated(&base, nonce, &current, secs).as_deref(),
            Some(&b"fresh"[..])
        );
        let previous = seal(&rotated_key(&base, epoch - 1), nonce, b"skewed");
        assert_eq!(
            open_rotated(&base, nonce, &previous, secs).as_deref(),
            Some(&b"skewed"[..])
        );
        let future = seal(&rotated_key(&base, epoch + 5), nonce, b"nope");
        assert!(open_rotated(&base, nonce, &future, secs).is_none());
    }

    #[test]
    fn hello_auth_binds_key_directions_nonce_and_alias() {
        let key = derive_key("kotiki");
        let nonce = [1u8; HANDSHAKE_NONCE_LEN];
        let src = Wid::from_bytes([1; WID_BYTES]);
        let dst = Wid::from_bytes([2; WID_BYTES]);
        let tag = hello_auth(&key, src, dst, &nonce, "alpha");
        assert_ne!(tag, hello_auth(&key, dst, src, &nonce, "alpha"));
        assert_ne!(tag, hello_auth(&key, src, dst, &nonce, "beta"));
        let mut other_nonce = nonce;
        other_nonce[0] ^= 1;
        assert_ne!(tag, hello_auth(&key, src, dst, &other_nonce, "alpha"));
        assert_ne!(
            tag,
            hello_auth(&derive_key("other"), src, dst, &nonce, "alpha")
        );
        assert_eq!(tag, hello_auth(&key, src, dst, &nonce, "alpha"));
    }

    #[test]
    fn auth_matches_spots_single_bit_difference() {
        let a = [7u8; HANDSHAKE_AUTH_LEN];
        let mut b = a;
        b[HANDSHAKE_AUTH_LEN - 1] ^= 1;
        assert!(auth_matches(&a, &a));
        assert!(!auth_matches(&a, &b));
    }

    #[test]
    fn handshake_nonces_differ() {
        assert_ne!(handshake_nonce(), handshake_nonce());
    }
}
