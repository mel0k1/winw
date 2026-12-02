use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use sha2::{Digest, Sha256};
use winw_core::wid::{Wid, WID_BYTES};

pub const KEY_LEN: usize = 32;
pub const TAG_LEN: usize = 16;
pub const NONCE_LEN: usize = 24;

pub fn derive_key(passphrase: &str) -> [u8; KEY_LEN] {
    Sha256::digest(passphrase.as_bytes()).into()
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

pub fn open(key: &[u8; KEY_LEN], nonce: XNonce, sealed: &[u8]) -> Option<Vec<u8>> {
    let cipher = XChaCha20Poly1305::new(key.into());
    cipher.decrypt(&nonce, sealed).ok()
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
        assert_eq!(
            open(&key, nonce, &sealed).as_deref(),
            Some(&b"winw secret payload"[..])
        );
    }

    #[test]
    fn wrong_key_fails_to_open() {
        let key = derive_key("right");
        let other = derive_key("wrong");
        let nonce = data_nonce(Wid::random(), Wid::random(), 1, 0);
        let sealed = seal(&key, nonce, b"data");
        assert!(open(&other, nonce, &sealed).is_none());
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
}
