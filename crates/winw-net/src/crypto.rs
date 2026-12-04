use chacha20poly1305::aead::{Aead, AeadInOut, KeyInit, Tag};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand_core::OsRng;
use sha2::{Digest, Sha256};
use std::time::{SystemTime, UNIX_EPOCH};
use winw_core::packet::{HANDSHAKE_AUTH_LEN, HANDSHAKE_NONCE_LEN};
use winw_core::wid::{Wid, WID_BYTES};
use x25519_dalek::{PublicKey, StaticSecret};

pub const KEY_LEN: usize = 32;
pub const TAG_LEN: usize = 16;
pub const NONCE_LEN: usize = 24;
pub const ROTATE_PERIOD_SECS: u64 = 600;

pub fn derive_key(passphrase: &str) -> [u8; KEY_LEN] {
    Sha256::digest(passphrase.as_bytes()).into()
}

pub fn eph_keypair() -> ([u8; KEY_LEN], [u8; KEY_LEN]) {
    let secret = StaticSecret::random_from_rng(OsRng);
    let public = PublicKey::from(&secret);
    (secret.to_bytes(), public.to_bytes())
}

pub fn session_key(
    pass: &[u8; KEY_LEN],
    own_secret: &[u8; KEY_LEN],
    peer_public: &[u8; KEY_LEN],
    a: Wid,
    b: Wid,
) -> Option<[u8; KEY_LEN]> {
    let shared = x25519_dalek::x25519(*own_secret, *peer_public);
    if shared == [0u8; KEY_LEN] {
        return None;
    }
    let (lo, hi) = if a.as_bytes() <= b.as_bytes() {
        (a, b)
    } else {
        (b, a)
    };
    let mut hasher = Sha256::new();
    hasher.update(b"winw-session-v1");
    hasher.update(pass);
    hasher.update(shared);
    hasher.update(lo.as_bytes());
    hasher.update(hi.as_bytes());
    Some(hasher.finalize().into())
}

pub fn session_key_pki(
    own_secret: &[u8; KEY_LEN],
    peer_public: &[u8; KEY_LEN],
    a: Wid,
    b: Wid,
) -> Option<[u8; KEY_LEN]> {
    let shared = x25519_dalek::x25519(*own_secret, *peer_public);
    if shared == [0u8; KEY_LEN] {
        return None;
    }
    let (lo, hi) = if a.as_bytes() <= b.as_bytes() {
        (a, b)
    } else {
        (b, a)
    };
    let mut hasher = Sha256::new();
    hasher.update(b"winw-session-v2");
    hasher.update(shared);
    hasher.update(lo.as_bytes());
    hasher.update(hi.as_bytes());
    Some(hasher.finalize().into())
}

pub fn ca_keypair() -> (SigningKey, VerifyingKey) {
    let signing = SigningKey::generate(&mut OsRng);
    let verifying = signing.verifying_key();
    (signing, verifying)
}

pub fn identity_key() -> SigningKey {
    SigningKey::generate(&mut OsRng)
}

pub const CERT_GRACE_SECS: u64 = 30;

fn cert_message(wid: Wid, id_pub: &[u8; KEY_LEN], from: u64, until: u64) -> Vec<u8> {
    let mut message = b"winw-cert-v2".to_vec();
    message.extend_from_slice(&from.to_be_bytes());
    message.extend_from_slice(&until.to_be_bytes());
    message.extend_from_slice(&wid.as_bytes());
    message.extend_from_slice(id_pub);
    message
}

pub fn sign_cert(
    ca: &SigningKey,
    wid: Wid,
    id_pub: &[u8; KEY_LEN],
    from: u64,
    until: u64,
) -> [u8; 64] {
    ca.sign(&cert_message(wid, id_pub, from, until)).to_bytes()
}

pub fn cert_in_window(from: u64, until: u64, now: u64) -> bool {
    now + CERT_GRACE_SECS >= from && now <= until + CERT_GRACE_SECS
}

pub fn cert_supersedes(seen: Option<u64>, cert_from: u64) -> bool {
    match seen {
        Some(seen) => cert_from >= seen,
        None => true,
    }
}

pub fn verify_cert(
    ca: &VerifyingKey,
    wid: Wid,
    id_pub: &[u8; KEY_LEN],
    from: u64,
    until: u64,
    cert: &[u8; 64],
) -> bool {
    let Ok(signature) = Signature::from_slice(cert) else {
        return false;
    };
    ca.verify(&cert_message(wid, id_pub, from, until), &signature)
        .is_ok()
}

fn identity_message(
    src: Wid,
    dst: Wid,
    nonce: &[u8; HANDSHAKE_NONCE_LEN],
    alias: &str,
    eph: &[u8; KEY_LEN],
) -> Vec<u8> {
    let mut message = b"winw-hello-id-v1".to_vec();
    message.extend_from_slice(&src.as_bytes());
    message.extend_from_slice(&dst.as_bytes());
    message.extend_from_slice(nonce);
    message.extend_from_slice(alias.as_bytes());
    message.extend_from_slice(eph);
    message
}

pub fn sign_hello(
    identity: &SigningKey,
    src: Wid,
    dst: Wid,
    nonce: &[u8; HANDSHAKE_NONCE_LEN],
    alias: &str,
    eph: &[u8; KEY_LEN],
) -> [u8; 64] {
    identity
        .sign(&identity_message(src, dst, nonce, alias, eph))
        .to_bytes()
}

pub fn verify_hello_sig(
    id: &VerifyingKey,
    src: Wid,
    dst: Wid,
    nonce: &[u8; HANDSHAKE_NONCE_LEN],
    alias: &str,
    eph: &[u8; KEY_LEN],
    sig: &[u8; 64],
) -> bool {
    let Ok(signature) = Signature::from_slice(sig) else {
        return false;
    };
    id.verify(&identity_message(src, dst, nonce, alias, eph), &signature)
        .is_ok()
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

pub const RELAY_TOKEN_LEN: usize = 16;

pub fn relay_auth(
    token: &[u8; RELAY_TOKEN_LEN],
    nonce: &[u8; HANDSHAKE_NONCE_LEN],
    src: Wid,
    dst: Wid,
) -> [u8; HANDSHAKE_AUTH_LEN] {
    let mut hasher = Sha256::new();
    hasher.update(b"winw-relay-auth-v1");
    hasher.update(token);
    hasher.update(nonce);
    hasher.update(src.as_bytes());
    hasher.update(dst.as_bytes());
    let out = hasher.finalize();
    let mut auth = [0u8; HANDSHAKE_AUTH_LEN];
    auth.copy_from_slice(&out);
    auth
}

pub fn hello_auth(
    key: &[u8; KEY_LEN],
    src: Wid,
    dst: Wid,
    nonce: &[u8; HANDSHAKE_NONCE_LEN],
    alias: &str,
    eph: &[u8; KEY_LEN],
) -> [u8; HANDSHAKE_AUTH_LEN] {
    let mut hasher = Sha256::new();
    hasher.update(key);
    hasher.update(b"winw-hello-v3");
    hasher.update(src.as_bytes());
    hasher.update(dst.as_bytes());
    hasher.update(nonce);
    hasher.update(alias.as_bytes());
    hasher.update(eph);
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

pub fn data_nonce(src: Wid, dst: Wid, seq: u32, seg: u16, compressed: bool) -> XNonce {
    let mut bytes = [0u8; NONCE_LEN];
    bytes[..WID_BYTES].copy_from_slice(&src.as_bytes());
    bytes[WID_BYTES..WID_BYTES * 2].copy_from_slice(&dst.as_bytes());
    bytes[WID_BYTES * 2..WID_BYTES * 2 + 4].copy_from_slice(&seq.to_be_bytes());
    bytes[WID_BYTES * 2 + 4..WID_BYTES * 2 + 6].copy_from_slice(&seg.to_be_bytes());
    bytes[22] = compressed as u8;
    XNonce::from(bytes)
}

pub fn seal(key: &[u8; KEY_LEN], nonce: XNonce, plain: &[u8]) -> Vec<u8> {
    let cipher = XChaCha20Poly1305::new(key.into());
    cipher
        .encrypt(&nonce, plain)
        .unwrap_or_else(|_| plain.to_vec())
}

pub fn seal_in_place(key: &[u8; KEY_LEN], nonce: XNonce, buf: &mut Vec<u8>) {
    let cipher = XChaCha20Poly1305::new(key.into());
    if cipher.encrypt_in_place(&nonce, &[], buf).is_err() {
        buf.clear();
    }
}

pub fn open_in_place(key: &[u8; KEY_LEN], nonce: XNonce, sealed: &mut Vec<u8>) -> bool {
    let cipher = XChaCha20Poly1305::new(key.into());
    cipher.decrypt_in_place(&nonce, &[], sealed).is_ok()
}

pub fn open_in_place_detached(
    key: &[u8; KEY_LEN],
    nonce: XNonce,
    buf: &mut [u8],
    tag: &[u8],
) -> bool {
    let Ok(tag) = Tag::<XChaCha20Poly1305>::try_from(tag) else {
        return false;
    };
    let cipher = XChaCha20Poly1305::new(key.into());
    cipher
        .decrypt_inout_detached(&nonce, &[], buf.into(), &tag)
        .is_ok()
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
        let nonce = data_nonce(Wid::random(), Wid::random(), 7, 3, false);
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
        let nonce = data_nonce(Wid::random(), Wid::random(), 1, 0, false);
        let sealed = seal(&key, nonce, b"data");
        let mut buf = sealed;
        assert!(!open_in_place(&other, nonce, &mut buf));
    }

    #[test]
    fn nonce_binds_packet_fields() {
        let src = Wid::from_bytes([1; WID_BYTES]);
        let dst = Wid::from_bytes([2; WID_BYTES]);
        let a = data_nonce(src, dst, 5, 9, false);
        let b = data_nonce(src, dst, 5, 10, false);
        let c = data_nonce(dst, src, 5, 9, false);
        let d = data_nonce(src, dst, 5, 9, true);
        assert_ne!(a, b);
        assert_ne!(a, c);
        assert_ne!(a, d);
        assert_eq!(a, data_nonce(src, dst, 5, 9, false));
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
        let nonce = data_nonce(Wid::random(), Wid::random(), 3, 1, false);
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
    fn hello_auth_binds_key_directions_nonce_alias_and_eph() {
        let key = derive_key("kotiki");
        let nonce = [1u8; HANDSHAKE_NONCE_LEN];
        let src = Wid::from_bytes([1; WID_BYTES]);
        let dst = Wid::from_bytes([2; WID_BYTES]);
        let eph = [5u8; KEY_LEN];
        let tag = hello_auth(&key, src, dst, &nonce, "alpha", &eph);
        assert_ne!(tag, hello_auth(&key, dst, src, &nonce, "alpha", &eph));
        assert_ne!(tag, hello_auth(&key, src, dst, &nonce, "beta", &eph));
        let mut other_nonce = nonce;
        other_nonce[0] ^= 1;
        assert_ne!(tag, hello_auth(&key, src, dst, &other_nonce, "alpha", &eph));
        let mut other_eph = eph;
        other_eph[0] ^= 1;
        assert_ne!(tag, hello_auth(&key, src, dst, &nonce, "alpha", &other_eph));
        assert_ne!(
            tag,
            hello_auth(&derive_key("other"), src, dst, &nonce, "alpha", &eph)
        );
        assert_eq!(tag, hello_auth(&key, src, dst, &nonce, "alpha", &eph));
    }

    #[test]
    fn eph_keypairs_are_unique() {
        let (sec_a, pub_a) = eph_keypair();
        let (sec_b, pub_b) = eph_keypair();
        assert_ne!(sec_a, sec_b);
        assert_ne!(pub_a, pub_b);
        assert_eq!(x25519_dalek::x25519(sec_a, pub_b).len(), KEY_LEN);
    }

    #[test]
    fn session_key_is_symmetric_and_binds_participants() {
        let pass = derive_key("kotiki");
        let a = Wid::from_bytes([1; WID_BYTES]);
        let b = Wid::from_bytes([2; WID_BYTES]);
        let (sec_a, pub_a) = eph_keypair();
        let (sec_b, pub_b) = eph_keypair();
        let ab = session_key(&pass, &sec_a, &pub_b, a, b).expect("valid share");
        let ba = session_key(&pass, &sec_b, &pub_a, b, a).expect("valid share");
        assert_eq!(ab, ba);
        assert_ne!(ab, pass);
        let other_pass = derive_key("other");
        assert_ne!(
            ab,
            session_key(&other_pass, &sec_a, &pub_b, a, b).expect("valid share")
        );
        let (_, pub_c) = eph_keypair();
        assert_ne!(
            ab,
            session_key(&pass, &sec_a, &pub_c, a, b).expect("valid share")
        );
        let c = Wid::from_bytes([3; WID_BYTES]);
        assert_ne!(
            ab,
            session_key(&pass, &sec_a, &pub_b, a, c).expect("valid share")
        );
    }

    #[test]
    fn zero_share_is_rejected() {
        let pass = derive_key("kotiki");
        let a = Wid::from_bytes([1; WID_BYTES]);
        let b = Wid::from_bytes([2; WID_BYTES]);
        let (sec_a, _) = eph_keypair();
        let zero_public = [0u8; KEY_LEN];
        assert_eq!(x25519_dalek::x25519(sec_a, zero_public), [0u8; KEY_LEN]);
        assert!(session_key(&pass, &sec_a, &zero_public, a, b).is_none());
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

    #[test]
    fn cert_signs_and_verifies_with_right_ca_only() {
        let (ca, ca_pub) = ca_keypair();
        let (_, wrong_pub) = ca_keypair();
        let identity = identity_key();
        let id_pub = identity.verifying_key().to_bytes();
        let wid = Wid::from_bytes([1; WID_BYTES]);
        let (from, until) = (1000u64, 2000u64);
        let cert = sign_cert(&ca, wid, &id_pub, from, until);
        assert!(verify_cert(&ca_pub, wid, &id_pub, from, until, &cert));
        assert!(!verify_cert(&wrong_pub, wid, &id_pub, from, until, &cert));
        let other_wid = Wid::from_bytes([2; WID_BYTES]);
        assert!(!verify_cert(
            &ca_pub, other_wid, &id_pub, from, until, &cert
        ));
        let other_id = identity_key().verifying_key().to_bytes();
        assert!(!verify_cert(&ca_pub, wid, &other_id, from, until, &cert));
        assert!(!verify_cert(&ca_pub, wid, &id_pub, from + 1, until, &cert));
        assert!(!verify_cert(&ca_pub, wid, &id_pub, from, until - 1, &cert));
    }

    #[test]
    fn seal_in_place_roundtrips_and_fails_closed() {
        let key = [9u8; KEY_LEN];
        let nonce = XNonce::try_from(&[3u8; 24][..]).expect("nonce");
        let mut buf = b"payload bytes".to_vec();
        seal_in_place(&key, nonce, &mut buf);
        assert_ne!(buf, b"payload bytes".to_vec());
        assert_eq!(buf.len(), 13 + TAG_LEN);
        assert!(open_in_place(&key, nonce, &mut buf));
        assert_eq!(buf, b"payload bytes".to_vec());
    }

    #[test]
    fn cert_window_checks_clock_with_grace() {
        assert!(cert_in_window(1000, 2000, 1000));
        assert!(cert_in_window(1000, 2000, 1500));
        assert!(cert_in_window(1000, 2000, 2030), "grace covers mild skew");
        assert!(!cert_in_window(1000, 2000, 2031));
        assert!(cert_in_window(1000, 2000, 999), "grace covers mild skew");
        assert!(cert_in_window(1000, 2000, 970), "grace edge is inclusive");
        assert!(!cert_in_window(1000, 2000, 968));
    }

    #[test]
    fn cert_supersedes_rejects_older_windows() {
        assert!(cert_supersedes(None, 100));
        assert!(cert_supersedes(Some(100), 100));
        assert!(cert_supersedes(Some(100), 200));
        assert!(!cert_supersedes(Some(200), 100));
    }

    #[test]
    fn hello_signature_binds_all_fields() {
        let identity = identity_key();
        let id = identity.verifying_key();
        let src = Wid::from_bytes([1; WID_BYTES]);
        let dst = Wid::from_bytes([2; WID_BYTES]);
        let nonce = [9u8; HANDSHAKE_NONCE_LEN];
        let eph = [5u8; KEY_LEN];
        let sig = sign_hello(&identity, src, dst, &nonce, "beta", &eph);
        assert!(verify_hello_sig(&id, src, dst, &nonce, "beta", &eph, &sig));
        assert!(!verify_hello_sig(
            &id,
            src,
            dst,
            &nonce,
            "beta",
            &[6u8; KEY_LEN],
            &sig
        ));
        assert!(!verify_hello_sig(&id, dst, src, &nonce, "beta", &eph, &sig));
        let mut broken = sig;
        broken[0] ^= 0xff;
        assert!(!verify_hello_sig(
            &id, src, dst, &nonce, "beta", &eph, &broken
        ));
    }

    #[test]
    fn pki_session_keys_match_without_passphrase() {
        let (a_sec, a_pub) = eph_keypair();
        let (b_sec, b_pub) = eph_keypair();
        let a = Wid::from_bytes([1; WID_BYTES]);
        let b = Wid::from_bytes([2; WID_BYTES]);
        let left = session_key_pki(&a_sec, &b_pub, a, b).expect("shared");
        let right = session_key_pki(&b_sec, &a_pub, b, a).expect("shared");
        assert_eq!(left, right);
    }
}
