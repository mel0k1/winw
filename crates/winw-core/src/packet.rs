use std::fmt;

use crate::wid::{Wid, WID_BYTES};

pub const MAGIC: u16 = 0x574e;
pub const VERSION: u8 = 7;
pub const FLAG_RELY: u8 = 0x01;
pub const FLAG_COMPRESSED: u8 = 0x02;
pub const HEADER_LEN: usize = 22;
pub const MAX_DATAGRAM: usize = 1200;
pub const SEG_MAX: usize = 1024;
pub const ALIAS_MAX: usize = 32;
pub const HANDSHAKE_NONCE_LEN: usize = 16;
pub const HANDSHAKE_AUTH_LEN: usize = 32;
pub const HANDSHAKE_EPH_LEN: usize = 32;
pub const HANDSHAKE_ID_LEN: usize = 32;
pub const HANDSHAKE_CERT_LEN: usize = 64;
pub const HANDSHAKE_SIG_LEN: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Data,
    Ack,
    Ping,
    Pong,
    Hello,
    Bye,
}

impl Kind {
    pub const fn code(self) -> u8 {
        match self {
            Kind::Data => 1,
            Kind::Ack => 2,
            Kind::Ping => 3,
            Kind::Pong => 4,
            Kind::Hello => 5,
            Kind::Bye => 6,
        }
    }

    pub const fn from_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Kind::Data),
            2 => Some(Kind::Ack),
            3 => Some(Kind::Ping),
            4 => Some(Kind::Pong),
            5 => Some(Kind::Hello),
            6 => Some(Kind::Bye),
            _ => None,
        }
    }
}

#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Body<'a> {
    Data {
        seg_index: u16,
        seg_count: u16,
        payload: &'a [u8],
    },
    Ack {
        block_index: u16,
        bitmap: &'a [u8],
    },
    Hello {
        alias: &'a str,
        nonce: [u8; HANDSHAKE_NONCE_LEN],
        auth: [u8; HANDSHAKE_AUTH_LEN],
        eph: [u8; HANDSHAKE_EPH_LEN],
        id_pub: [u8; HANDSHAKE_ID_LEN],
        cert: [u8; HANDSHAKE_CERT_LEN],
        sig: [u8; HANDSHAKE_SIG_LEN],
        cert_from: u64,
        cert_until: u64,
        ttl: u8,
    },
    Ping,
    Pong,
    Bye,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PacketPeek {
    pub kind: Kind,
    pub rely: bool,
    pub compressed: bool,
    pub src: Wid,
    pub dst: Wid,
    pub seq: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet<'a> {
    pub kind: Kind,
    pub rely: bool,
    pub compressed: bool,
    pub src: Wid,
    pub dst: Wid,
    pub seq: u32,
    pub body: Body<'a>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PacketError {
    TooShort,
    BadMagic,
    BadVersion,
    BadKind,
    BadBody,
    BadAlias,
    TooLarge,
}

impl fmt::Display for PacketError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            PacketError::TooShort => "packet is shorter than the fixed header",
            PacketError::BadMagic => "magic bytes do not match WNW",
            PacketError::BadVersion => "unsupported protocol version",
            PacketError::BadKind => "unknown packet kind",
            PacketError::BadBody => "packet body is truncated",
            PacketError::BadAlias => "alias is broken or too long",
            PacketError::TooLarge => "packet exceeds the datagram limit",
        };
        f.write_str(text)
    }
}

impl std::error::Error for PacketError {}

impl Packet<'_> {
    pub fn new<'a>(
        kind: Kind,
        rely: bool,
        src: Wid,
        dst: Wid,
        seq: u32,
        body: Body<'a>,
    ) -> Packet<'a> {
        Packet {
            kind,
            rely,
            compressed: false,
            src,
            dst,
            seq,
            body,
        }
    }

    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), PacketError> {
        out.clear();
        out.push((MAGIC >> 8) as u8);
        out.push((MAGIC & 0xff) as u8);
        out.push(VERSION);
        out.push(self.kind.code());
        let mut flags = 0u8;
        if self.rely {
            flags |= FLAG_RELY;
        }
        if self.compressed {
            flags |= FLAG_COMPRESSED;
        }
        out.push(flags);
        out.push(0);
        out.extend_from_slice(&self.src.as_bytes());
        out.extend_from_slice(&self.dst.as_bytes());
        out.extend_from_slice(&self.seq.to_be_bytes());
        match &self.body {
            Body::Data {
                seg_index,
                seg_count,
                payload,
            } => {
                out.extend_from_slice(&seg_index.to_be_bytes());
                out.extend_from_slice(&seg_count.to_be_bytes());
                out.extend_from_slice(payload);
            }
            Body::Ack {
                block_index,
                bitmap,
            } => {
                if bitmap.len() > u8::MAX as usize {
                    return Err(PacketError::TooLarge);
                }
                out.extend_from_slice(&block_index.to_be_bytes());
                out.push(bitmap.len() as u8);
                out.extend_from_slice(bitmap);
            }
            Body::Hello {
                alias,
                nonce,
                auth,
                eph,
                id_pub,
                cert,
                sig,
                cert_from,
                cert_until,
                ttl,
            } => {
                let bytes = alias.as_bytes();
                if bytes.len() > ALIAS_MAX {
                    return Err(PacketError::BadAlias);
                }
                out.push(bytes.len() as u8);
                out.extend_from_slice(bytes);
                out.extend_from_slice(nonce);
                out.extend_from_slice(auth);
                out.extend_from_slice(eph);
                out.extend_from_slice(id_pub);
                out.extend_from_slice(cert);
                out.extend_from_slice(sig);
                out.extend_from_slice(&cert_from.to_be_bytes());
                out.extend_from_slice(&cert_until.to_be_bytes());
                out.push(*ttl);
            }
            Body::Ping | Body::Pong | Body::Bye => {}
        }
        if out.len() > MAX_DATAGRAM {
            return Err(PacketError::TooLarge);
        }
        Ok(())
    }

    pub fn encode_to_vec(&self) -> Result<Vec<u8>, PacketError> {
        let mut buf = Vec::with_capacity(MAX_DATAGRAM);
        self.encode(&mut buf)?;
        Ok(buf)
    }

    pub fn encode_into_buf(&self, out: &mut Vec<u8>) -> Result<usize, PacketError> {
        out.clear();
        out.reserve(MAX_DATAGRAM);
        self.encode(out)?;
        Ok(out.len())
    }

    pub fn peek(buf: &[u8]) -> Option<PacketPeek> {
        if buf.len() < HEADER_LEN {
            return None;
        }
        if buf[0] != (MAGIC >> 8) as u8 || buf[1] != (MAGIC & 0xff) as u8 {
            return None;
        }
        if buf[2] != VERSION {
            return None;
        }
        let kind = Kind::from_code(buf[3])?;
        let mut src_bytes = [0u8; WID_BYTES];
        src_bytes.copy_from_slice(&buf[6..12]);
        let mut dst_bytes = [0u8; WID_BYTES];
        dst_bytes.copy_from_slice(&buf[12..18]);
        Some(PacketPeek {
            kind,
            rely: buf[4] & FLAG_RELY != 0,
            compressed: buf[4] & FLAG_COMPRESSED != 0,
            src: Wid::from_bytes(src_bytes),
            dst: Wid::from_bytes(dst_bytes),
            seq: u32::from_be_bytes([buf[18], buf[19], buf[20], buf[21]]),
        })
    }

    pub fn decode(buf: &[u8]) -> Result<Packet<'_>, PacketError> {
        if buf.len() < HEADER_LEN {
            return Err(PacketError::TooShort);
        }
        if buf[0] != (MAGIC >> 8) as u8 || buf[1] != (MAGIC & 0xff) as u8 {
            return Err(PacketError::BadMagic);
        }
        if buf[2] != VERSION {
            return Err(PacketError::BadVersion);
        }
        let kind = Kind::from_code(buf[3]).ok_or(PacketError::BadKind)?;
        let rely = buf[4] & FLAG_RELY != 0;
        let compressed = buf[4] & FLAG_COMPRESSED != 0;
        let mut src = [0u8; WID_BYTES];
        src.copy_from_slice(&buf[6..12]);
        let mut dst = [0u8; WID_BYTES];
        dst.copy_from_slice(&buf[12..18]);
        let seq = u32::from_be_bytes([buf[18], buf[19], buf[20], buf[21]]);
        let rest = &buf[HEADER_LEN..];
        let body = match kind {
            Kind::Data => {
                if rest.len() < 4 {
                    return Err(PacketError::BadBody);
                }
                Body::Data {
                    seg_index: u16::from_be_bytes([rest[0], rest[1]]),
                    seg_count: u16::from_be_bytes([rest[2], rest[3]]),
                    payload: &rest[4..],
                }
            }
            Kind::Ack => {
                if rest.len() < 3 {
                    return Err(PacketError::BadBody);
                }
                let len = rest[2] as usize;
                if rest.len() < 3 + len {
                    return Err(PacketError::BadBody);
                }
                Body::Ack {
                    block_index: u16::from_be_bytes([rest[0], rest[1]]),
                    bitmap: &rest[3..3 + len],
                }
            }
            Kind::Hello => {
                let alias_len = rest.first().copied().ok_or(PacketError::BadBody)? as usize;
                let alias_end = 1 + alias_len;
                let body_len = alias_end
                    + HANDSHAKE_NONCE_LEN
                    + HANDSHAKE_AUTH_LEN
                    + HANDSHAKE_EPH_LEN
                    + HANDSHAKE_ID_LEN
                    + HANDSHAKE_CERT_LEN
                    + HANDSHAKE_SIG_LEN
                    + 17;
                if alias_len > ALIAS_MAX || rest.len() < body_len {
                    return Err(PacketError::BadBody);
                }
                let mut nonce = [0u8; HANDSHAKE_NONCE_LEN];
                nonce.copy_from_slice(&rest[alias_end..alias_end + HANDSHAKE_NONCE_LEN]);
                let mut auth = [0u8; HANDSHAKE_AUTH_LEN];
                auth.copy_from_slice(
                    &rest[alias_end + HANDSHAKE_NONCE_LEN
                        ..alias_end + HANDSHAKE_NONCE_LEN + HANDSHAKE_AUTH_LEN],
                );
                let mut eph = [0u8; HANDSHAKE_EPH_LEN];
                eph.copy_from_slice(
                    &rest[alias_end + HANDSHAKE_NONCE_LEN + HANDSHAKE_AUTH_LEN
                        ..alias_end + HANDSHAKE_NONCE_LEN + HANDSHAKE_AUTH_LEN + HANDSHAKE_EPH_LEN],
                );
                let mut id_pub = [0u8; HANDSHAKE_ID_LEN];
                id_pub.copy_from_slice(
                    &rest[alias_end + HANDSHAKE_NONCE_LEN + HANDSHAKE_AUTH_LEN + HANDSHAKE_EPH_LEN
                        ..alias_end
                            + HANDSHAKE_NONCE_LEN
                            + HANDSHAKE_AUTH_LEN
                            + HANDSHAKE_EPH_LEN
                            + HANDSHAKE_ID_LEN],
                );
                let mut cert = [0u8; HANDSHAKE_CERT_LEN];
                cert.copy_from_slice(
                    &rest[alias_end
                        + HANDSHAKE_NONCE_LEN
                        + HANDSHAKE_AUTH_LEN
                        + HANDSHAKE_EPH_LEN
                        + HANDSHAKE_ID_LEN
                        ..alias_end
                            + HANDSHAKE_NONCE_LEN
                            + HANDSHAKE_AUTH_LEN
                            + HANDSHAKE_EPH_LEN
                            + HANDSHAKE_ID_LEN
                            + HANDSHAKE_CERT_LEN],
                );
                let sig_end = body_len - 17;
                let mut sig = [0u8; HANDSHAKE_SIG_LEN];
                sig.copy_from_slice(&rest[sig_end - HANDSHAKE_SIG_LEN..sig_end]);
                let cert_from = u64::from_be_bytes([
                    rest[sig_end],
                    rest[sig_end + 1],
                    rest[sig_end + 2],
                    rest[sig_end + 3],
                    rest[sig_end + 4],
                    rest[sig_end + 5],
                    rest[sig_end + 6],
                    rest[sig_end + 7],
                ]);
                let cert_until = u64::from_be_bytes([
                    rest[sig_end + 8],
                    rest[sig_end + 9],
                    rest[sig_end + 10],
                    rest[sig_end + 11],
                    rest[sig_end + 12],
                    rest[sig_end + 13],
                    rest[sig_end + 14],
                    rest[sig_end + 15],
                ]);
                Body::Hello {
                    alias: std::str::from_utf8(&rest[1..alias_end])
                        .map_err(|_| PacketError::BadAlias)?,
                    nonce,
                    auth,
                    eph,
                    id_pub,
                    cert,
                    sig,
                    cert_from,
                    cert_until,
                    ttl: rest[sig_end + 16],
                }
            }
            Kind::Ping => Body::Ping,
            Kind::Pong => Body::Pong,
            Kind::Bye => Body::Bye,
        };
        Ok(Packet {
            kind,
            rely,
            compressed,
            src: Wid::from_bytes(src),
            dst: Wid::from_bytes(dst),
            seq,
            body,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_wids() -> (Wid, Wid) {
        (
            Wid::from_bytes([1, 2, 3, 4, 5, 6]),
            Wid::from_bytes([9, 8, 7, 6, 5, 4]),
        )
    }

    #[test]
    fn data_roundtrip() {
        let (src, dst) = sample_wids();
        let payload = vec![b'x'; 100];
        let packet = Packet::new(
            Kind::Data,
            true,
            src,
            dst,
            42,
            Body::Data {
                seg_index: 3,
                seg_count: 7,
                payload: &payload,
            },
        );
        let bytes = packet.encode_to_vec().unwrap();
        assert_eq!(Packet::decode(&bytes).unwrap(), packet);
        assert!(packet.rely);
    }

    #[test]
    fn all_kinds_roundtrip() {
        let (src, dst) = sample_wids();
        let bitmap = vec![0b1010_0101, 0x00];
        let alias = "alpha";
        let bodies = [
            (
                Kind::Ack,
                Body::Ack {
                    block_index: 2,
                    bitmap: &bitmap,
                },
            ),
            (Kind::Ping, Body::Ping),
            (Kind::Pong, Body::Pong),
            (
                Kind::Hello,
                Body::Hello {
                    alias,
                    nonce: [7; HANDSHAKE_NONCE_LEN],
                    auth: [9; HANDSHAKE_AUTH_LEN],
                    eph: [11; HANDSHAKE_EPH_LEN],
                    id_pub: [13; HANDSHAKE_ID_LEN],
                    cert: [15; HANDSHAKE_CERT_LEN],
                    sig: [17; HANDSHAKE_SIG_LEN],
                    cert_from: 100,
                    cert_until: 200,
                    ttl: 8,
                },
            ),
            (Kind::Bye, Body::Bye),
        ];
        for (kind, body) in bodies {
            let packet = Packet::new(kind, false, src, dst, 7, body);
            let bytes = packet.encode_to_vec().unwrap();
            assert_eq!(Packet::decode(&bytes).unwrap(), packet);
        }
    }

    #[test]
    fn header_is_22_bytes() {
        let (src, dst) = sample_wids();
        let packet = Packet::new(Kind::Ping, false, src, dst, 1, Body::Ping);
        assert_eq!(packet.encode_to_vec().unwrap().len(), HEADER_LEN);
    }

    #[test]
    fn truncated_buffers_are_rejected() {
        let (src, dst) = sample_wids();
        let packet = Packet::new(Kind::Ping, false, src, dst, 1, Body::Ping);
        let bytes = packet.encode_to_vec().unwrap();
        assert_eq!(
            Packet::decode(&bytes[..4]).unwrap_err(),
            PacketError::TooShort
        );
        let mut wrong_magic = bytes.clone();
        wrong_magic[0] = 0;
        assert_eq!(
            Packet::decode(&wrong_magic).unwrap_err(),
            PacketError::BadMagic
        );
    }

    #[test]
    fn wrong_version_is_rejected() {
        let (src, dst) = sample_wids();
        let packet = Packet::new(Kind::Ping, false, src, dst, 1, Body::Ping);
        let mut bytes = packet.encode_to_vec().unwrap();
        bytes[2] = 9;
        assert_eq!(Packet::decode(&bytes).unwrap_err(), PacketError::BadVersion);
    }

    #[test]
    fn long_alias_is_rejected() {
        let (src, dst) = sample_wids();
        let alias = "a".repeat(64);
        let packet = Packet::new(
            Kind::Hello,
            false,
            src,
            dst,
            1,
            Body::Hello {
                alias: &alias,
                nonce: [0; HANDSHAKE_NONCE_LEN],
                auth: [0; HANDSHAKE_AUTH_LEN],
                eph: [0; HANDSHAKE_EPH_LEN],
                id_pub: [0; HANDSHAKE_ID_LEN],
                cert: [0; HANDSHAKE_CERT_LEN],
                sig: [0; HANDSHAKE_SIG_LEN],
                cert_from: 0,
                cert_until: 0,
                ttl: 0,
            },
        );
        assert_eq!(packet.encode_to_vec().unwrap_err(), PacketError::BadAlias);
    }

    #[test]
    fn data_body_needs_four_bytes() {
        let (src, dst) = sample_wids();
        let payload = vec![];
        let packet = Packet::new(
            Kind::Data,
            false,
            src,
            dst,
            1,
            Body::Data {
                seg_index: 0,
                seg_count: 1,
                payload: &payload,
            },
        );
        let mut bytes = packet.encode_to_vec().unwrap();
        bytes.truncate(HEADER_LEN + 2);
        assert_eq!(Packet::decode(&bytes).unwrap_err(), PacketError::BadBody);
    }

    #[test]
    fn peek_matches_decode_header() {
        let (src, dst) = sample_wids();
        let packet = Packet::new(
            Kind::Data,
            true,
            src,
            dst,
            77,
            Body::Data {
                seg_index: 2,
                seg_count: 5,
                payload: b"peeked",
            },
        );
        let bytes = packet.encode_to_vec().expect("encodes");
        let peeked = Packet::peek(&bytes).expect("peeks");
        assert_eq!(peeked.kind, Kind::Data);
        assert!(peeked.rely);
        assert!(!peeked.compressed);
        assert_eq!(peeked.src, src);
        assert_eq!(peeked.dst, dst);
        assert_eq!(peeked.seq, 77);
        assert!(Packet::peek(&bytes[..10]).is_none());
    }

    #[test]
    fn encode_into_buf_matches_encode_to_vec() {
        let (src, dst) = sample_wids();
        let packet = Packet::new(
            Kind::Data,
            true,
            src,
            dst,
            42,
            Body::Data {
                seg_index: 1,
                seg_count: 3,
                payload: b"zero-copy",
            },
        );
        let mut scratch = Vec::new();
        let len = packet.encode_into_buf(&mut scratch).expect("encodes");
        assert_eq!(len, scratch.len());
        assert_eq!(scratch, packet.encode_to_vec().expect("encodes"));
        let len2 = packet.encode_into_buf(&mut scratch).expect("reuses");
        assert_eq!(len2, len);
    }

    #[test]
    fn hello_body_needs_nonce_and_auth() {
        let (src, dst) = sample_wids();
        let packet = Packet::new(
            Kind::Hello,
            false,
            src,
            dst,
            1,
            Body::Hello {
                alias: "a",
                nonce: [0; HANDSHAKE_NONCE_LEN],
                auth: [0; HANDSHAKE_AUTH_LEN],
                eph: [0; HANDSHAKE_EPH_LEN],
                id_pub: [0; HANDSHAKE_ID_LEN],
                cert: [0; HANDSHAKE_CERT_LEN],
                sig: [0; HANDSHAKE_SIG_LEN],
                cert_from: 0,
                cert_until: 0,
                ttl: 0,
            },
        );
        let bytes = packet.encode_to_vec().unwrap();
        assert_eq!(
            Packet::decode(&bytes[..HEADER_LEN + 1 + 1 + HANDSHAKE_NONCE_LEN]).unwrap_err(),
            PacketError::BadBody
        );
        assert_eq!(
            Packet::decode(&bytes[..HEADER_LEN + 1]).unwrap_err(),
            PacketError::BadBody
        );
        let mut short_alias = bytes.clone();
        short_alias[HEADER_LEN] = ALIAS_MAX as u8 + 1;
        assert_eq!(
            Packet::decode(&short_alias).unwrap_err(),
            PacketError::BadBody
        );
    }
}
