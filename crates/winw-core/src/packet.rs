use std::fmt;

use crate::wid::{Wid, WID_BYTES};

pub const MAGIC: u16 = 0x574e;
pub const VERSION: u8 = 1;
pub const FLAG_RELY: u8 = 0x01;
pub const HEADER_LEN: usize = 22;
pub const MAX_DATAGRAM: usize = 1200;
pub const SEG_MAX: usize = 1024;
pub const ALIAS_MAX: usize = 32;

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

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Body {
    Data {
        seg_index: u16,
        seg_count: u16,
        payload: Vec<u8>,
    },
    Ack {
        block_index: u16,
        bitmap: Vec<u8>,
    },
    Hello {
        alias: String,
    },
    Ping,
    Pong,
    Bye,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet {
    pub kind: Kind,
    pub rely: bool,
    pub src: Wid,
    pub dst: Wid,
    pub seq: u32,
    pub body: Body,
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

impl Packet {
    pub fn new(kind: Kind, rely: bool, src: Wid, dst: Wid, seq: u32, body: Body) -> Self {
        Packet {
            kind,
            rely,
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
            Body::Hello { alias } => {
                let bytes = alias.as_bytes();
                if bytes.len() > ALIAS_MAX {
                    return Err(PacketError::BadAlias);
                }
                out.push(bytes.len() as u8);
                out.extend_from_slice(bytes);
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

    pub fn decode(buf: &[u8]) -> Result<Self, PacketError> {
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
                    payload: rest[4..].to_vec(),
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
                    bitmap: rest[3..3 + len].to_vec(),
                }
            }
            Kind::Hello => {
                if rest.is_empty() {
                    return Err(PacketError::BadBody);
                }
                let len = rest[0] as usize;
                if len > ALIAS_MAX || rest.len() < 1 + len {
                    return Err(PacketError::BadBody);
                }
                let alias = std::str::from_utf8(&rest[1..1 + len])
                    .map_err(|_| PacketError::BadAlias)?
                    .to_owned();
                Body::Hello { alias }
            }
            Kind::Ping => Body::Ping,
            Kind::Pong => Body::Pong,
            Kind::Bye => Body::Bye,
        };
        Ok(Packet {
            kind,
            rely,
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
        let packet = Packet::new(
            Kind::Data,
            true,
            src,
            dst,
            42,
            Body::Data {
                seg_index: 3,
                seg_count: 7,
                payload: vec![b'x'; 100],
            },
        );
        let bytes = packet.encode_to_vec().unwrap();
        assert_eq!(Packet::decode(&bytes).unwrap(), packet);
        assert!(packet.rely);
    }

    #[test]
    fn all_kinds_roundtrip() {
        let (src, dst) = sample_wids();
        let bodies = [
            (
                Kind::Ack,
                Body::Ack {
                    block_index: 2,
                    bitmap: vec![0b1010_0101, 0x00],
                },
            ),
            (Kind::Ping, Body::Ping),
            (Kind::Pong, Body::Pong),
            (
                Kind::Hello,
                Body::Hello {
                    alias: "alpha".into(),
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
        let packet = Packet::new(
            Kind::Hello,
            false,
            src,
            dst,
            1,
            Body::Hello {
                alias: "a".repeat(64),
            },
        );
        assert_eq!(packet.encode_to_vec().unwrap_err(), PacketError::BadAlias);
    }

    #[test]
    fn data_body_needs_four_bytes() {
        let (src, dst) = sample_wids();
        let packet = Packet::new(
            Kind::Data,
            false,
            src,
            dst,
            1,
            Body::Data {
                seg_index: 0,
                seg_count: 1,
                payload: vec![],
            },
        );
        let mut bytes = packet.encode_to_vec().unwrap();
        bytes.truncate(HEADER_LEN + 2);
        assert_eq!(Packet::decode(&bytes).unwrap_err(), PacketError::BadBody);
    }
}
