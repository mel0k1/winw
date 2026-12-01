use std::fmt;

pub const WID_BYTES: usize = 6;
pub const WID_CHARS: usize = 8;
pub const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789#!";
pub const DISPLAY_PREFIX: char = '~';

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Wid([u8; WID_BYTES]);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WidError {
    BadLength,
    BadChar(char),
}

impl fmt::Display for WidError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WidError::BadLength => write!(f, "wid must be {WID_CHARS} symbols"),
            WidError::BadChar(c) => write!(f, "symbol {c:?} is outside the winw alphabet"),
        }
    }
}

impl std::error::Error for WidError {}

impl Wid {
    pub const BROADCAST: Wid = Wid([0xff; WID_BYTES]);

    pub const fn from_bytes(bytes: [u8; WID_BYTES]) -> Self {
        Wid(bytes)
    }

    pub const fn as_bytes(&self) -> [u8; WID_BYTES] {
        self.0
    }

    pub fn random() -> Self {
        let mut state = entropy();
        let mut bytes = [0u8; WID_BYTES];
        for byte in bytes.iter_mut() {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            *byte = (state >> 29) as u8;
        }
        Wid(bytes)
    }

    pub fn encode(&self) -> String {
        let mut packed: u64 = 0;
        for byte in self.0 {
            packed = packed << 8 | byte as u64;
        }
        let mut out = String::with_capacity(WID_CHARS);
        for i in 0..WID_CHARS {
            let shift = 48 - 6 * (i + 1);
            let index = ((packed >> shift) & 0x3f) as usize;
            out.push(ALPHABET[index] as char);
        }
        out
    }

    pub fn decode(text: &str) -> Result<Self, WidError> {
        let trimmed = text.strip_prefix(DISPLAY_PREFIX).unwrap_or(text);
        if trimmed.chars().count() != WID_CHARS {
            return Err(WidError::BadLength);
        }
        let mut packed: u64 = 0;
        for c in trimmed.chars() {
            let index = ALPHABET
                .iter()
                .position(|a| *a as char == c)
                .ok_or(WidError::BadChar(c))?;
            packed = packed << 6 | index as u64;
        }
        let mut bytes = [0u8; WID_BYTES];
        for (i, byte) in bytes.iter_mut().enumerate() {
            *byte = (packed >> (48 - 8 * (i + 1))) as u8;
        }
        Ok(Wid(bytes))
    }
}

impl fmt::Display for Wid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{DISPLAY_PREFIX}")?;
        f.write_str(&self.encode())
    }
}

fn entropy() -> u64 {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    use std::time::{SystemTime, UNIX_EPOCH};

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let pid = std::process::id() as u64;
    let hasher = RandomState::new().build_hasher();
    nanos.rotate_left(17) ^ hasher.finish() ^ pid.rotate_left(43)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_random_wids() {
        for _ in 0..512 {
            let wid = Wid::random();
            assert_eq!(Wid::decode(&wid.encode()).unwrap(), wid);
            assert_eq!(Wid::decode(&wid.to_string()).unwrap(), wid);
        }
    }

    #[test]
    fn zero_wid_encodes_to_letter_a() {
        assert_eq!(Wid::from_bytes([0u8; WID_BYTES]).encode(), "AAAAAAAA");
    }

    #[test]
    fn broadcast_encodes_to_exclamations() {
        assert_eq!(Wid::BROADCAST.encode(), "!!!!!!!!");
        assert_eq!(Wid::decode("!!!!!!!!").unwrap(), Wid::BROADCAST);
    }

    #[test]
    fn tilde_prefix_is_optional() {
        assert_eq!(
            Wid::decode("~AAAAAAAA").unwrap(),
            Wid::decode("AAAAAAAA").unwrap()
        );
    }

    #[test]
    fn rejects_bad_symbols_and_lengths() {
        assert_eq!(Wid::decode("AAAAAA0?").unwrap_err(), WidError::BadChar('?'));
        assert_eq!(Wid::decode("AAAA").unwrap_err(), WidError::BadLength);
    }
}
