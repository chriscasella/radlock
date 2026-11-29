//! Fixed 59-byte file header. See "File format" in README.md for the layout.

use crate::error::{Error, Result};
use std::io::Read;

pub const MAGIC: &[u8; 4] = b"RDLK";
pub const VERSION: u8 = 1;
pub const ALG_XCHACHA20POLY1305_STREAM_BE32: u8 = 1;

pub const SALT_LEN: usize = 16;
/// XChaCha20 nonce (24) minus STREAM-BE32 overhead (4-byte counter + 1-byte last flag).
pub const NONCE_PREFIX_LEN: usize = 19;
pub const HEADER_LEN: usize = 4 + 1 + 1 + 1 + 1 + 4 * 4 + SALT_LEN + NONCE_PREFIX_LEN;

// Bounds enforced on decrypt, before running Argon2, so a crafted header can't
// make us allocate huge amounts of memory or spin for hours.
pub const MIN_MEM_KIB: u32 = 8;
pub const MAX_MEM_KIB: u32 = 2 * 1024 * 1024;
pub const MAX_ITERATIONS: u32 = 64;
pub const MAX_PARALLELISM: u32 = 64;
pub const MIN_CHUNK: u32 = 1024;
pub const MAX_CHUNK: u32 = 16 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PayloadKind {
    File = 0,
    Folder = 1,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    pub mem_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

impl Default for KdfParams {
    fn default() -> Self {
        Self {
            mem_kib: 64 * 1024,
            iterations: 3,
            parallelism: 4,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    pub kind: PayloadKind,
    pub kdf: KdfParams,
    pub chunk_size: u32,
    pub salt: [u8; SALT_LEN],
    pub nonce_prefix: [u8; NONCE_PREFIX_LEN],
}

impl Header {
    /// New header with fresh random salt and nonce prefix.
    pub fn new(kind: PayloadKind, kdf: KdfParams, chunk_size: u32) -> Result<Self> {
        let mut salt = [0u8; SALT_LEN];
        let mut nonce_prefix = [0u8; NONCE_PREFIX_LEN];
        getrandom::getrandom(&mut salt).map_err(|e| Error::Io(std::io::Error::other(e.to_string())))?;
        getrandom::getrandom(&mut nonce_prefix).map_err(|e| Error::Io(std::io::Error::other(e.to_string())))?;
        let h = Self {
            kind,
            kdf,
            chunk_size,
            salt,
            nonce_prefix,
        };
        h.validate()?;
        Ok(h)
    }

    pub fn validate(&self) -> Result<()> {
        let k = &self.kdf;
        if k.parallelism == 0 || k.parallelism > MAX_PARALLELISM {
            return Err(Error::InvalidHeader("Argon2 parallelism out of range"));
        }
        // Argon2 requires at least 8 KiB per lane.
        if k.mem_kib < MIN_MEM_KIB.max(8 * k.parallelism) || k.mem_kib > MAX_MEM_KIB {
            return Err(Error::InvalidHeader("Argon2 memory cost out of range"));
        }
        if k.iterations == 0 || k.iterations > MAX_ITERATIONS {
            return Err(Error::InvalidHeader("Argon2 iteration count out of range"));
        }
        if self.chunk_size < MIN_CHUNK || self.chunk_size > MAX_CHUNK {
            return Err(Error::InvalidHeader("chunk size out of range"));
        }
        Ok(())
    }

    pub fn to_bytes(&self) -> [u8; HEADER_LEN] {
        let mut b = [0u8; HEADER_LEN];
        b[0..4].copy_from_slice(MAGIC);
        b[4] = VERSION;
        b[5] = ALG_XCHACHA20POLY1305_STREAM_BE32;
        b[6] = self.kind as u8;
        b[7] = 0;
        b[8..12].copy_from_slice(&self.kdf.mem_kib.to_le_bytes());
        b[12..16].copy_from_slice(&self.kdf.iterations.to_le_bytes());
        b[16..20].copy_from_slice(&self.kdf.parallelism.to_le_bytes());
        b[20..24].copy_from_slice(&self.chunk_size.to_le_bytes());
        b[24..40].copy_from_slice(&self.salt);
        b[40..59].copy_from_slice(&self.nonce_prefix);
        b
    }

    pub fn from_bytes(b: &[u8; HEADER_LEN]) -> Result<Self> {
        if &b[0..4] != MAGIC {
            return Err(Error::BadMagic);
        }
        if b[4] != VERSION {
            return Err(Error::UnsupportedVersion(b[4]));
        }
        if b[5] != ALG_XCHACHA20POLY1305_STREAM_BE32 {
            return Err(Error::UnsupportedAlgorithm(b[5]));
        }
        let kind = match b[6] {
            0 => PayloadKind::File,
            1 => PayloadKind::Folder,
            _ => return Err(Error::InvalidHeader("unknown payload kind")),
        };
        if b[7] != 0 {
            return Err(Error::InvalidHeader("reserved byte is not zero"));
        }
        let u32_at = |i: usize| u32::from_le_bytes(b[i..i + 4].try_into().unwrap());
        let h = Self {
            kind,
            kdf: KdfParams {
                mem_kib: u32_at(8),
                iterations: u32_at(12),
                parallelism: u32_at(16),
            },
            chunk_size: u32_at(20),
            salt: b[24..40].try_into().unwrap(),
            nonce_prefix: b[40..59].try_into().unwrap(),
        };
        h.validate()?;
        Ok(h)
    }

    /// Reads and validates a header. Returns the parsed header and its raw bytes
    /// (the raw bytes are used as AAD).
    pub fn read_from<R: Read>(r: &mut R) -> Result<(Self, [u8; HEADER_LEN])> {
        let mut b = [0u8; HEADER_LEN];
        r.read_exact(&mut b).map_err(|e| match e.kind() {
            std::io::ErrorKind::UnexpectedEof => Error::Truncated,
            _ => Error::Io(e),
        })?;
        Ok((Self::from_bytes(&b)?, b))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_roundtrip() {
        let h = Header::new(PayloadKind::Folder, KdfParams::default(), 65536).unwrap();
        let bytes = h.to_bytes();
        assert_eq!(bytes.len(), 59);
        assert_eq!(Header::from_bytes(&bytes).unwrap(), h);
    }

    #[test]
    fn rejects_huge_memory() {
        let h = Header::new(PayloadKind::File, KdfParams::default(), 65536).unwrap();
        let mut bytes = h.to_bytes();
        bytes[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(matches!(
            Header::from_bytes(&bytes),
            Err(Error::InvalidHeader(_))
        ));
    }
}
