//! File headers. See "File format" in README.md for the layout.
//!
//! **Version 2** (written by Radlock 0.3+) uses envelope encryption: the body is
//! encrypted with a random data key, and each *key slot* holds that data key wrapped by
//! a key derived from the password (and optional keyfile). Changing the password only
//! rewrites a slot.
//!
//! ```text
//! fixed part (31 bytes, authenticated by every body chunk)
//!   0  magic "RDLK" | 4 version=2 | 5 algorithm | 6 payload kind | 7 feature flags
//!   8  chunk size u32 | 12 stream nonce prefix [19]
//! 31 slot count u8 (1..=8)
//! 32 slots, SLOT_LEN bytes each
//! ```
//!
//! **Version 1** (Radlock 0.1–0.2) derived the body key straight from the password.
//! It is still read, never written.

use crate::error::{Error, Result};
use std::io::Read;

pub const MAGIC: &[u8; 4] = b"RDLK";
/// Version written by this build.
pub const VERSION: u8 = 2;
pub const VERSION_V1: u8 = 1;
pub const ALG_XCHACHA20POLY1305_STREAM_BE32: u8 = 1;
/// Same cipher, plus Reed-Solomon recovery data and a copy of the header at the end
/// (see `recovery`). v2 only.
pub const ALG_XCHACHA20POLY1305_STREAM_BE32_RS: u8 = 2;
/// Marks the end of a file with recovery data: `[header copy][u32 header length][this]`.
pub const COPY_MAGIC: &[u8; 8] = b"RDLKCOPY";
pub const COPY_FOOTER_LEN: usize = 4 + COPY_MAGIC.len();

/// v2 header byte 7, bit 0: the payload was compressed with zstd before encrypting.
pub const FLAG_ZSTD: u8 = 1;
/// Every flag this version understands; any other set bit needs a newer version.
pub const KNOWN_FLAGS: u8 = FLAG_ZSTD;

pub const SALT_LEN: usize = 16;
/// XChaCha20 nonce (24) minus STREAM-BE32 overhead (4-byte counter + 1-byte last flag).
pub const NONCE_PREFIX_LEN: usize = 19;
pub const KEY_LEN: usize = 32;
pub const WRAP_NONCE_LEN: usize = 24;
pub const WRAPPED_KEY_LEN: usize = KEY_LEN + 16;

/// v2 fixed part: everything the body chunks authenticate.
pub const FIXED_LEN: usize = 4 + 1 + 1 + 1 + 1 + 4 + NONCE_PREFIX_LEN;
/// Bytes of a slot covered by its own wrap authentication (everything before the
/// wrapped key itself).
pub const SLOT_AUTH_LEN: usize = 1 + 3 + 4 * 3 + SALT_LEN + WRAP_NONCE_LEN;
pub const SLOT_LEN: usize = SLOT_AUTH_LEN + WRAPPED_KEY_LEN;
pub const MAX_SLOTS: u8 = 8;
/// Length of a v1 header.
pub const V1_HEADER_LEN: usize = 4 + 1 + 1 + 1 + 1 + 4 * 4 + SALT_LEN + NONCE_PREFIX_LEN;

/// Length of a v2 header with `slots` key slots.
pub const fn header_len(slots: usize) -> usize {
    FIXED_LEN + 1 + slots * SLOT_LEN
}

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

impl PayloadKind {
    fn from_byte(b: u8) -> Result<Self> {
        match b {
            0 => Ok(PayloadKind::File),
            1 => Ok(PayloadKind::Folder),
            _ => Err(Error::InvalidHeader("unknown payload kind")),
        }
    }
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

impl KdfParams {
    pub fn validate(&self) -> Result<()> {
        if self.parallelism == 0 || self.parallelism > MAX_PARALLELISM {
            return Err(Error::InvalidHeader("Argon2 parallelism out of range"));
        }
        // Argon2 requires at least 8 KiB per lane.
        if self.mem_kib < MIN_MEM_KIB.max(8 * self.parallelism) || self.mem_kib > MAX_MEM_KIB {
            return Err(Error::InvalidHeader("Argon2 memory cost out of range"));
        }
        if self.iterations == 0 || self.iterations > MAX_ITERATIONS {
            return Err(Error::InvalidHeader("Argon2 iteration count out of range"));
        }
        Ok(())
    }

    fn write(&self, b: &mut [u8]) {
        b[0..4].copy_from_slice(&self.mem_kib.to_le_bytes());
        b[4..8].copy_from_slice(&self.iterations.to_le_bytes());
        b[8..12].copy_from_slice(&self.parallelism.to_le_bytes());
    }

    fn read(b: &[u8]) -> Self {
        let u32_at = |i: usize| u32::from_le_bytes(b[i..i + 4].try_into().unwrap());
        Self {
            mem_kib: u32_at(0),
            iterations: u32_at(4),
            parallelism: u32_at(8),
        }
    }
}

fn validate_recovery_chunk(chunk_size: u32) -> Result<()> {
    if chunk_size % 2 != 0 {
        return Err(Error::InvalidHeader("recovery data needs an even chunk size"));
    }
    Ok(())
}

fn validate_chunk(chunk_size: u32) -> Result<()> {
    if !(MIN_CHUNK..=MAX_CHUNK).contains(&chunk_size) {
        return Err(Error::InvalidHeader("chunk size out of range"));
    }
    Ok(())
}

pub(crate) fn random<const N: usize>() -> Result<[u8; N]> {
    let mut b = [0u8; N];
    getrandom::getrandom(&mut b).map_err(|e| Error::Io(std::io::Error::other(e.to_string())))?;
    Ok(b)
}

// ---------------------------------------------------------------------------
// Version 2
// ---------------------------------------------------------------------------

/// What a password slot needs to unlock it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlotKind {
    Password = 1,
    PasswordAndKeyfile = 2,
}

/// One way to unlock the file.
///
/// Slot types this version doesn't know (added by a later version) are kept as raw
/// bytes: they're never tried when unlocking, but they survive a password change, and
/// the file still opens with any slot this version does know.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Slot {
    Password(PasswordSlot),
    Unknown(Box<[u8; SLOT_LEN]>),
}

/// The data key, wrapped by a key derived from a password (and optional keyfile).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasswordSlot {
    pub kind: SlotKind,
    pub kdf: KdfParams,
    pub salt: [u8; SALT_LEN],
    pub wrap_nonce: [u8; WRAP_NONCE_LEN],
    pub wrapped_key: [u8; WRAPPED_KEY_LEN],
}

impl PasswordSlot {
    pub fn to_bytes(&self) -> [u8; SLOT_LEN] {
        let mut b = [0u8; SLOT_LEN];
        b[0] = self.kind as u8;
        // b[1..4] reserved, zero
        self.kdf.write(&mut b[4..16]);
        b[16..32].copy_from_slice(&self.salt);
        b[32..56].copy_from_slice(&self.wrap_nonce);
        b[56..].copy_from_slice(&self.wrapped_key);
        b
    }

    fn from_bytes(kind: SlotKind, b: &[u8; SLOT_LEN]) -> Result<Self> {
        if b[1..4] != [0, 0, 0] {
            return Err(Error::InvalidHeader("reserved slot bytes are not zero"));
        }
        let s = Self {
            kind,
            kdf: KdfParams::read(&b[4..16]),
            salt: b[16..32].try_into().unwrap(),
            wrap_nonce: b[32..56].try_into().unwrap(),
            wrapped_key: b[56..].try_into().unwrap(),
        };
        s.kdf.validate()?;
        Ok(s)
    }

    /// The bytes this slot's wrap authenticates (all but the wrapped key).
    pub fn auth_bytes(&self) -> [u8; SLOT_AUTH_LEN] {
        self.to_bytes()[..SLOT_AUTH_LEN].try_into().unwrap()
    }
}

impl Slot {
    pub fn to_bytes(&self) -> [u8; SLOT_LEN] {
        match self {
            Slot::Password(s) => s.to_bytes(),
            Slot::Unknown(raw) => **raw,
        }
    }

    /// Parses a slot. Each known type validates its own fields; type 0 is never valid,
    /// and any other unknown type is kept as-is.
    pub fn from_bytes(b: &[u8; SLOT_LEN]) -> Result<Self> {
        match b[0] {
            0 => Err(Error::InvalidHeader("key slot type is zero")),
            1 => PasswordSlot::from_bytes(SlotKind::Password, b).map(Slot::Password),
            2 => PasswordSlot::from_bytes(SlotKind::PasswordAndKeyfile, b).map(Slot::Password),
            _ => Ok(Slot::Unknown(Box::new(*b))),
        }
    }

    pub fn as_password(&self) -> Option<&PasswordSlot> {
        match self {
            Slot::Password(s) => Some(s),
            Slot::Unknown(_) => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    pub kind: PayloadKind,
    pub chunk_size: u32,
    /// Algorithm 2: the body carries recovery data and the header is repeated at the end.
    pub recovery: bool,
    /// The payload is zstd-compressed (flag in byte 7, so every chunk authenticates it).
    pub compressed: bool,
    pub nonce_prefix: [u8; NONCE_PREFIX_LEN],
    pub slots: Vec<Slot>,
}

impl Header {
    /// New header with a fresh random nonce prefix and no slots yet.
    pub fn new(kind: PayloadKind, chunk_size: u32) -> Result<Self> {
        validate_chunk(chunk_size)?;
        Ok(Self {
            kind,
            chunk_size,
            recovery: false,
            compressed: false,
            nonce_prefix: random()?,
            slots: Vec::new(),
        })
    }

    /// Switches to algorithm 2 (recovery data). The chunk size must be even, because
    /// Reed-Solomon shards (chunk + 16-byte tag) must be.
    pub fn with_recovery(mut self) -> Result<Self> {
        validate_recovery_chunk(self.chunk_size)?;
        self.recovery = true;
        Ok(self)
    }

    fn flags(&self) -> u8 {
        if self.compressed {
            FLAG_ZSTD
        } else {
            0
        }
    }

    fn algorithm(&self) -> u8 {
        if self.recovery {
            ALG_XCHACHA20POLY1305_STREAM_BE32_RS
        } else {
            ALG_XCHACHA20POLY1305_STREAM_BE32
        }
    }

    /// The part every body chunk authenticates. Independent of the slots, so slots can
    /// be rewritten without touching the body.
    pub fn fixed_bytes(&self) -> [u8; FIXED_LEN] {
        let mut b = [0u8; FIXED_LEN];
        b[0..4].copy_from_slice(MAGIC);
        b[4] = VERSION;
        b[5] = self.algorithm();
        b[6] = self.kind as u8;
        b[7] = self.flags();
        b[8..12].copy_from_slice(&self.chunk_size.to_le_bytes());
        b[12..31].copy_from_slice(&self.nonce_prefix);
        b
    }

    /// Size of the encoded header in bytes.
    pub fn encoded_len(&self) -> usize {
        header_len(self.slots.len())
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        assert!(
            (1..=MAX_SLOTS as usize).contains(&self.slots.len()),
            "a header needs 1..=8 key slots"
        );
        let mut b = Vec::with_capacity(self.encoded_len());
        b.extend_from_slice(&self.fixed_bytes());
        b.push(self.slots.len() as u8);
        for s in &self.slots {
            b.extend_from_slice(&s.to_bytes());
        }
        b
    }

    /// Parses the rest of a v2 header; `prefix` is the magic and version already read.
    fn parse_after_version<R: Read>(prefix: [u8; 5], r: &mut R) -> Result<Self> {
        let mut fixed = [0u8; FIXED_LEN];
        fixed[..5].copy_from_slice(&prefix);
        read_exact(r, &mut fixed[5..])?;
        let recovery = match fixed[5] {
            ALG_XCHACHA20POLY1305_STREAM_BE32 => false,
            ALG_XCHACHA20POLY1305_STREAM_BE32_RS => true,
            other => return Err(Error::UnsupportedAlgorithm(other)),
        };
        let kind = PayloadKind::from_byte(fixed[6])?;
        let flags = fixed[7];
        if flags & !KNOWN_FLAGS != 0 {
            // A feature from a later version.
            return Err(Error::NeedsNewerVersion);
        }
        let chunk_size = u32::from_le_bytes(fixed[8..12].try_into().unwrap());
        validate_chunk(chunk_size)?;
        if recovery {
            validate_recovery_chunk(chunk_size)?;
        }
        let mut count = [0u8; 1];
        read_exact(r, &mut count)?;
        if count[0] == 0 || count[0] > MAX_SLOTS {
            return Err(Error::InvalidHeader("key slot count out of range"));
        }
        let mut slots = Vec::with_capacity(count[0] as usize);
        for _ in 0..count[0] {
            let mut s = [0u8; SLOT_LEN];
            read_exact(r, &mut s)?;
            slots.push(Slot::from_bytes(&s)?);
        }
        Ok(Self {
            kind,
            chunk_size,
            recovery,
            compressed: flags & FLAG_ZSTD != 0,
            nonce_prefix: fixed[12..31].try_into().unwrap(),
            slots,
        })
    }

    /// The slots this version can try, with their indexes.
    pub fn password_slots(&self) -> impl Iterator<Item = (usize, &PasswordSlot)> {
        self.slots
            .iter()
            .enumerate()
            .filter_map(|(i, s)| s.as_password().map(|p| (i, p)))
    }

    /// True if there are password slots and every one needs a keyfile (so one must be
    /// supplied).
    pub fn needs_keyfile(&self) -> bool {
        let mut slots = self.password_slots().peekable();
        slots.peek().is_some() && slots.all(|(_, s)| s.kind == SlotKind::PasswordAndKeyfile)
    }
}

// ---------------------------------------------------------------------------
// Version 1 (read-only)
// ---------------------------------------------------------------------------

/// A version 1 header: the body key is Argon2id(password, salt) directly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeaderV1 {
    pub kind: PayloadKind,
    pub kdf: KdfParams,
    pub chunk_size: u32,
    pub salt: [u8; SALT_LEN],
    pub nonce_prefix: [u8; NONCE_PREFIX_LEN],
}

impl HeaderV1 {
    fn parse_after_version<R: Read>(
        prefix: [u8; 5],
        r: &mut R,
    ) -> Result<(Self, [u8; V1_HEADER_LEN])> {
        let mut b = [0u8; V1_HEADER_LEN];
        b[..5].copy_from_slice(&prefix);
        read_exact(r, &mut b[5..])?;
        if b[5] != ALG_XCHACHA20POLY1305_STREAM_BE32 {
            return Err(Error::UnsupportedAlgorithm(b[5]));
        }
        let kind = PayloadKind::from_byte(b[6])?;
        if b[7] != 0 {
            return Err(Error::InvalidHeader("reserved byte is not zero"));
        }
        let kdf = KdfParams::read(&b[8..20]);
        kdf.validate()?;
        let chunk_size = u32::from_le_bytes(b[20..24].try_into().unwrap());
        validate_chunk(chunk_size)?;
        let h = Self {
            kind,
            kdf,
            chunk_size,
            salt: b[24..40].try_into().unwrap(),
            nonce_prefix: b[40..59].try_into().unwrap(),
        };
        Ok((h, b))
    }
}

// ---------------------------------------------------------------------------
// Reading either version
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub enum AnyHeader {
    /// v1 header and its raw bytes (the body's associated data).
    V1(HeaderV1, [u8; V1_HEADER_LEN]),
    V2(Header),
}

impl AnyHeader {
    pub fn kind(&self) -> PayloadKind {
        match self {
            AnyHeader::V1(h, _) => h.kind,
            AnyHeader::V2(h) => h.kind,
        }
    }

    pub fn needs_keyfile(&self) -> bool {
        match self {
            AnyHeader::V1(..) => false,
            AnyHeader::V2(h) => h.needs_keyfile(),
        }
    }

    pub fn compressed(&self) -> bool {
        matches!(self, AnyHeader::V2(h) if h.compressed)
    }
}

fn read_exact<R: Read>(r: &mut R, buf: &mut [u8]) -> Result<()> {
    r.read_exact(buf).map_err(|e| match e.kind() {
        std::io::ErrorKind::UnexpectedEof => Error::Truncated,
        _ => Error::Io(e),
    })
}

/// Reads and validates a header of any supported version, leaving `r` at the body.
pub fn read_header<R: Read>(r: &mut R) -> Result<AnyHeader> {
    let mut prefix = [0u8; 5];
    read_exact(r, &mut prefix)?;
    if &prefix[0..4] != MAGIC {
        return Err(Error::BadMagic);
    }
    match prefix[4] {
        VERSION => Ok(AnyHeader::V2(Header::parse_after_version(prefix, r)?)),
        VERSION_V1 => {
            let (h, raw) = HeaderV1::parse_after_version(prefix, r)?;
            Ok(AnyHeader::V1(h, raw))
        }
        v => Err(Error::UnsupportedVersion(v)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn slot(kind: SlotKind) -> Slot {
        Slot::Password(PasswordSlot {
            kind,
            kdf: KdfParams::default(),
            salt: [7; SALT_LEN],
            wrap_nonce: [9; WRAP_NONCE_LEN],
            wrapped_key: [3; WRAPPED_KEY_LEN],
        })
    }

    fn unknown_slot(kind: u8) -> Slot {
        let mut raw = [0xA5; SLOT_LEN];
        raw[0] = kind;
        Slot::Unknown(Box::new(raw))
    }

    fn header(slots: usize) -> Header {
        let mut h = Header::new(PayloadKind::Folder, 65536).unwrap();
        h.slots = (0..slots).map(|_| slot(SlotKind::Password)).collect();
        h
    }

    #[test]
    fn layout_sizes() {
        assert_eq!(FIXED_LEN, 31);
        assert_eq!(SLOT_LEN, 104);
        assert_eq!(header_len(1), 136);
        assert_eq!(V1_HEADER_LEN, 59);
    }

    #[test]
    fn v2_roundtrip() {
        for n in [1, 3, MAX_SLOTS as usize] {
            let h = header(n);
            let bytes = h.to_bytes();
            assert_eq!(bytes.len(), h.encoded_len());
            match read_header(&mut bytes.as_slice()).unwrap() {
                AnyHeader::V2(parsed) => assert_eq!(parsed, h),
                other => panic!("parsed as {other:?}"),
            }
        }
    }

    #[test]
    fn fixed_part_ignores_slots() {
        let mut h = header(1);
        let before = h.fixed_bytes();
        h.slots[0] = slot(SlotKind::PasswordAndKeyfile);
        h.slots.push(slot(SlotKind::Password));
        assert_eq!(h.fixed_bytes(), before);
    }

    #[test]
    fn rejects_bad_slot_counts_and_params() {
        let bytes = header(1).to_bytes();
        for count in [0u8, MAX_SLOTS + 1] {
            let mut b = bytes.clone();
            b[FIXED_LEN] = count;
            assert!(matches!(
                read_header(&mut b.as_slice()),
                Err(Error::InvalidHeader(_))
            ));
        }
        let mut b = bytes.clone();
        let mem = FIXED_LEN + 1 + 4;
        b[mem..mem + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(matches!(
            read_header(&mut b.as_slice()),
            Err(Error::InvalidHeader(_))
        ));
        let mut b = bytes;
        b[FIXED_LEN + 1] = 0; // slot type zero is never valid
        assert!(matches!(
            read_header(&mut b.as_slice()),
            Err(Error::InvalidHeader(_))
        ));
    }

    #[test]
    fn unknown_slot_types_are_kept_verbatim() {
        let mut h = header(1);
        h.slots.insert(0, unknown_slot(9));
        h.slots.push(unknown_slot(200));
        let bytes = h.to_bytes();
        match read_header(&mut bytes.as_slice()).unwrap() {
            AnyHeader::V2(parsed) => {
                assert_eq!(parsed, h);
                assert_eq!(parsed.to_bytes(), bytes);
                let usable: Vec<usize> = parsed.password_slots().map(|(i, _)| i).collect();
                assert_eq!(usable, [1]);
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn unknown_feature_flags_need_a_newer_version() {
        for flag in (0..8).map(|bit| 1u8 << bit).filter(|f| f & KNOWN_FLAGS == 0) {
            let mut b = header(1).to_bytes();
            b[7] = flag;
            assert!(matches!(
                read_header(&mut b.as_slice()),
                Err(Error::NeedsNewerVersion)
            ));
        }
    }

    #[test]
    fn compression_flag_roundtrips_and_is_in_the_fixed_part() {
        let mut h = header(1);
        let plain = h.fixed_bytes();
        h.compressed = true;
        assert_eq!(h.fixed_bytes()[7], FLAG_ZSTD);
        assert_ne!(h.fixed_bytes(), plain, "the body authenticates the flag");
        match read_header(&mut h.to_bytes().as_slice()).unwrap() {
            AnyHeader::V2(parsed) => assert!(parsed.compressed),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn needs_keyfile_only_when_every_password_slot_does() {
        let mut h = header(1);
        assert!(!h.needs_keyfile());
        h.slots[0] = slot(SlotKind::PasswordAndKeyfile);
        assert!(h.needs_keyfile());
        h.slots.push(unknown_slot(9));
        assert!(h.needs_keyfile(), "unknown slots don't count");
        h.slots.push(slot(SlotKind::Password));
        assert!(!h.needs_keyfile());
        h.slots = vec![unknown_slot(9)];
        assert!(!h.needs_keyfile(), "no password slots: nothing to ask for");
    }

    #[test]
    fn recovery_flag_roundtrips_and_needs_even_chunks() {
        let mut h = header(1).with_recovery().unwrap();
        assert_eq!(h.fixed_bytes()[5], ALG_XCHACHA20POLY1305_STREAM_BE32_RS);
        match read_header(&mut h.to_bytes().as_slice()).unwrap() {
            AnyHeader::V2(parsed) => assert!(parsed.recovery),
            other => panic!("{other:?}"),
        }
        h.chunk_size = 4097;
        assert!(h.clone().with_recovery().is_err());
        assert!(read_header(&mut h.to_bytes().as_slice()).is_err());
        let mut b = header(1).to_bytes();
        b[5] = 3;
        assert!(matches!(read_header(&mut b.as_slice()), Err(Error::UnsupportedAlgorithm(3))));
    }

    #[test]
    fn unknown_version_is_reported() {
        let mut b = header(1).to_bytes();
        b[4] = 9;
        assert!(matches!(
            read_header(&mut b.as_slice()),
            Err(Error::UnsupportedVersion(9))
        ));
    }
}
