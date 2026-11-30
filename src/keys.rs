//! Credentials (password + optional keyfile) and key slots.
//!
//! A v2 file's body is encrypted with a random 32-byte data key. Each key slot stores
//! that data key sealed with XChaCha20-Poly1305 under a key-encryption key:
//!
//! ```text
//! KEK  = Argon2id(password, slot salt, secret = keyfile hash if the slot needs one)
//! slot = XChaCha20-Poly1305(KEK, wrap nonce, data key,
//!                           associated data = header fixed part || slot auth bytes)
//! ```
//!
//! The keyfile hash goes in as Argon2's *secret* input, so the password and the keyfile
//! are both required and neither can be attacked on its own.

use crate::error::{Error, Result};
use crate::header::{
    random, Header, KdfParams, PasswordSlot, Slot, SlotKind, FIXED_LEN, KEY_LEN, SLOT_AUTH_LEN,
    WRAPPED_KEY_LEN,
};
use crate::kdf::argon2id;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::XChaCha20Poly1305;
use std::fs::File;
use std::io::{self, Read};
use std::path::Path;
use zeroize::Zeroizing;

/// Domain-separation context for keyfile hashing (BLAKE3 derive_key mode).
const KEYFILE_CONTEXT: &str = "radlock 2026 keyfile v1";

pub type Key = Zeroizing<[u8; KEY_LEN]>;

/// What the user supplies to unlock (or lock) a file.
#[derive(Clone)]
pub struct Credentials {
    password: Zeroizing<Vec<u8>>,
    keyfile: Option<Key>,
}

impl std::fmt::Debug for Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Credentials")
            .field("keyfile", &self.keyfile.is_some())
            .finish_non_exhaustive()
    }
}

impl Credentials {
    /// Password only.
    pub fn password(password: &[u8]) -> Self {
        Self {
            password: Zeroizing::new(password.to_vec()),
            keyfile: None,
        }
    }

    /// Password plus a keyfile, hashed now (the file is read once).
    pub fn with_keyfile(password: &[u8], keyfile: &Path) -> Result<Self> {
        Ok(Self::password(password).keyfile_hash(keyfile_hash(keyfile)?))
    }

    /// Adds an already-computed keyfile hash.
    pub fn keyfile_hash(mut self, hash: Key) -> Self {
        self.keyfile = Some(hash);
        self
    }

    pub fn has_keyfile(&self) -> bool {
        self.keyfile.is_some()
    }

    fn slot_kind(&self) -> SlotKind {
        if self.has_keyfile() {
            SlotKind::PasswordAndKeyfile
        } else {
            SlotKind::Password
        }
    }

    /// Password-derived key for v1 files (no keyfile support there).
    pub(crate) fn v1_key(&self, kdf: &KdfParams, salt: &[u8; 16]) -> Result<Key> {
        if self.has_keyfile() {
            return Err(Error::KeyfileNotUsed);
        }
        argon2id(&self.password, None, kdf, salt)
    }

    fn kek(&self, slot_kdf: &KdfParams, salt: &[u8; 16]) -> Result<Key> {
        argon2id(
            &self.password,
            self.keyfile.as_ref().map(|k| k.as_slice()),
            slot_kdf,
            salt,
        )
    }
}

/// BLAKE3 (derive-key mode) of a keyfile's entire contents. Any file works; an empty
/// one is refused because it is almost certainly a mistake.
pub fn keyfile_hash(path: &Path) -> Result<Key> {
    let mut f = File::open(path)
        .map_err(|e| Error::Usage(format!("cannot read keyfile {}: {e}", path.display())))?;
    if f.metadata()?.is_dir() {
        return Err(Error::Usage(
            "the keyfile must be a file, not a folder".into(),
        ));
    }
    let mut hasher = blake3::Hasher::new_derive_key(KEYFILE_CONTEXT);
    let mut buf = vec![0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = match f.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        };
        total += n as u64;
        hasher.update(&buf[..n]);
    }
    if total == 0 {
        return Err(Error::Usage(
            "the keyfile is empty; choose a file with content".into(),
        ));
    }
    Ok(Zeroizing::new(*hasher.finalize().as_bytes()))
}

/// A fresh random data key.
pub fn new_data_key() -> Result<Key> {
    Ok(Zeroizing::new(random()?))
}

fn wrap_aad(fixed: &[u8; FIXED_LEN], slot_auth: &[u8; SLOT_AUTH_LEN]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(FIXED_LEN + SLOT_AUTH_LEN);
    aad.extend_from_slice(fixed);
    aad.extend_from_slice(slot_auth);
    aad
}

/// Builds a slot that unlocks `data_key` with `creds`. Runs Argon2 once.
pub fn new_slot(
    creds: &Credentials,
    kdf: KdfParams,
    fixed: &[u8; FIXED_LEN],
    data_key: &[u8; KEY_LEN],
) -> Result<Slot> {
    kdf.validate()?;
    let mut slot = PasswordSlot {
        kind: creds.slot_kind(),
        kdf,
        salt: random()?,
        wrap_nonce: random()?,
        wrapped_key: [0; WRAPPED_KEY_LEN],
    };
    let kek = creds.kek(&slot.kdf, &slot.salt)?;
    let sealed = XChaCha20Poly1305::new(kek.as_ref().into())
        .encrypt(
            (&slot.wrap_nonce).into(),
            Payload {
                msg: data_key,
                aad: &wrap_aad(fixed, &slot.auth_bytes()),
            },
        )
        .map_err(|_| Error::Kdf("key wrapping failed".into()))?;
    slot.wrapped_key.copy_from_slice(&sealed);
    Ok(Slot::Password(slot))
}

fn try_slot(
    creds: &Credentials,
    slot: &PasswordSlot,
    fixed: &[u8; FIXED_LEN],
) -> Result<Option<Key>> {
    let kek = creds.kek(&slot.kdf, &slot.salt)?;
    let opened = XChaCha20Poly1305::new(kek.as_ref().into()).decrypt(
        (&slot.wrap_nonce).into(),
        Payload {
            msg: &slot.wrapped_key,
            aad: &wrap_aad(fixed, &slot.auth_bytes()),
        },
    );
    Ok(opened.ok().map(|pt| {
        let pt = Zeroizing::new(pt);
        let mut key = Zeroizing::new([0u8; KEY_LEN]);
        key.copy_from_slice(&pt);
        key
    }))
}

/// Unwraps the data key. Only password slots of the matching kind are tried, so a
/// missing or unexpected keyfile is reported without running Argon2. Returns the index
/// of the slot that opened.
pub fn unlock(creds: &Credentials, header: &Header) -> Result<(usize, Key)> {
    if header.password_slots().next().is_none() {
        // Only slot types from a later version: nothing here can open it.
        return Err(Error::NeedsNewerVersion);
    }
    let want = creds.slot_kind();
    if !header.password_slots().any(|(_, s)| s.kind == want) {
        return Err(if creds.has_keyfile() {
            Error::KeyfileNotUsed
        } else {
            Error::KeyfileRequired
        });
    }
    let fixed = header.fixed_bytes();
    for (i, slot) in header.password_slots() {
        if slot.kind == want {
            if let Some(key) = try_slot(creds, slot, &fixed)? {
                return Ok((i, key));
            }
        }
    }
    Err(Error::Authentication)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::header::PayloadKind;

    const FAST: KdfParams = KdfParams {
        mem_kib: 64,
        iterations: 1,
        parallelism: 1,
    };

    fn header_for(creds: &Credentials) -> (Header, Key) {
        let mut h = Header::new(PayloadKind::File, 4096).unwrap();
        let dek = new_data_key().unwrap();
        h.slots
            .push(new_slot(creds, FAST, &h.fixed_bytes(), &dek).unwrap());
        (h, dek)
    }

    #[test]
    fn password_slot_roundtrip() {
        let c = Credentials::password(b"pw");
        let (h, dek) = header_for(&c);
        let (i, got) = unlock(&c, &h).unwrap();
        assert_eq!((i, *got), (0, *dek));
        assert!(matches!(
            unlock(&Credentials::password(b"nope"), &h),
            Err(Error::Authentication)
        ));
    }

    #[test]
    fn keyfile_is_required_and_checked() {
        let c = Credentials::password(b"pw").keyfile_hash(Zeroizing::new([1; 32]));
        let (h, dek) = header_for(&c);
        assert_eq!(*unlock(&c, &h).unwrap().1, *dek);
        assert!(matches!(
            unlock(&Credentials::password(b"pw"), &h),
            Err(Error::KeyfileRequired)
        ));
        let wrong = Credentials::password(b"pw").keyfile_hash(Zeroizing::new([2; 32]));
        assert!(matches!(unlock(&wrong, &h), Err(Error::Authentication)));
    }

    #[test]
    fn unexpected_keyfile_is_reported() {
        let (h, _) = header_for(&Credentials::password(b"pw"));
        let c = Credentials::password(b"pw").keyfile_hash(Zeroizing::new([1; 32]));
        assert!(matches!(unlock(&c, &h), Err(Error::KeyfileNotUsed)));
    }

    #[test]
    fn slot_is_bound_to_its_header() {
        let c = Credentials::password(b"pw");
        let (mut a, _) = header_for(&c);
        let (b, _) = header_for(&c);
        a.slots[0] = b.slots[0].clone(); // transplant: different fixed part
        assert!(matches!(unlock(&c, &a), Err(Error::Authentication)));
    }

    #[test]
    fn every_slot_byte_is_authenticated() {
        let c = Credentials::password(b"pw");
        let (h, _) = header_for(&c);
        let good = h.slots[0].to_bytes();
        // Skip the type byte (changes which slots are tried) and the reserved and KDF
        // bytes (rejected by parsing); flip salt, nonce and wrapped key bytes.
        for i in 16..good.len() {
            let mut b = good;
            b[i] ^= 1;
            let mut t = h.clone();
            t.slots[0] = Slot::from_bytes(&b).unwrap();
            assert!(
                matches!(unlock(&c, &t), Err(Error::Authentication)),
                "byte {i}"
            );
        }
    }

    #[test]
    fn unknown_slots_are_skipped() {
        let c = Credentials::password(b"pw");
        let (mut h, dek) = header_for(&c);
        let mut raw = [0x5A; crate::header::SLOT_LEN];
        raw[0] = 9;
        h.slots.insert(0, Slot::Unknown(Box::new(raw)));
        let (i, got) = unlock(&c, &h).unwrap();
        assert_eq!((i, *got), (1, *dek));

        h.slots.remove(1);
        assert!(matches!(unlock(&c, &h), Err(Error::NeedsNewerVersion)));
    }

    #[test]
    fn keyfile_hash_reads_content_and_rejects_empty() {
        let dir = tempfile::tempdir().unwrap();
        let a = dir.path().join("a");
        let b = dir.path().join("b");
        std::fs::write(&a, b"one").unwrap();
        std::fs::write(&b, b"two").unwrap();
        assert_ne!(*keyfile_hash(&a).unwrap(), *keyfile_hash(&b).unwrap());
        assert_eq!(*keyfile_hash(&a).unwrap(), *keyfile_hash(&a).unwrap());
        let empty = dir.path().join("e");
        std::fs::write(&empty, b"").unwrap();
        assert!(keyfile_hash(&empty).is_err());
        assert!(keyfile_hash(dir.path()).is_err());
    }
}
