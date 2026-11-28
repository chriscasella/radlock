use crate::error::{Error, Result};
use crate::header::Header;
use argon2::{Algorithm, Argon2, Params, Version};
use zeroize::Zeroizing;

pub const KEY_LEN: usize = 32;

/// Derives the 32-byte file key from the password using the header's Argon2id params.
/// The header must already be validated.
pub fn derive_key(password: &[u8], header: &Header) -> Result<Zeroizing<[u8; KEY_LEN]>> {
    let p = Params::new(
        header.kdf.mem_kib,
        header.kdf.iterations,
        header.kdf.parallelism,
        Some(KEY_LEN),
    )
    .map_err(|e| Error::Kdf(e.to_string()))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, p);
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    argon
        .hash_password_into(password, &header.salt, key.as_mut())
        .map_err(|e| Error::Kdf(e.to_string()))?;
    Ok(key)
}
