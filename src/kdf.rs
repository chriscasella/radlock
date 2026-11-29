//! Argon2id key derivation.

use crate::error::{Error, Result};
use crate::header::{KdfParams, KEY_LEN, SALT_LEN};
use argon2::{Algorithm, Argon2, Params, Version};
use zeroize::Zeroizing;

/// Argon2id(password, salt), with `secret` (the keyfile hash) as Argon2's secret input
/// when given. `kdf` must already be validated.
pub fn argon2id(
    password: &[u8],
    secret: Option<&[u8]>,
    kdf: &KdfParams,
    salt: &[u8; SALT_LEN],
) -> Result<Zeroizing<[u8; KEY_LEN]>> {
    let p = Params::new(kdf.mem_kib, kdf.iterations, kdf.parallelism, Some(KEY_LEN))
        .map_err(|e| Error::Kdf(e.to_string()))?;
    let argon = match secret {
        Some(s) => Argon2::new_with_secret(s, Algorithm::Argon2id, Version::V0x13, p)
            .map_err(|e| Error::Kdf(e.to_string()))?,
        None => Argon2::new(Algorithm::Argon2id, Version::V0x13, p),
    };
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    argon
        .hash_password_into(password, salt, key.as_mut())
        .map_err(|e| Error::Kdf(e.to_string()))?;
    Ok(key)
}
