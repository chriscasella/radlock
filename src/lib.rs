//! Radlock: local password-based file and folder encryption.
//! The on-disk format is documented under "File format" in README.md.

pub mod error;
pub mod header;
pub mod kdf;
pub mod ops;
#[cfg(windows)]
pub mod shell;
pub mod stream;

pub use error::{Error, Result};
pub use header::{KdfParams, PayloadKind};
pub use ops::{decrypt_path, encrypt_and_delete, encrypt_path, find_files_in_use, relock_folder, verify_path, EncryptOptions};
