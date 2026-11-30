//! Radlock: local password-based file and folder encryption.
//! The on-disk format is documented under "File format" in README.md.

pub mod archive;
pub mod compress;
pub mod error;
pub mod header;
pub mod kdf;
pub mod keys;
pub mod ops;
pub mod passphrase;
pub mod progress;
pub mod recovery;
#[cfg(windows)]
pub mod shell;
pub mod stream;
pub mod wipe;

pub use compress::Compression;
pub use error::{Error, Result};
pub use header::{KdfParams, PayloadKind};
pub use keys::{keyfile_hash, Credentials};
pub use progress::{Progress, Stage};
pub use ops::{
    change_credentials, decrypt, decrypt_path, encrypt_items, encrypt_items_and_delete, encrypt_and_delete, encrypt_path, find_files_in_use,
    free_path, inspect, needs_keyfile, relock_folder, verify, verify_path, verify_with_progress,
    decrypt_with_progress, Decrypted,
    EncryptOptions, FileInfo, Verified,
};
