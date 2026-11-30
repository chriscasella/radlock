use std::io;
use std::path::PathBuf;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),

    #[error("not a Radlock file (bad magic bytes)")]
    BadMagic,

    #[error("unsupported format version {0}")]
    UnsupportedVersion(u8),

    #[error("unsupported algorithm id {0}")]
    UnsupportedAlgorithm(u8),

    #[error("invalid header: {0}")]
    InvalidHeader(&'static str),

    #[error("this file uses features from a newer version of Radlock; update Radlock to open it")]
    NeedsNewerVersion,

    #[error("file is too short to be a Radlock file")]
    Truncated,

    #[error("wrong password or keyfile, or the file is corrupted")]
    Authentication,

    #[error(
        "the file is damaged (or was tampered with) beyond what its recovery data can repair"
    )]
    Unrepairable,

    #[error("this file needs a keyfile as well as the password")]
    KeyfileRequired,

    #[error("this file doesn't use a keyfile; try again without one")]
    KeyfileNotUsed,

    #[error("key derivation failed: {0}")]
    Kdf(String),

    #[error("output already exists: {} (use --force to overwrite)", .0.display())]
    OutputExists(PathBuf),

    #[error("{0}")]
    Usage(String),

    #[error("{} file(s) are open in another program; close them and try again", .0.len())]
    FilesInUse(Vec<PathBuf>),

    #[error(
        "the encrypted folder contains something unsafe to unpack ({0}); nothing was          extracted"
    )]
    UnsafeArchive(String),

    #[error(
        "the folder contains {} link(s) (symbolic links or junctions), which Radlock can't          encrypt; remove them first",
        .0.len()
    )]
    FolderHasLinks(Vec<PathBuf>),

    #[error(
        "the folder is still in use (an open file, or a program or terminal whose \
         current folder is inside it); close it and try again"
    )]
    FolderInUse,
}

pub type Result<T> = std::result::Result<T, Error>;
