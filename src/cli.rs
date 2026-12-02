use clap::{Parser, Subcommand};
use std::path::PathBuf;

/// Encrypt and decrypt local files and folders with a password.
#[derive(Debug, Parser)]
#[command(name = "radlock", version, about)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Encrypt a file or folder into a single .radlock file
    Encrypt {
        /// File or folder to encrypt
        input: PathBuf,
        /// Output path (default: <input>.radlock)
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Overwrite the output if it already exists
        #[arg(short, long)]
        force: bool,
        /// Delete the original after the encrypted copy is written and verified. It's
        /// overwritten first (best effort on SSDs and cloud folders); skips the
        /// Recycle Bin
        #[arg(long)]
        delete_original: bool,
        /// Also require this file to decrypt (any file; it must stay byte-for-byte
        /// identical, so keep a backup)
        #[arg(long, value_name = "FILE")]
        keyfile: Option<PathBuf>,
        /// Add recovery data (about 6% larger) so small damage, like a few bad sectors,
        /// can be repaired when decrypting
        #[arg(long)]
        recovery: bool,
        /// Don't compress. By default Radlock compresses when it helps (documents,
        /// text) and skips it when it doesn't (photos, video, archives).
        #[arg(long)]
        no_compress: bool,
    },
    /// Decrypt a .radlock file back to the original file or folder
    Decrypt {
        /// Encrypted .radlock file
        input: PathBuf,
        /// Output path (default: input without .radlock)
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Overwrite an existing output file (never replaces an existing folder)
        #[arg(short, long)]
        force: bool,
        /// Keyfile the file was encrypted with
        #[arg(long, value_name = "FILE")]
        keyfile: Option<PathBuf>,
    },
    /// Check that a .radlock file opens and is intact, without writing anything.
    /// Exits with an error if the password is wrong or the file is damaged.
    Verify {
        /// Encrypted .radlock file
        input: PathBuf,
        /// Keyfile the file was encrypted with
        #[arg(long, value_name = "FILE")]
        keyfile: Option<PathBuf>,
    },
    /// Change the password (and optionally the keyfile) of a .radlock file. Only the
    /// header is rewritten, so this is quick even for very large files.
    ChangePassword {
        /// Encrypted .radlock file
        input: PathBuf,
        /// Keyfile the file currently uses
        #[arg(long, value_name = "FILE")]
        keyfile: Option<PathBuf>,
        /// Use this keyfile from now on (replaces the current one, if any)
        #[arg(long, value_name = "FILE", conflicts_with = "remove_keyfile")]
        new_keyfile: Option<PathBuf>,
        /// Stop requiring a keyfile
        #[arg(long)]
        remove_keyfile: bool,
    },
    /// Print a random passphrase (words from the EFF large wordlist) to use as a
    /// password. Save it in your password manager.
    Passphrase {
        /// Number of words (each adds about 12.9 bits; 6 is about 77 bits)
        #[arg(long, default_value_t = radlock::passphrase::DEFAULT_WORDS as u8,
              value_parser = clap::value_parser!(u8).range(
                  radlock::passphrase::MIN_WORDS as i64..=radlock::passphrase::MAX_WORDS as i64))]
        words: u8,
    },
    /// Run an MCP server on stdin/stdout, so AI assistants (Claude Code, Claude Desktop
    /// and other MCP clients) can encrypt, decrypt and check files. Passwords are typed
    /// in Radlock's own window, never given to the assistant
    Mcp,
    /// Add "Encrypt/Decrypt with Radlock" to the Explorer right-click menu
    #[cfg(windows)]
    InstallMenu,
    /// Remove the Explorer right-click menu entries and installed files
    #[cfg(windows)]
    UninstallMenu,
}
