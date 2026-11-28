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
        /// Delete the original after the encrypted copy is written and verified
        /// (normal delete, not a secure wipe; skips the Recycle Bin)
        #[arg(long)]
        delete_original: bool,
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
    },
    /// Add "Encrypt/Decrypt with Radlock" to the Explorer right-click menu
    #[cfg(windows)]
    InstallMenu,
    /// Remove the Explorer right-click menu entries and installed files
    #[cfg(windows)]
    UninstallMenu,
}
