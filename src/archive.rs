//! Folder payloads: a folder is packed into a tar archive, then encrypted as one stream.
//!
//! Unpacking is deliberately strict. A `.radlock` can only be written by someone who
//! knows its password, but that may be someone who sent you the file, so the archive
//! is treated as untrusted. Anything a folder Radlock created can't contain is
//! refused, and the whole decryption fails (nothing is left behind):
//!
//! - entry types other than plain files and folders: symbolic links, hard links,
//!   devices, FIFOs, sparse files, ...
//! - paths that are absolute, carry a drive or UNC prefix, or contain `..`
//! - on Windows, names that Windows treats specially: alternate data streams
//!   (`file.txt:stream`), reserved device names (`CON`, `NUL`, `COM1`, `nul.txt`,
//!   ...), characters Windows forbids, and names ending in a dot or space (Windows
//!   silently drops those, which could make two entries the same file)
//!
//! Packing refuses folders that contain symbolic links or junctions, rather than
//! archiving links that would point somewhere else on another machine.

use crate::error::{Error, Result};
use std::fs;
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};

/// tar entry type bytes Radlock accepts. Everything else is refused.
const REGULAR: u8 = b'0';
const REGULAR_OLD: u8 = b'\0';
const CONTIGUOUS: u8 = b'7';
const DIRECTORY: u8 = b'5';
/// pax global metadata: carries no file, so it's skipped.
const PAX_GLOBAL: u8 = b'g';

/// Packs `folder` (recursively) into a tar stream.
pub fn pack_folder<W: Write>(out: W, folder: &Path) -> Result<()> {
    let links = find_links(folder)?;
    if !links.is_empty() {
        return Err(Error::FolderHasLinks(links));
    }
    let mut tar = tar::Builder::new(out);
    tar.follow_symlinks(false);
    tar.append_dir_all(".", folder)?;
    tar.finish()?;
    Ok(())
}

/// Packs several files and folders into one tar stream, each at the archive root under
/// its own name. Same link rules as [`pack_folder`].
pub fn pack_items<W: Write>(out: W, items: &[PathBuf]) -> Result<()> {
    let mut links = Vec::new();
    for item in items {
        let kind = fs::symlink_metadata(item)?.file_type();
        if kind.is_symlink() {
            links.push(item.clone());
        } else if kind.is_dir() {
            links.extend(find_links(item)?);
        }
    }
    if !links.is_empty() {
        return Err(Error::FolderHasLinks(links));
    }
    let mut tar = tar::Builder::new(out);
    tar.follow_symlinks(false);
    for item in items {
        let name = item
            .file_name()
            .ok_or_else(|| Error::Usage(format!("{} has no name", item.display())))?;
        if item.is_dir() {
            tar.append_dir_all(name, item)?;
        } else {
            tar.append_path_with_name(item, name)?;
        }
    }
    tar.finish()?;
    Ok(())
}

/// Symbolic links and junctions anywhere inside `folder` (not followed).
pub fn find_links(folder: &Path) -> Result<Vec<PathBuf>> {
    let mut links = Vec::new();
    let mut stack = vec![folder.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            // On Windows, is_symlink() is also true for junctions (name-surrogate
            // reparse points).
            let kind = fs::symlink_metadata(entry.path())?.file_type();
            if kind.is_symlink() {
                links.push(entry.path());
            } else if kind.is_dir() {
                stack.push(entry.path());
            }
        }
    }
    links.sort();
    Ok(links)
}

/// Unpacks a tar stream into the existing, empty folder `dst`, refusing anything
/// unsafe (see the module docs). On error, `dst` may hold a partial extraction; the
/// caller extracts into a temporary folder and discards it.
pub fn unpack_folder<R: Read>(input: R, dst: &Path) -> Result<()> {
    let mut archive = tar::Archive::new(input);
    archive.set_preserve_permissions(false);
    archive.set_overwrite(false);
    for entry in archive.entries()? {
        let mut entry = entry?;
        let path = entry.path()?.into_owned();
        match entry.header().entry_type().as_byte() {
            REGULAR | REGULAR_OLD | CONTIGUOUS | DIRECTORY => {}
            PAX_GLOBAL => continue,
            other => {
                return Err(Error::UnsafeArchive(format!(
                    "{} is {}",
                    path.display(),
                    describe_entry_type(other)
                )))
            }
        }
        check_entry_path(&path)
            .map_err(|why| Error::UnsafeArchive(format!("{} {why}", path.display())))?;
        // unpack_in also refuses to write outside `dst`; returning false means it
        // skipped the entry for that reason, which the checks above should prevent.
        if !entry.unpack_in(dst)? {
            return Err(Error::UnsafeArchive(format!(
                "{} points outside the folder",
                path.display()
            )));
        }
    }
    Ok(())
}

fn describe_entry_type(b: u8) -> &'static str {
    match b {
        b'1' => "a hard link",
        b'2' => "a symbolic link",
        b'3' | b'4' => "a device",
        b'6' => "a named pipe (FIFO)",
        b'S' => "a sparse file",
        _ => "an unsupported kind of entry",
    }
}

/// Why `path` (from a tar entry) is unsafe to create, if it is.
pub fn check_entry_path(path: &Path) -> std::result::Result<(), &'static str> {
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => return Err("contains \"..\""),
            Component::RootDir | Component::Prefix(_) => return Err("is an absolute path"),
            Component::Normal(name) => {
                if cfg!(windows) {
                    check_windows_name(&name.to_string_lossy())?;
                }
            }
        }
    }
    Ok(())
}

/// Windows-only name rules. Not applied elsewhere, so a folder with, say, a colon in
/// a file name can still be decrypted on Linux or macOS.
fn check_windows_name(name: &str) -> std::result::Result<(), &'static str> {
    if name.contains(':') {
        return Err("uses an alternate data stream or drive name (\":\")");
    }
    if name
        .chars()
        .any(|c| (c as u32) < 32 || matches!(c, '<' | '>' | '"' | '|' | '?' | '*'))
    {
        return Err("contains characters Windows doesn't allow in file names");
    }
    if name.ends_with('.') || name.ends_with(' ') {
        return Err("ends with a dot or space, which Windows silently removes");
    }
    if is_reserved_device_name(name) {
        return Err("is a reserved Windows device name");
    }
    Ok(())
}

/// `CON`, `PRN`, `AUX`, `NUL`, `COM0`-`COM9`, `LPT0`-`LPT9` (also with superscript
/// digits ¹²³), `CONIN$` and `CONOUT$`, matched case-insensitively and regardless of
/// any extension: `nul.txt` and `Com1.log` are devices too.
fn is_reserved_device_name(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or("").trim_end_matches(' ');
    let upper = stem.to_uppercase();
    match upper.as_str() {
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$" => true,
        _ => {
            let mut chars = upper.chars();
            let prefix: String = chars.by_ref().take(3).collect();
            let rest: Vec<char> = chars.collect();
            (prefix == "COM" || prefix == "LPT")
                && rest.len() == 1
                && matches!(rest[0], '0'..='9' | '¹' | '²' | '³')
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normal_paths_are_fine() {
        for p in [
            "a.txt",
            "./a.txt",
            "sub/b.bin",
            "Photos 2024/IMG 001.jpg",
            "naïve/über.md",
            ".",
        ] {
            assert_eq!(check_entry_path(Path::new(p)), Ok(()), "{p}");
        }
        // Names that merely start like device names are ordinary.
        for p in [
            "console.txt",
            "nullable.rs",
            "com10",
            "lpt",
            "auxiliary",
            "COMMIT",
        ] {
            assert_eq!(check_entry_path(Path::new(p)), Ok(()), "{p}");
        }
    }

    #[test]
    fn traversal_and_absolute_paths_are_refused() {
        for p in ["../x", "a/../../x", "/etc/passwd"] {
            assert!(check_entry_path(Path::new(p)).is_err(), "{p}");
        }
        #[cfg(windows)]
        for p in [r"C:\Windows\x", r"\\server\share\x", r"\x", "C:x"] {
            assert!(check_entry_path(Path::new(p)).is_err(), "{p}");
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_special_names_are_refused() {
        for p in [
            "a.txt:hidden",
            "CON",
            "con",
            "nul.txt",
            "sub/Com1.log",
            "LPT9",
            "COM¹",
            "AUX .txt",
            "CONOUT$",
            "trailing.",
            "trailing ",
            "bad|name",
            "what?",
            "tab\there",
        ] {
            assert!(check_entry_path(Path::new(p)).is_err(), "{p}");
        }
    }
}
