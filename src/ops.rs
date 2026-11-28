//! High-level encrypt/decrypt of paths, with atomic output.

use crate::error::{Error, Result};
use crate::header::{Header, KdfParams, PayloadKind};
use crate::kdf::derive_key;
use crate::stream::{DecryptReader, EncryptWriter};
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};

pub const EXTENSION: &str = "radlock";
pub const DEFAULT_CHUNK_SIZE: u32 = 64 * 1024;

#[derive(Debug, Clone)]
pub struct EncryptOptions {
    pub kdf: KdfParams,
    pub chunk_size: u32,
    pub force: bool,
}

impl Default for EncryptOptions {
    fn default() -> Self {
        Self {
            kdf: KdfParams::default(),
            chunk_size: DEFAULT_CHUNK_SIZE,
            force: false,
        }
    }
}

/// `foo.txt` -> `foo.txt.radlock`, `dir/` -> `dir.radlock`.
pub fn default_encrypt_output(input: &Path) -> Result<PathBuf> {
    let name = input
        .file_name()
        .ok_or_else(|| Error::Usage("cannot derive output name; pass --output".into()))?;
    let mut out: OsString = name.to_owned();
    out.push(".");
    out.push(EXTENSION);
    Ok(input.with_file_name(out))
}

/// `foo.txt.radlock` -> `foo.txt`.
pub fn default_decrypt_output(input: &Path) -> Result<PathBuf> {
    match input.extension() {
        Some(ext) if ext.eq_ignore_ascii_case(EXTENSION) => Ok(input.with_extension("")),
        _ => Err(Error::Usage(format!(
            "input has no .{EXTENSION} extension; pass --output"
        ))),
    }
}

fn parent_dir(p: &Path) -> &Path {
    match p.parent() {
        Some(d) if !d.as_os_str().is_empty() => d,
        _ => Path::new("."),
    }
}

/// Encrypts a file or folder. Returns the output path.
pub fn encrypt_path(
    input: &Path,
    output: Option<&Path>,
    password: &[u8],
    opts: &EncryptOptions,
) -> Result<PathBuf> {
    let meta = fs::metadata(input)?;
    let kind = if meta.is_dir() {
        PayloadKind::Folder
    } else {
        PayloadKind::File
    };
    let output = match output {
        Some(o) => o.to_path_buf(),
        None => default_encrypt_output(input)?,
    };
    if output.exists() && !opts.force {
        return Err(Error::OutputExists(output));
    }
    let out_dir = parent_dir(&output);
    if kind == PayloadKind::Folder {
        // Writing the output inside the folder being archived would archive itself.
        let src = fs::canonicalize(input)?;
        let dst = fs::canonicalize(out_dir)?;
        if dst.starts_with(&src) {
            return Err(Error::Usage(
                "output must not be inside the folder being encrypted".into(),
            ));
        }
    }

    let header = Header::new(kind, opts.kdf, opts.chunk_size)?;
    let header_bytes = header.to_bytes();
    let key = derive_key(password, &header)?;

    let tmp = tempfile::Builder::new()
        .prefix(".radlock-")
        .suffix(".tmp")
        .tempfile_in(out_dir)?;
    let mut sink = BufWriter::new(tmp.as_file());
    sink.write_all(&header_bytes)?;
    let mut writer = EncryptWriter::new(
        sink,
        &key,
        &header.nonce_prefix,
        header_bytes,
        header.chunk_size,
    );
    drop(key);

    match kind {
        PayloadKind::File => {
            let mut src = BufReader::new(File::open(input)?);
            io::copy(&mut src, &mut writer)?;
        }
        PayloadKind::Folder => {
            let mut tar = tar::Builder::new(&mut writer);
            tar.follow_symlinks(false);
            tar.append_dir_all(".", input)?;
            tar.finish()?;
        }
    }
    let sink = writer.finish()?;
    drop(sink);
    tmp.as_file().sync_all()?;

    if opts.force {
        tmp.persist(&output).map_err(|e| Error::Io(e.error))?;
    } else {
        tmp.persist_noclobber(&output)
            .map_err(|e| match e.error.kind() {
                io::ErrorKind::AlreadyExists => Error::OutputExists(output.clone()),
                _ => Error::Io(e.error),
            })?;
    }
    Ok(output)
}

/// Decrypts a `.radlock` file to a file or folder (depending on what was encrypted).
/// Nothing is written to `output` unless the entire input authenticates.
pub fn decrypt_path(
    input: &Path,
    output: Option<&Path>,
    password: &[u8],
    force: bool,
) -> Result<PathBuf> {
    let output = match output {
        Some(o) => o.to_path_buf(),
        None => default_decrypt_output(input)?,
    };
    let mut src = BufReader::new(File::open(input)?);
    let (header, header_bytes) = Header::read_from(&mut src)?;

    if output.exists() {
        // Never delete an existing folder to make room; that's too destructive.
        if !force || header.kind == PayloadKind::Folder || output.is_dir() {
            return Err(Error::OutputExists(output));
        }
    }

    let key = derive_key(password, &header)?;
    let mut reader = DecryptReader::new(
        src,
        &key,
        &header.nonce_prefix,
        header_bytes,
        header.chunk_size,
    )?;
    drop(key);
    let out_dir = parent_dir(&output);

    let auth_or_io = |reader_failed: bool, e: io::Error| {
        if reader_failed {
            Error::Authentication
        } else {
            Error::Io(e)
        }
    };

    match header.kind {
        PayloadKind::File => {
            let tmp = tempfile::Builder::new()
                .prefix(".radlock-")
                .suffix(".tmp")
                .tempfile_in(out_dir)?;
            {
                let mut sink = BufWriter::new(tmp.as_file());
                if let Err(e) = io::copy(&mut reader, &mut sink) {
                    return Err(auth_or_io(reader.auth_failed(), e));
                }
                sink.flush()?;
            }
            reader.finish().map_err(|_| Error::Authentication)?;
            tmp.as_file().sync_all()?;
            if force {
                tmp.persist(&output).map_err(|e| Error::Io(e.error))?;
            } else {
                tmp.persist_noclobber(&output)
                    .map_err(|e| Error::Io(e.error))?;
            }
        }
        PayloadKind::Folder => {
            let tmp = tempfile::Builder::new()
                .prefix(".radlock-")
                .tempdir_in(out_dir)?;
            {
                let mut archive = tar::Archive::new(&mut reader);
                archive.set_preserve_permissions(false);
                archive.set_overwrite(false);
                if let Err(e) = archive.unpack(tmp.path()) {
                    return Err(auth_or_io(reader.auth_failed(), e));
                }
            }
            reader.finish().map_err(|_| Error::Authentication)?;
            // After the rename, TempDir's cleanup on drop finds nothing and is a no-op.
            fs::rename(tmp.path(), &output)?;
        }
    }
    Ok(output)
}

/// Checks that `input` decrypts and authenticates completely with `password`,
/// without writing anything.
pub fn verify_path(input: &Path, password: &[u8]) -> Result<()> {
    let mut src = BufReader::new(File::open(input)?);
    let (header, header_bytes) = Header::read_from(&mut src)?;
    let key = derive_key(password, &header)?;
    let reader = DecryptReader::new(
        src,
        &key,
        &header.nonce_prefix,
        header_bytes,
        header.chunk_size,
    )?;
    drop(key);
    reader.finish().map_err(|_| Error::Authentication)
}

/// ERROR_SHARING_VIOLATION (32) / ERROR_LOCK_VIOLATION (33): another process has it open.
#[cfg(windows)]
fn is_sharing_violation(e: &io::Error) -> bool {
    matches!(e.raw_os_error(), Some(32) | Some(33))
}

/// Also ERROR_ACCESS_DENIED (5), which a directory rename returns when something inside is open.
#[cfg(windows)]
fn is_in_use_error(e: &io::Error) -> bool {
    is_sharing_violation(e) || e.raw_os_error() == Some(5)
}

#[cfg(not(windows))]
fn is_in_use_error(_e: &io::Error) -> bool {
    false
}

/// Lists files under `dir` that another program currently has open.
///
/// On Windows each file is opened with no sharing allowed, which fails if any other
/// handle to it exists. Editors that load a file and close it (e.g. Notepad) are not
/// detected, because the file isn't actually open. Always empty on other platforms.
pub fn find_files_in_use(dir: &Path) -> Result<Vec<PathBuf>> {
    let mut found = Vec::new();
    #[cfg(windows)]
    {
        let mut stack = vec![dir.to_path_buf()];
        while let Some(d) = stack.pop() {
            for entry in fs::read_dir(&d)? {
                let entry = entry?;
                let path = entry.path();
                let ft = entry.file_type()?;
                if ft.is_dir() {
                    stack.push(path);
                } else if ft.is_file() && file_in_use(&path) {
                    found.push(path);
                }
            }
        }
        found.sort();
    }
    #[cfg(not(windows))]
    let _ = dir;
    Ok(found)
}

/// True if another program has `path` open (Windows); always false elsewhere.
pub fn file_in_use(path: &Path) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        match fs::OpenOptions::new().read(true).share_mode(0).open(path) {
            Ok(_) => false,
            Err(e) => is_sharing_violation(&e),
        }
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        false
    }
}

fn remove_file_forced(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(first) => {
            let mut perms = fs::metadata(path)?.permissions();
            if !perms.readonly() {
                return Err(first);
            }
            #[allow(clippy::permissions_set_readonly_false)]
            perms.set_readonly(false);
            fs::set_permissions(path, perms)?;
            fs::remove_file(path)
        }
    }
}

/// Encrypts `input` (file or folder), verifies the result decrypts with `password`,
/// and only then deletes the original. This is a normal delete, not a secure wipe,
/// and it bypasses the Recycle Bin. Refuses up front if anything is open elsewhere,
/// so the encrypted copy can't miss changes still being written.
pub fn encrypt_and_delete(
    input: &Path,
    output: Option<&Path>,
    password: &[u8],
    opts: &EncryptOptions,
) -> Result<PathBuf> {
    let output = match output {
        Some(o) => o.to_path_buf(),
        None => default_encrypt_output(input)?,
    };
    if output.exists() && !opts.force {
        return Err(Error::OutputExists(output));
    }
    if fs::symlink_metadata(input)?.is_dir() {
        relock_folder(input, &output, password, opts)?;
        return Ok(output);
    }

    if file_in_use(input) {
        return Err(Error::FilesInUse(vec![input.to_path_buf()]));
    }
    let name = output
        .file_name()
        .ok_or_else(|| Error::Usage("output has no file name".into()))?;
    let tmp_enc = unused_sibling(parent_dir(&output), name, "new");
    let attempt = (|| -> Result<()> {
        let o = EncryptOptions {
            force: false,
            ..opts.clone()
        };
        encrypt_path(input, Some(&tmp_enc), password, &o)?;
        verify_path(&tmp_enc, password)?;
        fs::rename(&tmp_enc, &output)?;
        Ok(())
    })();
    if let Err(e) = attempt {
        let _ = fs::remove_file(&tmp_enc);
        return Err(e);
    }
    remove_file_forced(input).map_err(|e| {
        Error::Usage(format!(
            "encrypted to {}, but could not delete the original {} ({e})",
            output.display(),
            input.display()
        ))
    })?;
    Ok(output)
}

fn unused_sibling(parent: &Path, base: &std::ffi::OsStr, tag: &str) -> PathBuf {
    for i in 0u32.. {
        let mut name = OsString::from(".");
        name.push(base);
        name.push(format!(".radlock-{tag}"));
        if i > 0 {
            name.push(format!("-{i}"));
        }
        let p = parent.join(name);
        if !p.exists() {
            return p;
        }
    }
    unreachable!()
}

/// Deletes a folder tree, clearing read-only attributes if the first attempt fails.
fn remove_tree(dir: &Path) -> io::Result<()> {
    if fs::remove_dir_all(dir).is_ok() {
        return Ok(());
    }
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for entry in fs::read_dir(&d)?.flatten() {
            let path = entry.path();
            if let Ok(meta) = fs::symlink_metadata(&path) {
                let mut perms = meta.permissions();
                if perms.readonly() {
                    #[allow(clippy::permissions_set_readonly_false)]
                    perms.set_readonly(false);
                    let _ = fs::set_permissions(&path, perms);
                }
                if meta.is_dir() {
                    stack.push(path);
                }
            }
        }
    }
    fs::remove_dir_all(dir)
}

/// Re-encrypts a previously decrypted folder back into `enc_path`, then deletes the
/// decrypted folder. Steps, in order:
///
/// 1. Refuse if any file inside is open elsewhere ([`Error::FilesInUse`]).
/// 2. Rename the folder to a hidden staging name. Windows refuses this while anything
///    inside is in use ([`Error::FolderInUse`]), and it stops further edits meanwhile.
/// 3. Encrypt to a temporary file, verify it decrypts, then replace `enc_path`.
/// 4. Delete the decrypted folder.
///
/// If steps 1–3 fail, the folder is put back exactly where it was and `enc_path` is
/// unchanged.
pub fn relock_folder(
    folder: &Path,
    enc_path: &Path,
    password: &[u8],
    opts: &EncryptOptions,
) -> Result<()> {
    if !folder.is_dir() {
        return Err(Error::Usage(format!("{} is not a folder", folder.display())));
    }
    let in_use = find_files_in_use(folder)?;
    if !in_use.is_empty() {
        return Err(Error::FilesInUse(in_use));
    }

    let name = folder
        .file_name()
        .ok_or_else(|| Error::Usage("folder has no name".into()))?;
    let staging = unused_sibling(parent_dir(folder), name, "locking");
    fs::rename(folder, &staging).map_err(|e| {
        if is_in_use_error(&e) {
            Error::FolderInUse
        } else {
            Error::Io(e)
        }
    })?;

    let enc_name = enc_path
        .file_name()
        .ok_or_else(|| Error::Usage("output has no file name".into()))?;
    let tmp_enc = unused_sibling(parent_dir(enc_path), enc_name, "new");

    let attempt = (|| -> Result<()> {
        // Files opened with delete-sharing survive the rename; check again.
        let in_use = find_files_in_use(&staging)?;
        if !in_use.is_empty() {
            let mapped = in_use
                .into_iter()
                .map(|p| folder.join(p.strip_prefix(&staging).unwrap_or(&p)))
                .collect();
            return Err(Error::FilesInUse(mapped));
        }
        let opts = EncryptOptions {
            force: false,
            ..opts.clone()
        };
        encrypt_path(&staging, Some(&tmp_enc), password, &opts)?;
        verify_path(&tmp_enc, password)?;
        fs::rename(&tmp_enc, enc_path)?;
        Ok(())
    })();

    if let Err(e) = attempt {
        let _ = fs::remove_file(&tmp_enc);
        fs::rename(&staging, folder).map_err(|re| {
            Error::Usage(format!(
                "{e}; additionally, could not restore the folder name, it is at {} ({re})",
                staging.display()
            ))
        })?;
        return Err(e);
    }

    remove_tree(&staging).map_err(|e| {
        Error::Usage(format!(
            "folder was encrypted to {}, but the decrypted copy could not be fully \
             deleted; remove {} manually ({e})",
            enc_path.display(),
            staging.display()
        ))
    })?;
    Ok(())
}
