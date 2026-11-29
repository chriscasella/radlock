//! High-level encrypt/decrypt of paths, with atomic output.

use crate::error::{Error, Result};
use crate::header::{read_header, AnyHeader, Header, KdfParams, PayloadKind};
use crate::keys::{self, Credentials};
use crate::stream::{DecryptReader, EncryptWriter};
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

pub const EXTENSION: &str = "radlock";
pub const DEFAULT_CHUNK_SIZE: u32 = 64 * 1024;
/// Suffix of the header backup kept while a password change is being written.
const REKEY_SUFFIX: &str = "-rekey";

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
    creds: &Credentials,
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

    // Envelope encryption: a random data key encrypts the body; the slot wraps it.
    let mut header = Header::new(kind, opts.chunk_size)?;
    let fixed = header.fixed_bytes();
    let data_key = keys::new_data_key()?;
    header
        .slots
        .push(keys::new_slot(creds, opts.kdf, &fixed, &data_key)?);

    let tmp = tempfile::Builder::new()
        .prefix(".radlock-")
        .suffix(".tmp")
        .tempfile_in(out_dir)?;
    let mut sink = BufWriter::new(tmp.as_file());
    sink.write_all(&header.to_bytes())?;
    let mut writer =
        EncryptWriter::new(sink, &data_key, &header.nonce_prefix, &fixed, header.chunk_size);
    drop(data_key);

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

/// Opens an encrypted file positioned at its body, finishing any interrupted
/// password change first.
fn open_encrypted(input: &Path) -> Result<(AnyHeader, BufReader<File>)> {
    recover_interrupted_rekey(input)?;
    let mut src = BufReader::new(File::open(input)?);
    let header = read_header(&mut src)?;
    Ok((header, src))
}

/// Unlocks the body: runs the KDF and returns a verifying reader.
fn body_reader<R: Read>(
    header: &AnyHeader,
    src: R,
    creds: &Credentials,
) -> Result<DecryptReader<R>> {
    let reader = match header {
        AnyHeader::V1(h, raw) => {
            let key = creds.v1_key(&h.kdf, &h.salt)?;
            DecryptReader::new(src, &key, &h.nonce_prefix, raw, h.chunk_size)?
        }
        AnyHeader::V2(h) => {
            let (_, data_key) = keys::unlock(creds, h)?;
            DecryptReader::new(src, &data_key, &h.nonce_prefix, &h.fixed_bytes(), h.chunk_size)?
        }
    };
    Ok(reader)
}

/// What an encrypted file holds and needs, read from its header alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileInfo {
    pub kind: PayloadKind,
    pub needs_keyfile: bool,
}

/// Reads `input`'s header (no password needed).
pub fn inspect(input: &Path) -> Result<FileInfo> {
    let (header, _) = open_encrypted(input)?;
    Ok(FileInfo {
        kind: header.kind(),
        needs_keyfile: header.needs_keyfile(),
    })
}

/// True if decrypting `input` needs a keyfile (reads only the header).
pub fn needs_keyfile(input: &Path) -> Result<bool> {
    Ok(inspect(input)?.needs_keyfile)
}

/// `path` if nothing exists there, otherwise the first free `name (2)`, `name (3)`, ...
/// alongside it (the extension, if any, is kept after the number).
pub fn free_path(path: &Path) -> PathBuf {
    if !path.exists() {
        return path.to_path_buf();
    }
    let stem = path.file_stem().unwrap_or_default().to_string_lossy();
    let ext = path.extension().map(|e| format!(".{}", e.to_string_lossy()));
    (2u32..)
        .map(|n| path.with_file_name(format!("{stem} ({n}){}", ext.as_deref().unwrap_or(""))))
        .find(|p| !p.exists())
        .expect("some numbered name is free")
}

/// Decrypts a `.radlock` file to a file or folder (depending on what was encrypted).
/// Nothing is written to `output` unless the entire input authenticates.
pub fn decrypt_path(
    input: &Path,
    output: Option<&Path>,
    creds: &Credentials,
    force: bool,
) -> Result<PathBuf> {
    let output = match output {
        Some(o) => o.to_path_buf(),
        None => default_decrypt_output(input)?,
    };
    let (header, src) = open_encrypted(input)?;
    let kind = header.kind();

    if output.exists() {
        // Never delete an existing folder to make room; that's too destructive.
        if !force || kind == PayloadKind::Folder || output.is_dir() {
            return Err(Error::OutputExists(output));
        }
    }

    let mut reader = body_reader(&header, src, creds)?;
    let out_dir = parent_dir(&output);

    let auth_or_io = |reader_failed: bool, e: io::Error| {
        if reader_failed {
            Error::Authentication
        } else {
            Error::Io(e)
        }
    };

    match kind {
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

/// Checks that `input` decrypts and authenticates completely with `creds`,
/// without writing anything.
pub fn verify_path(input: &Path, creds: &Credentials) -> Result<()> {
    let (header, src) = open_encrypted(input)?;
    body_reader(&header, src, creds)?
        .finish()
        .map_err(|_| Error::Authentication)
}

// ---------------------------------------------------------------------------
// Changing the password / keyfile
// ---------------------------------------------------------------------------

fn rekey_backup_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(REKEY_SUFFIX);
    PathBuf::from(name)
}

/// Replaces the password and/or keyfile of a v2 file without touching its body:
/// only the key slot that `old` opens is rewritten, so this takes about as long as
/// two key derivations whatever the file size.
///
/// Crash safety: the old header is first saved to `<file>-rekey` and synced, then the
/// new header is written in place, synced and checked with `new`, and only then is the
/// backup deleted. If interrupted, the next open restores the backup, so at worst the
/// old password still works; the file is never left unopenable.
pub fn change_credentials(path: &Path, old: &Credentials, new: &Credentials) -> Result<()> {
    let (header, _) = open_encrypted(path)?;
    let mut header = match header {
        AnyHeader::V2(h) => h,
        AnyHeader::V1(..) => {
            return Err(Error::Usage(
                "this file uses the old (v1) format, which can't change its password; \
                 decrypt it and encrypt it again first"
                    .into(),
            ))
        }
    };
    let old_bytes = header.to_bytes();
    let (index, data_key) = keys::unlock(old, &header)?;
    let kdf = header.slots[index].kdf;
    header.slots[index] = keys::new_slot(new, kdf, &header.fixed_bytes(), &data_key)?;
    let new_bytes = header.to_bytes();
    debug_assert_eq!(old_bytes.len(), new_bytes.len());

    let backup = rekey_backup_path(path);
    {
        let mut b = File::create(&backup)?;
        b.write_all(&old_bytes)?;
        b.sync_all()?;
    }
    let written = (|| -> Result<()> {
        let mut f = fs::OpenOptions::new().write(true).open(path)?;
        f.write_all(&new_bytes)?;
        f.sync_all()?;
        drop(f);
        // Read back exactly what is on disk now and make sure `new` opens it.
        let mut src = BufReader::new(File::open(path)?);
        match read_header(&mut src)? {
            AnyHeader::V2(h) => keys::unlock(new, &h).map(|_| ()),
            AnyHeader::V1(..) => Err(Error::InvalidHeader("header changed version")),
        }
    })();
    if let Err(e) = written {
        // Put the old header back; keep the backup if even that fails.
        restore_header(path, &old_bytes)?;
        let _ = fs::remove_file(&backup);
        return Err(e);
    }
    fs::remove_file(&backup)?;
    Ok(())
}

fn restore_header(path: &Path, header_bytes: &[u8]) -> Result<()> {
    let mut f = fs::OpenOptions::new().write(true).open(path)?;
    f.seek(SeekFrom::Start(0))?;
    f.write_all(header_bytes)?;
    f.sync_all()?;
    Ok(())
}

/// If a password change on `path` was interrupted, puts the saved header back.
/// A backup that doesn't belong to this file (different fixed part) is left alone.
fn recover_interrupted_rekey(path: &Path) -> Result<()> {
    let backup = rekey_backup_path(path);
    let Ok(saved) = fs::read(&backup) else {
        return Ok(());
    };
    let belongs = match read_header(&mut saved.as_slice()) {
        Ok(AnyHeader::V2(old)) if old.encoded_len() == saved.len() => {
            let mut current = vec![0u8; crate::header::FIXED_LEN];
            File::open(path)?.read_exact(&mut current)?;
            current == old.fixed_bytes()
        }
        _ => false,
    };
    if belongs {
        restore_header(path, &saved)?;
        fs::remove_file(&backup)?;
    }
    Ok(())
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

/// Encrypts `input` (file or folder), verifies the result decrypts with `creds`,
/// and only then deletes the original. This is a normal delete, not a secure wipe,
/// and it bypasses the Recycle Bin. Refuses up front if anything is open elsewhere,
/// so the encrypted copy can't miss changes still being written.
pub fn encrypt_and_delete(
    input: &Path,
    output: Option<&Path>,
    creds: &Credentials,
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
        relock_folder(input, &output, creds, opts)?;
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
        encrypt_path(input, Some(&tmp_enc), creds, &o)?;
        verify_path(&tmp_enc, creds)?;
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
    creds: &Credentials,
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
        encrypt_path(&staging, Some(&tmp_enc), creds, &opts)?;
        verify_path(&tmp_enc, creds)?;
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
