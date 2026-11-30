//! High-level encrypt/decrypt of paths, with atomic output.

use crate::archive;
use crate::compress::{self, Compression, SampleSink};
use crate::error::{Error, Result};
use crate::header::{
    read_header, AnyHeader, Header, KdfParams, PayloadKind, COPY_FOOTER_LEN, COPY_MAGIC,
};
use crate::keys::{self, Credentials, Key};
use crate::progress::{Counted, Progress, Stage};
use crate::recovery::{read_exact_at, ParityWriter, RecoveringReader};
use crate::stream::{DecryptReader, EncryptWriter};
use crate::wipe;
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
    /// Add recovery data (about 6% larger; repairs small damage) and a copy of the
    /// header at the end. See `recovery`.
    pub recovery: bool,
    /// Compress before encrypting. `Auto` (the default) decides from a sample.
    pub compression: Compression,
    /// Reports how far encrypting (and, for the `_and_delete` functions and
    /// [`relock_folder`], checking and deleting) has got.
    pub progress: Progress,
}

impl Default for EncryptOptions {
    fn default() -> Self {
        Self {
            kdf: KdfParams::default(),
            chunk_size: DEFAULT_CHUNK_SIZE,
            force: false,
            recovery: false,
            compression: Compression::Auto,
            progress: Progress::new(),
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

/// What gets encrypted.
enum Source<'a> {
    File(&'a Path),
    Folder(&'a Path),
    /// Several files and folders, combined into one archive (decrypts to a folder).
    Items(&'a [PathBuf]),
}

impl Source<'_> {
    fn kind(&self) -> PayloadKind {
        match self {
            Source::File(_) => PayloadKind::File,
            Source::Folder(_) | Source::Items(_) => PayloadKind::Folder,
        }
    }

    /// Roughly how many bytes [`copy_source`] will write, for progress.
    fn size(&self) -> u64 {
        match self {
            Source::File(p) | Source::Folder(p) => tree_size(p),
            Source::Items(items) => items.iter().map(|p| tree_size(p)).sum(),
        }
    }
}

/// The size of a file, or of every file under a folder (links aren't followed, and
/// anything unreadable counts as 0: this is only for a progress bar).
fn tree_size(path: &Path) -> u64 {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return 0;
    };
    if !meta.is_dir() {
        return meta.len();
    }
    fs::read_dir(path)
        .map(|entries| entries.flatten().map(|e| tree_size(&e.path())).sum())
        .unwrap_or(0)
}

/// Refuses an output inside a folder being archived (it would archive itself).
fn check_output_outside(folder: &Path, output: &Path) -> Result<()> {
    let src = fs::canonicalize(folder)?;
    let dst = fs::canonicalize(parent_dir(output))?;
    if dst.starts_with(&src) {
        return Err(Error::Usage(
            "output must not be inside the folder being encrypted".into(),
        ));
    }
    Ok(())
}

/// Encrypts a file or folder. Returns the output path.
pub fn encrypt_path(
    input: &Path,
    output: Option<&Path>,
    creds: &Credentials,
    opts: &EncryptOptions,
) -> Result<PathBuf> {
    let source = if fs::metadata(input)?.is_dir() {
        Source::Folder(input)
    } else {
        Source::File(input)
    };
    let output = match output {
        Some(o) => o.to_path_buf(),
        None => default_encrypt_output(input)?,
    };
    if output.exists() && !opts.force {
        return Err(Error::OutputExists(output));
    }
    if let Source::Folder(folder) = source {
        check_output_outside(folder, &output)?;
    }
    encrypt_source(source, output, creds, opts)
}

/// Encrypts several files and folders into one `.radlock`, which decrypts to a folder
/// named after it holding them all. Items keep their names, so they must be distinct.
pub fn encrypt_items(
    items: &[PathBuf],
    output: &Path,
    creds: &Credentials,
    opts: &EncryptOptions,
) -> Result<PathBuf> {
    if items.is_empty() {
        return Err(Error::Usage("nothing to encrypt".into()));
    }
    let mut names = std::collections::HashSet::new();
    for item in items {
        let name = item
            .file_name()
            .ok_or_else(|| Error::Usage(format!("{} has no name", item.display())))?;
        if !names.insert(name.to_ascii_lowercase()) {
            return Err(Error::Usage(format!(
                "two items are named {}",
                name.to_string_lossy()
            )));
        }
    }
    if output.exists() && !opts.force {
        return Err(Error::OutputExists(output.to_path_buf()));
    }
    for item in items {
        if fs::metadata(item)?.is_dir() {
            check_output_outside(item, output)?;
        }
    }
    encrypt_source(Source::Items(items), output.to_path_buf(), creds, opts)
}

/// Like [`encrypt_items`], then deletes the originals once the result is verified,
/// overwriting them first (see [`wipe`]). Refuses up front if anything is open
/// elsewhere. Skips the Recycle Bin.
pub fn encrypt_items_and_delete(
    items: &[PathBuf],
    output: &Path,
    creds: &Credentials,
    opts: &EncryptOptions,
) -> Result<PathBuf> {
    if output.exists() && !opts.force {
        return Err(Error::OutputExists(output.to_path_buf()));
    }
    let mut in_use = Vec::new();
    for item in items {
        if fs::symlink_metadata(item)?.is_dir() {
            in_use.extend(find_files_in_use(item)?);
        } else if file_in_use(item) {
            in_use.push(item.clone());
        }
    }
    if !in_use.is_empty() {
        return Err(Error::FilesInUse(in_use));
    }
    let name = output
        .file_name()
        .ok_or_else(|| Error::Usage("output has no file name".into()))?;
    let tmp_enc = unused_sibling(parent_dir(output), name, "new");
    let attempt = (|| -> Result<()> {
        let o = EncryptOptions {
            force: false,
            ..opts.clone()
        };
        encrypt_items(items, &tmp_enc, creds, &o)?;
        verify_with_progress(&tmp_enc, creds, &opts.progress)?;
        fs::rename(&tmp_enc, output)?;
        Ok(())
    })();
    if let Err(e) = attempt {
        let _ = fs::remove_file(&tmp_enc);
        return Err(e);
    }
    opts.progress.begin(Stage::Deleting, 0);
    let failed: Vec<String> = items
        .iter()
        .filter(|item| {
            let r = if item.is_dir() {
                wipe::wipe_tree(item)
            } else {
                wipe::wipe_file(item)
            };
            r.is_err()
        })
        .map(|item| item.display().to_string())
        .collect();
    if !failed.is_empty() {
        return Err(Error::Usage(format!(
            "encrypted to {}, but could not delete: {}",
            output.display(),
            failed.join(", ")
        )));
    }
    Ok(output.to_path_buf())
}

/// Encrypts `source` to `output` (checks already done), via a temp file.
fn encrypt_source(
    source: Source<'_>,
    output: PathBuf,
    creds: &Credentials,
    opts: &EncryptOptions,
) -> Result<PathBuf> {
    let kind = source.kind();
    let out_dir = parent_dir(&output);
    let progress = &opts.progress;
    progress.begin(Stage::Preparing, 0);
    let compressed = match opts.compression {
        Compression::Auto => compress::worth_compressing(&sample(&source)?)?,
        Compression::Never => false,
        Compression::Always => true,
    };

    // Envelope encryption: a random data key encrypts the body; the slot wraps it.
    let mut header = Header::new(kind, opts.chunk_size)?;
    if opts.recovery {
        header = header.with_recovery()?;
    }
    // Set before the fixed part is taken: every chunk authenticates the flag.
    header.compressed = compressed;
    let fixed = header.fixed_bytes();
    let data_key = keys::new_data_key()?;
    header
        .slots
        .push(keys::new_slot(creds, opts.kdf, &fixed, &data_key)?);

    let tmp = tempfile::Builder::new()
        .prefix(".radlock-")
        .suffix(".tmp")
        .tempfile_in(out_dir)?;
    progress.begin(Stage::Encrypting, source.size());
    let header_bytes = header.to_bytes();
    let mut sink = BufWriter::new(tmp.as_file());
    sink.write_all(&header_bytes)?;
    let (nonce, chunk) = (&header.nonce_prefix, header.chunk_size);
    if header.recovery {
        let parity = ParityWriter::new(sink, chunk)?;
        let writer = EncryptWriter::new(parity, &data_key, nonce, &fixed, chunk);
        drop(data_key);
        let mut sink = write_payload(writer, &source, compressed, progress)?.finish()?;
        // Copy of the header at the end, then its length and a marker, so a damaged
        // header can be recovered.
        sink.write_all(&header_bytes)?;
        sink.write_all(&(header_bytes.len() as u32).to_le_bytes())?;
        sink.write_all(COPY_MAGIC)?;
        sink.flush()?;
    } else {
        let writer = EncryptWriter::new(sink, &data_key, nonce, &fixed, chunk);
        drop(data_key);
        write_payload(writer, &source, compressed, progress)?.flush()?;
    }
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

/// Writes the file's contents, or the archive of the folder or items, to `out`.
fn copy_source<W: Write>(out: &mut W, source: &Source<'_>) -> Result<()> {
    match source {
        Source::File(input) => {
            let mut src = BufReader::new(File::open(input)?);
            io::copy(&mut src, out)?;
        }
        Source::Folder(input) => archive::pack_folder(out, input)?,
        Source::Items(items) => archive::pack_items(out, items)?,
    }
    Ok(())
}

/// The first [`compress::SAMPLE_LEN`] bytes of what [`copy_source`] would write.
fn sample(source: &Source<'_>) -> Result<Vec<u8>> {
    let mut sink = SampleSink::default();
    match source {
        Source::File(input) => {
            File::open(input)?
                .take(compress::SAMPLE_LEN as u64)
                .read_to_end(&mut sink.buf)?;
        }
        _ => {
            // Archiving stops with an error once the sample is full; that's expected.
            if let Err(e) = copy_source(&mut sink, source) {
                if !sink.is_full() {
                    return Err(e);
                }
            }
        }
    }
    Ok(sink.buf)
}

/// Encrypts the payload into `writer`, compressing it first if `compressed`.
fn write_payload<W: Write>(
    mut writer: EncryptWriter<W>,
    source: &Source<'_>,
    compressed: bool,
    progress: &Progress,
) -> Result<W> {
    // Counted before compressing, so progress is in bytes of the original.
    if compressed {
        let mut z = compress::encoder(writer)?;
        copy_source(&mut Counted::new(&mut z, progress.clone()), source)?;
        writer = z.finish()?;
    } else {
        copy_source(&mut Counted::new(&mut writer, progress.clone()), source)?;
    }
    Ok(writer.finish()?)
}

/// An encrypted file with its header read.
struct Opened {
    path: PathBuf,
    header: AnyHeader,
    /// Files with recovery data: the copy of the header at the end, if readable.
    copy: Option<Header>,
    /// The header at the start was unreadable, so `header` is the copy.
    primary_damaged: bool,
    file_len: u64,
    /// Positioned just after the header at the start (unused for recovery files).
    src: BufReader<File>,
}

/// Reads the header copy at the end of a file with recovery data. With `len` unknown
/// (the main header is unreadable), the length stored before the end marker is used.
fn read_header_copy(file: &File, file_len: u64, len: Option<usize>) -> Option<Header> {
    let footer_at = file_len.checked_sub(COPY_FOOTER_LEN as u64)?;
    let len = match len {
        Some(len) => len,
        None => {
            let mut footer = [0u8; COPY_FOOTER_LEN];
            read_exact_at(file, footer_at, &mut footer).ok()?;
            if &footer[4..] != COPY_MAGIC {
                return None;
            }
            u32::from_le_bytes(footer[..4].try_into().unwrap()) as usize
        }
    };
    let start = footer_at.checked_sub(len as u64)?;
    let mut buf = vec![0u8; len];
    read_exact_at(file, start, &mut buf).ok()?;
    match read_header(&mut buf.as_slice()) {
        Ok(AnyHeader::V2(h)) if h.recovery && h.encoded_len() == len => Some(h),
        _ => None,
    }
}

/// Opens an encrypted file, finishing any interrupted password change first. For files
/// with recovery data, also reads the header copy, and falls back to it when the
/// header at the start is unreadable.
fn open_encrypted(input: &Path) -> Result<Opened> {
    recover_interrupted_rekey(input)?;
    let file = File::open(input)?;
    let file_len = file.metadata()?.len();
    let mut src = BufReader::new(file.try_clone()?);
    let (header, copy, primary_damaged) = match read_header(&mut src) {
        Ok(AnyHeader::V2(h)) if h.recovery => {
            let copy = read_header_copy(&file, file_len, Some(h.encoded_len()));
            (AnyHeader::V2(h), copy, false)
        }
        Ok(other) => (other, None, false),
        Err(e) => match read_header_copy(&file, file_len, None) {
            Some(copy) => (AnyHeader::V2(copy), None, true),
            None => return Err(e),
        },
    };
    Ok(Opened {
        path: input.to_path_buf(),
        header,
        copy,
        primary_damaged,
        file_len,
        src,
    })
}

/// Unwraps the data key of a v2 header, falling back to the header copy (when it
/// differs) if the main header won't unlock. Returns the header that worked.
fn unlock_v2(opened: &Opened, h: &Header, creds: &Credentials) -> Result<(Header, Key, bool)> {
    match keys::unlock(creds, h) {
        Ok((_, key)) => Ok((h.clone(), key, opened.primary_damaged)),
        Err(first) => {
            if let Some(copy) = opened.copy.as_ref().filter(|c| *c != h) {
                if let Ok((_, key)) = keys::unlock(creds, copy) {
                    return Ok((copy.clone(), key, true));
                }
            }
            Err(first)
        }
    }
}

/// A verifying reader over a file's decrypted contents.
enum Body {
    Plain(DecryptReader<Counted<BufReader<File>>>),
    Recovering(RecoveringReader),
}

impl Read for Body {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Body::Plain(r) => r.read(buf),
            Body::Recovering(r) => r.read(buf),
        }
    }
}

impl Body {
    fn auth_failed(&self) -> bool {
        match self {
            Body::Plain(r) => r.auth_failed(),
            Body::Recovering(r) => r.auth_failed(),
        }
    }

    /// The error to report when authentication failed.
    fn failure(&self) -> Error {
        match self {
            Body::Plain(_) => Error::Authentication,
            Body::Recovering(_) => Error::Unrepairable,
        }
    }

    /// Reads to the end and checks everything; returns how many chunks were repaired.
    fn finish(self) -> Result<usize> {
        match self {
            Body::Plain(r) => r.finish().map(|()| 0).map_err(|_| Error::Authentication),
            Body::Recovering(r) => r.finish().map_err(|_| Error::Unrepairable),
        }
    }
}

/// The decrypted payload: the verifying body reader, decompressing it if the file was
/// compressed. Authentication is always checked on the body underneath.
enum Payload {
    Raw(Body),
    Zstd(zstd::stream::read::Decoder<'static, BufReader<Body>>),
}

impl Read for Payload {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Payload::Raw(b) => b.read(buf),
            Payload::Zstd(d) => d.read(buf),
        }
    }
}

impl Payload {
    fn new(body: Body, compressed: bool) -> Result<Self> {
        Ok(if compressed {
            Payload::Zstd(compress::decoder(body)?)
        } else {
            Payload::Raw(body)
        })
    }

    fn body(&self) -> &Body {
        match self {
            Payload::Raw(b) => b,
            Payload::Zstd(d) => d.get_ref().get_ref(),
        }
    }

    fn auth_failed(&self) -> bool {
        self.body().auth_failed()
    }

    fn failure(&self) -> Error {
        self.body().failure()
    }

    /// Reads the body to the end and checks everything; returns how many chunks were
    /// repaired. For compressed files, call after the decompressed data is consumed.
    fn finish(self) -> Result<usize> {
        match self {
            Payload::Raw(b) => b.finish(),
            Payload::Zstd(d) => d.finish().into_inner().finish(),
        }
    }
}

/// Unlocks the payload: runs the KDF and returns a verifying (and, if needed,
/// decompressing) reader, plus whether the header copy had to be used.
///
/// Progress: `Preparing` while the key is derived, then `stage` over the file's bytes.
fn body_reader(
    opened: Opened,
    creds: &Credentials,
    progress: &Progress,
    stage: Stage,
) -> Result<(Payload, bool)> {
    let compressed = opened.header.compressed();
    let (body, used_copy) = raw_body_reader(opened, creds, progress, stage)?;
    Ok((Payload::new(body, compressed)?, used_copy))
}

fn raw_body_reader(
    opened: Opened,
    creds: &Credentials,
    progress: &Progress,
    stage: Stage,
) -> Result<(Body, bool)> {
    progress.begin(Stage::Preparing, 0);
    match &opened.header {
        AnyHeader::V1(h, raw) => {
            let key = creds.v1_key(&h.kdf, &h.salt)?;
            progress.begin(stage, opened.file_len);
            let src = Counted::new(opened.src, progress.clone());
            let r = DecryptReader::new(src, &key, &h.nonce_prefix, raw, h.chunk_size)?;
            Ok((Body::Plain(r), false))
        }
        AnyHeader::V2(h) if !h.recovery => {
            let (_, key) = keys::unlock(creds, h)?;
            let fixed = h.fixed_bytes();
            progress.begin(stage, opened.file_len);
            let src = Counted::new(opened.src, progress.clone());
            let r = DecryptReader::new(src, &key, &h.nonce_prefix, &fixed, h.chunk_size)?;
            Ok((Body::Plain(r), false))
        }
        AnyHeader::V2(h) => {
            let (h, key, used_copy) = unlock_v2(&opened, h, creds)?;
            let header_len = h.encoded_len() as u64;
            let body_len = opened
                .file_len
                .checked_sub(2 * header_len + COPY_FOOTER_LEN as u64)
                .ok_or(Error::Unrepairable)?;
            let r = RecoveringReader::new(
                File::open(&opened.path)?,
                header_len,
                body_len,
                &key,
                &h.nonce_prefix,
                &h.fixed_bytes(),
                h.chunk_size,
            )?
            .with_progress(progress.clone());
            progress.begin(stage, body_len);
            Ok((Body::Recovering(r), used_copy))
        }
    }
}

/// What an encrypted file holds and needs, read from its header alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileInfo {
    pub kind: PayloadKind,
    pub needs_keyfile: bool,
    /// The file carries recovery data.
    pub recovery: bool,
    /// The contents were compressed before encrypting.
    pub compressed: bool,
    /// The size of the encrypted file, in bytes.
    pub size: u64,
}

/// Reads `input`'s header (no password needed).
pub fn inspect(input: &Path) -> Result<FileInfo> {
    let opened = open_encrypted(input)?;
    Ok(FileInfo {
        kind: opened.header.kind(),
        needs_keyfile: opened.header.needs_keyfile(),
        recovery: matches!(&opened.header, AnyHeader::V2(h) if h.recovery),
        compressed: opened.header.compressed(),
        size: opened.file_len,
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

/// What [`decrypt`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decrypted {
    pub output: PathBuf,
    /// Damaged chunks rebuilt from recovery data (0 for an intact file).
    pub repaired_chunks: usize,
    /// The header at the start was damaged; the copy at the end was used.
    pub used_header_copy: bool,
}

impl Decrypted {
    /// True if recovery data had to be used.
    pub fn was_repaired(&self) -> bool {
        self.repaired_chunks > 0 || self.used_header_copy
    }
}

/// Decrypts a `.radlock` file to a file or folder (depending on what was encrypted).
/// Nothing is written to `output` unless the entire input authenticates.
pub fn decrypt_path(
    input: &Path,
    output: Option<&Path>,
    creds: &Credentials,
    force: bool,
) -> Result<PathBuf> {
    decrypt(input, output, creds, force).map(|d| d.output)
}

/// Like [`decrypt_path`], and also reports any repairs made with recovery data.
pub fn decrypt(
    input: &Path,
    output: Option<&Path>,
    creds: &Credentials,
    force: bool,
) -> Result<Decrypted> {
    decrypt_with_progress(input, output, creds, force, &Progress::new())
}

/// Like [`decrypt`], reporting how far it has got to `progress`.
pub fn decrypt_with_progress(
    input: &Path,
    output: Option<&Path>,
    creds: &Credentials,
    force: bool,
    progress: &Progress,
) -> Result<Decrypted> {
    let output = match output {
        Some(o) => o.to_path_buf(),
        None => default_decrypt_output(input)?,
    };
    let opened = open_encrypted(input)?;
    let kind = opened.header.kind();

    if output.exists() {
        // Never delete an existing folder to make room; that's too destructive.
        if !force || kind == PayloadKind::Folder || output.is_dir() {
            return Err(Error::OutputExists(output));
        }
    }

    let (mut reader, used_header_copy) =
        body_reader(opened, creds, progress, Stage::Decrypting)?;
    let out_dir = parent_dir(&output);

    match kind {
        PayloadKind::File => {
            let tmp = tempfile::Builder::new()
                .prefix(".radlock-")
                .suffix(".tmp")
                .tempfile_in(out_dir)?;
            {
                let mut sink = BufWriter::new(tmp.as_file());
                if let Err(e) = io::copy(&mut reader, &mut sink) {
                    return Err(if reader.auth_failed() {
                        reader.failure()
                    } else {
                        Error::Io(e)
                    });
                }
                sink.flush()?;
            }
            let repaired_chunks = reader.finish()?;
            tmp.as_file().sync_all()?;
            if force {
                tmp.persist(&output).map_err(|e| Error::Io(e.error))?;
            } else {
                tmp.persist_noclobber(&output)
                    .map_err(|e| Error::Io(e.error))?;
            }
            Ok(Decrypted {
                output,
                repaired_chunks,
                used_header_copy,
            })
        }
        PayloadKind::Folder => {
            let tmp = tempfile::Builder::new()
                .prefix(".radlock-")
                .tempdir_in(out_dir)?;
            if let Err(e) = archive::unpack_folder(&mut reader, tmp.path()) {
                // A failed chunk shows up as a read error mid-archive.
                return Err(if reader.auth_failed() {
                    reader.failure()
                } else {
                    e
                });
            }
            let repaired_chunks = reader.finish()?;
            // After the rename, TempDir's cleanup on drop finds nothing and is a no-op.
            fs::rename(tmp.path(), &output)?;
            Ok(Decrypted {
                output,
                repaired_chunks,
                used_header_copy,
            })
        }
    }
}

/// What [`verify`] found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Verified {
    /// Damaged chunks that recovery data could rebuild (0 for an intact file).
    pub repaired_chunks: usize,
    /// The header at the start is damaged; the copy at the end works.
    pub used_header_copy: bool,
}

impl Verified {
    /// True if the file is readable only thanks to its recovery data.
    pub fn was_repaired(&self) -> bool {
        self.repaired_chunks > 0 || self.used_header_copy
    }
}

/// Checks that `input` decrypts and authenticates completely with `creds`, without
/// writing anything. For files with recovery data, also reports damage that decrypting
/// would repair (the file itself is not changed).
pub fn verify(input: &Path, creds: &Credentials) -> Result<Verified> {
    verify_with_progress(input, creds, &Progress::new())
}

/// Like [`verify`], reporting how far it has got to `progress`.
pub fn verify_with_progress(
    input: &Path,
    creds: &Credentials,
    progress: &Progress,
) -> Result<Verified> {
    let (mut reader, used_header_copy) =
        body_reader(open_encrypted(input)?, creds, progress, Stage::Checking)?;
    if let Payload::Zstd(_) = reader {
        // Decompress too: the compressed stream itself must be well-formed.
        if let Err(e) = io::copy(&mut reader, &mut io::sink()) {
            return Err(if reader.auth_failed() {
                reader.failure()
            } else {
                Error::Io(e)
            });
        }
    }
    let repaired_chunks = reader.finish()?;
    Ok(Verified {
        repaired_chunks,
        used_header_copy,
    })
}

/// Like [`verify`], without the repair report.
pub fn verify_path(input: &Path, creds: &Credentials) -> Result<()> {
    verify(input, creds).map(|_| ())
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
    let opened = open_encrypted(path)?;
    let header = match &opened.header {
        AnyHeader::V2(h) => h.clone(),
        AnyHeader::V1(..) => {
            return Err(Error::Usage(
                "this file uses the old (v1) format, which can't change its password; \
                 decrypt it and encrypt it again first"
                    .into(),
            ))
        }
    };
    // With recovery data, a damaged header is replaced by its intact copy here, and
    // both are rewritten below.
    let mut header = if header.recovery {
        unlock_v2(&opened, &header, old)?.0
    } else {
        header
    };
    drop(opened);
    let old_bytes = header.to_bytes();
    let (index, data_key) = keys::unlock(old, &header)?;
    let kdf = header.slots[index]
        .as_password()
        .expect("unlock only opens password slots")
        .kdf;
    // Only this slot is replaced; others, including types from later versions, are kept.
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
        write_headers(path, &new_bytes)?;
        // Read back exactly what is on disk now and make sure `new` opens it (both
        // copies, for files with recovery data).
        let mut src = BufReader::new(File::open(path)?);
        match read_header(&mut src)? {
            AnyHeader::V2(h) => keys::unlock(new, &h).map(|_| ())?,
            AnyHeader::V1(..) => return Err(Error::InvalidHeader("header changed version")),
        }
        if header.recovery {
            let file = File::open(path)?;
            let len = file.metadata()?.len();
            let copy = read_header_copy(&file, len, Some(new_bytes.len()))
                .ok_or(Error::InvalidHeader("header copy unreadable"))?;
            keys::unlock(new, &copy)?;
        }
        Ok(())
    })();
    if let Err(e) = written {
        // Put the old header back; keep the backup if even that fails.
        write_headers(path, &old_bytes)?;
        let _ = fs::remove_file(&backup);
        return Err(e);
    }
    fs::remove_file(&backup)?;
    Ok(())
}

/// Writes a v2 header in place at the start and, for files with recovery data, over
/// the copy at the end (same length, just before the footer).
fn write_headers(path: &Path, header_bytes: &[u8]) -> Result<()> {
    let recovery = matches!(
        read_header(&mut &header_bytes[..]),
        Ok(AnyHeader::V2(h)) if h.recovery
    );
    let mut f = fs::OpenOptions::new().write(true).open(path)?;
    f.seek(SeekFrom::Start(0))?;
    f.write_all(header_bytes)?;
    if recovery {
        let len = f.metadata()?.len();
        let copy_at = len
            .checked_sub((COPY_FOOTER_LEN + header_bytes.len()) as u64)
            .ok_or(Error::Truncated)?;
        f.seek(SeekFrom::Start(copy_at))?;
        f.write_all(header_bytes)?;
    }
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
        write_headers(path, &saved)?;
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

/// Encrypts `input` (file or folder), verifies the result decrypts with `creds`,
/// and only then deletes the original, overwriting it first (see [`wipe`]). It
/// bypasses the Recycle Bin. Refuses up front if anything is open elsewhere,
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
        verify_with_progress(&tmp_enc, creds, &opts.progress)?;
        fs::rename(&tmp_enc, &output)?;
        Ok(())
    })();
    if let Err(e) = attempt {
        let _ = fs::remove_file(&tmp_enc);
        return Err(e);
    }
    opts.progress.begin(Stage::Deleting, 0);
    wipe::wipe_file(input).map_err(|e| {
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

/// Re-encrypts a previously decrypted folder back into `enc_path`, then deletes the
/// decrypted folder. Steps, in order:
///
/// 1. Refuse if any file inside is open elsewhere ([`Error::FilesInUse`]).
/// 2. Rename the folder to a hidden staging name. Windows refuses this while anything
///    inside is in use ([`Error::FolderInUse`]), and it stops further edits meanwhile.
/// 3. Encrypt to a temporary file, verify it decrypts, then replace `enc_path`.
/// 4. Delete the decrypted folder, overwriting its files first (see [`wipe`]).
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
        verify_with_progress(&tmp_enc, creds, &opts.progress)?;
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

    opts.progress.begin(Stage::Deleting, 0);
    wipe::wipe_tree(&staging).map_err(|e| {
        Error::Usage(format!(
            "folder was encrypted to {}, but the decrypted copy could not be fully \
             deleted; remove {} manually ({e})",
            enc_path.display(),
            staging.display()
        ))
    })?;
    Ok(())
}
