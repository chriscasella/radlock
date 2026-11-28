//! STREAM-based chunked encryption over `io::Write` / `io::Read`.
//!
//! Each chunk's nonce is `prefix(19) || counter(u32 BE) || last_flag(u8)`, built by
//! `aead::stream::*BE32`. Because the index and the "last" flag are part of every
//! nonce, reordering, dropping, truncating or appending chunks all fail authentication.
//! The full header is used as associated data for every chunk.

use crate::header::{HEADER_LEN, NONCE_PREFIX_LEN};
use crate::kdf::KEY_LEN;
use chacha20poly1305::aead::stream::{DecryptorBE32, EncryptorBE32};
use chacha20poly1305::aead::KeyInit;
use chacha20poly1305::XChaCha20Poly1305;
use std::io::{self, Read, Write};

pub const TAG_LEN: usize = 16;

fn auth_error() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "authentication failed")
}

/// Buffers plaintext and writes sealed chunks to `inner`. Call [`EncryptWriter::finish`]
/// when done: it seals the final chunk. Dropping without `finish` produces an
/// incomplete (and therefore undecryptable) file, which is the safe failure mode.
pub struct EncryptWriter<W: Write> {
    inner: W,
    enc: Option<EncryptorBE32<XChaCha20Poly1305>>,
    aad: [u8; HEADER_LEN],
    buf: Vec<u8>,
    chunk: usize,
}

impl<W: Write> EncryptWriter<W> {
    pub fn new(
        inner: W,
        key: &[u8; KEY_LEN],
        nonce_prefix: &[u8; NONCE_PREFIX_LEN],
        header_bytes: [u8; HEADER_LEN],
        chunk_size: u32,
    ) -> Self {
        let aead = XChaCha20Poly1305::new(key.into());
        let chunk = chunk_size as usize;
        Self {
            inner,
            enc: Some(EncryptorBE32::from_aead(aead, nonce_prefix.into())),
            aad: header_bytes,
            buf: Vec::with_capacity(chunk + TAG_LEN),
            chunk,
        }
    }

    fn seal_full_chunk(&mut self) -> io::Result<()> {
        let enc = self.enc.as_mut().expect("writer already finished");
        enc.encrypt_next_in_place(&self.aad, &mut self.buf)
            .map_err(|_| io::Error::other("encryption failed"))?;
        self.inner.write_all(&self.buf)?;
        self.buf.clear();
        Ok(())
    }

    /// Seals the final chunk (possibly empty) and returns the inner writer, flushed.
    pub fn finish(mut self) -> io::Result<W> {
        let enc = self.enc.take().expect("writer already finished");
        enc.encrypt_last_in_place(&self.aad, &mut self.buf)
            .map_err(|_| io::Error::other("encryption failed"))?;
        self.inner.write_all(&self.buf)?;
        self.inner.flush()?;
        Ok(self.inner)
    }
}

impl<W: Write> Write for EncryptWriter<W> {
    fn write(&mut self, mut data: &[u8]) -> io::Result<usize> {
        let total = data.len();
        while !data.is_empty() {
            // Only seal a full buffer once we know more data follows, so the
            // final chunk is always sealed with the "last" flag in `finish`.
            if self.buf.len() == self.chunk {
                self.seal_full_chunk()?;
            }
            let take = (self.chunk - self.buf.len()).min(data.len());
            self.buf.extend_from_slice(&data[..take]);
            data = &data[take..];
        }
        Ok(total)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Reads sealed chunks from `inner` and yields verified plaintext.
///
/// Plaintext from earlier chunks is returned before later chunks are checked, so
/// callers must write output to a temporary location and only commit it after
/// [`DecryptReader::finish`] succeeds.
pub struct DecryptReader<R: Read> {
    inner: R,
    dec: Option<DecryptorBE32<XChaCha20Poly1305>>,
    aad: [u8; HEADER_LEN],
    ct_chunk: usize,
    /// Ciphertext read ahead of the chunk currently being decrypted.
    next: Vec<u8>,
    out: Vec<u8>,
    out_pos: usize,
    done: bool,
    auth_failed: bool,
}

fn read_full<R: Read>(r: &mut R, buf: &mut Vec<u8>, want: usize) -> io::Result<()> {
    buf.clear();
    buf.resize(want, 0);
    let mut filled = 0;
    while filled < want {
        match r.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    buf.truncate(filled);
    Ok(())
}

impl<R: Read> DecryptReader<R> {
    pub fn new(
        mut inner: R,
        key: &[u8; KEY_LEN],
        nonce_prefix: &[u8; NONCE_PREFIX_LEN],
        header_bytes: [u8; HEADER_LEN],
        chunk_size: u32,
    ) -> io::Result<Self> {
        let aead = XChaCha20Poly1305::new(key.into());
        let ct_chunk = chunk_size as usize + TAG_LEN;
        let mut next = Vec::with_capacity(ct_chunk);
        read_full(&mut inner, &mut next, ct_chunk)?;
        Ok(Self {
            inner,
            dec: Some(DecryptorBE32::from_aead(aead, nonce_prefix.into())),
            aad: header_bytes,
            ct_chunk,
            next,
            out: Vec::with_capacity(ct_chunk),
            out_pos: 0,
            done: false,
            auth_failed: false,
        })
    }

    /// True if any chunk failed authentication (wrong password, tampering, truncation).
    pub fn auth_failed(&self) -> bool {
        self.auth_failed
    }

    fn fail(&mut self) -> io::Error {
        self.auth_failed = true;
        self.done = true;
        self.dec = None;
        auth_error()
    }

    fn decrypt_chunk(&mut self) -> io::Result<()> {
        // `out` becomes the current ciphertext; `next` gets the following chunk.
        std::mem::swap(&mut self.out, &mut self.next);
        self.out_pos = 0;
        if self.out.len() < TAG_LEN {
            // Missing or cut-off final chunk.
            return Err(self.fail());
        }
        read_full(&mut self.inner, &mut self.next, self.ct_chunk)?;
        let is_last = self.next.is_empty();

        let res = if is_last {
            let dec = self.dec.take().expect("decryptor present");
            self.done = true;
            dec.decrypt_last_in_place(&self.aad, &mut self.out)
        } else {
            self.dec
                .as_mut()
                .expect("decryptor present")
                .decrypt_next_in_place(&self.aad, &mut self.out)
        };
        if res.is_err() {
            self.out.clear();
            return Err(self.fail());
        }
        Ok(())
    }

    /// Consumes any remaining data and confirms the stream ended with a valid final
    /// chunk. Must be called (and succeed) before trusting the output.
    pub fn finish(mut self) -> io::Result<()> {
        io::copy(&mut self, &mut io::sink())?;
        if self.auth_failed || !self.done {
            return Err(auth_error());
        }
        Ok(())
    }
}

impl<R: Read> Read for DecryptReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            if self.auth_failed {
                return Err(auth_error());
            }
            if self.out_pos < self.out.len() {
                let n = (self.out.len() - self.out_pos).min(buf.len());
                buf[..n].copy_from_slice(&self.out[self.out_pos..self.out_pos + n]);
                self.out_pos += n;
                return Ok(n);
            }
            if self.done {
                return Ok(0);
            }
            self.decrypt_chunk()?;
        }
    }
}
