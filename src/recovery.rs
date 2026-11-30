//! Recovery data: Reed-Solomon parity over the encrypted chunks (format v2, algorithm 2).
//!
//! The body is the usual sequence of sealed STREAM chunks, split into groups of up to
//! [`DATA_PER_GROUP`] chunks, each group followed by [`PARITY_PER_GROUP`] parity shards:
//!
//! ```text
//! [64 data chunks][4 parity] [64 data chunks][4 parity] ... [k <= 64 data chunks][4 parity]
//! ```
//!
//! Every shard is `chunk_size + 16` bytes. Parity is always computed as if a group had
//! 64 data shards: the final data chunk (which can be shorter) is zero-padded, and a
//! short last group is completed with all-zero shards. None of that padding is
//! stored; the decoder supplies the same zeros. Parity is computed over ciphertext, so
//! it reveals nothing about the contents.
//!
//! **Why an erasure code is enough.** Reed-Solomon *erasure* coding rebuilds shards
//! whose positions are known. Every chunk carries its own Poly1305 tag, so a damaged
//! chunk identifies itself by failing authentication (and an unreadable one by failing
//! to read). Up to four failed shards per group (data or parity) can be rebuilt, and a
//! rebuilt chunk must still authenticate at its own position, so a repair can never
//! produce wrong plaintext.

use crate::error::{Error, Result};
use crate::header::{KEY_LEN, NONCE_PREFIX_LEN};
use crate::progress::Progress;
use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::XChaCha20Poly1305;
use std::fs::File;
use std::io::{self, Read, Write};

pub const DATA_PER_GROUP: usize = 64;
pub const PARITY_PER_GROUP: usize = 4;
const TAG_LEN: usize = 16;

/// Size of every shard: one sealed full chunk.
pub fn shard_len(chunk_size: u32) -> usize {
    chunk_size as usize + TAG_LEN
}

/// Where everything is in a body with recovery data, derived from its length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Layout {
    pub shard: usize,
    pub groups: u64,
    /// Data chunks in the whole body.
    pub chunks: u64,
    /// Length of the final data chunk (16..=shard).
    pub last_len: usize,
}

impl Layout {
    /// `None` if no valid body has this length (truncated, extended or corrupt).
    pub fn from_body_len(body_len: u64, chunk_size: u32) -> Option<Self> {
        let shard = shard_len(chunk_size) as u64;
        let parity = PARITY_PER_GROUP as u64 * shard;
        let group = DATA_PER_GROUP as u64 * shard + parity;
        if body_len == 0 {
            return None;
        }
        let (full, rem) = (body_len / group, body_len % group);
        let (groups, last_data) = if rem == 0 {
            (full, DATA_PER_GROUP as u64 * shard)
        } else {
            (full + 1, rem.checked_sub(parity)?)
        };
        // last_data = (k - 1) full shards + the final chunk (16..=shard bytes).
        let k = last_data.div_ceil(shard);
        if k == 0 {
            return None;
        }
        let last_len = last_data - (k - 1) * shard;
        if last_len < TAG_LEN as u64 {
            return None;
        }
        let chunks = (groups - 1) * DATA_PER_GROUP as u64 + k;
        // STREAM-BE32 positions are u32.
        if chunks > u64::from(u32::MAX) {
            return None;
        }
        Some(Self {
            shard: shard as usize,
            groups,
            chunks,
            last_len: last_len as usize,
        })
    }

    fn data_chunks_in(&self, group: u64) -> usize {
        if group + 1 == self.groups {
            (self.chunks - group * DATA_PER_GROUP as u64) as usize
        } else {
            DATA_PER_GROUP
        }
    }

    fn group_offset(&self, group: u64) -> u64 {
        group * (DATA_PER_GROUP + PARITY_PER_GROUP) as u64 * self.shard as u64
    }

    fn chunk_len(&self, index: u64) -> usize {
        if index + 1 == self.chunks {
            self.last_len
        } else {
            self.shard
        }
    }
}

// ---------------------------------------------------------------------------
// Writing
// ---------------------------------------------------------------------------

/// Sits between `stream::EncryptWriter` and the file: passes sealed chunks straight
/// through and, after every group (and at the end), appends that group's parity.
pub struct ParityWriter<W: Write> {
    inner: W,
    shard: usize,
    /// Fed one shard at a time, so a group is never held in memory twice.
    encoder: reed_solomon_simd::ReedSolomonEncoder,
    in_group: usize,
    current: Vec<u8>,
}

impl<W: Write> ParityWriter<W> {
    pub fn new(inner: W, chunk_size: u32) -> io::Result<Self> {
        let shard = shard_len(chunk_size);
        let encoder =
            reed_solomon_simd::ReedSolomonEncoder::new(DATA_PER_GROUP, PARITY_PER_GROUP, shard)
                .map_err(io::Error::other)?;
        Ok(Self {
            inner,
            shard,
            encoder,
            in_group: 0,
            current: Vec::with_capacity(shard),
        })
    }

    fn add_shard(&mut self) -> io::Result<()> {
        self.encoder
            .add_original_shard(&self.current)
            .map_err(io::Error::other)?;
        self.current.clear();
        self.in_group += 1;
        if self.in_group == DATA_PER_GROUP {
            self.write_parity()?;
        }
        Ok(())
    }

    fn write_parity(&mut self) -> io::Result<()> {
        let result = self.encoder.encode().map_err(io::Error::other)?;
        for p in result.recovery_iter() {
            self.inner.write_all(p)?;
        }
        drop(result);
        self.encoder
            .reset(DATA_PER_GROUP, PARITY_PER_GROUP, self.shard)
            .map_err(io::Error::other)?;
        self.in_group = 0;
        Ok(())
    }

    /// Writes the last group's parity and returns the inner writer.
    pub fn finish(mut self) -> io::Result<W> {
        if !self.current.is_empty() {
            self.current.resize(self.shard, 0); // padding for parity only; not written
            self.add_shard()?;
        }
        if self.in_group > 0 {
            // Complete a short last group with all-zero shards (not written).
            while self.in_group > 0 {
                self.add_shard_zero()?;
            }
        }
        self.inner.flush()?;
        Ok(self.inner)
    }

    fn add_shard_zero(&mut self) -> io::Result<()> {
        self.current.clear();
        self.current.resize(self.shard, 0);
        self.add_shard()
    }
}

impl<W: Write> Write for ParityWriter<W> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.inner.write_all(data)?;
        let mut rest = data;
        while !rest.is_empty() {
            let take = (self.shard - self.current.len()).min(rest.len());
            self.current.extend_from_slice(&rest[..take]);
            rest = &rest[take..];
            if self.current.len() == self.shard {
                self.add_shard()?;
            }
        }
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

// ---------------------------------------------------------------------------
// Reading
// ---------------------------------------------------------------------------

pub(crate) fn read_exact_at(file: &File, mut offset: u64, mut buf: &mut [u8]) -> io::Result<()> {
    while !buf.is_empty() {
        #[cfg(windows)]
        let n = std::os::windows::fs::FileExt::seek_read(file, buf, offset)?;
        #[cfg(unix)]
        let n = std::os::unix::fs::FileExt::read_at(file, buf, offset)?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        buf = &mut buf[n..];
        offset += n as u64;
    }
    Ok(())
}

/// All `size`-element subsets of `0..n`, in lexicographic order.
fn subsets(n: usize, size: usize) -> Vec<Vec<usize>> {
    if size > n {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut pick: Vec<usize> = (0..size).collect();
    loop {
        out.push(pick.clone());
        // Advance the rightmost index that can still move.
        let Some(i) = (0..size).rev().find(|&i| pick[i] < n - size + i) else {
            return out;
        };
        pick[i] += 1;
        for j in i + 1..size {
            pick[j] = pick[j - 1] + 1;
        }
    }
}

fn unrepairable() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "damaged beyond repair")
}

/// Decrypts a body with recovery data, one group at a time, repairing up to four
/// damaged or unreadable shards per group. Same role as `stream::DecryptReader`.
pub struct RecoveringReader {
    file: File,
    body_start: u64,
    layout: Layout,
    aead: XChaCha20Poly1305,
    nonce_prefix: [u8; NONCE_PREFIX_LEN],
    aad: Vec<u8>,
    next_group: u64,
    /// The current group's ciphertext (data chunks, then parity), kept for repairs.
    group: Vec<u8>,
    /// The current group's plaintext.
    out: Vec<u8>,
    out_pos: usize,
    failed: bool,
    repaired: usize,
    progress: Option<Progress>,
}

impl RecoveringReader {
    /// `body_len` excludes the header and the trailing header copy.
    pub fn new(
        file: File,
        body_start: u64,
        body_len: u64,
        key: &[u8; KEY_LEN],
        nonce_prefix: &[u8; NONCE_PREFIX_LEN],
        aad: &[u8],
        chunk_size: u32,
    ) -> Result<Self> {
        let layout = Layout::from_body_len(body_len, chunk_size).ok_or(Error::Unrepairable)?;
        Ok(Self {
            file,
            body_start,
            layout,
            aead: XChaCha20Poly1305::new(key.into()),
            nonce_prefix: *nonce_prefix,
            aad: aad.to_vec(),
            next_group: 0,
            group: Vec::new(),
            out: Vec::new(),
            out_pos: 0,
            failed: false,
            repaired: 0,
            progress: None,
        })
    }

    /// Counts the bytes read (the whole body, recovery data included) into `progress`.
    pub(crate) fn with_progress(mut self, progress: Progress) -> Self {
        self.progress = Some(progress);
        self
    }

    /// True if a group couldn't be repaired (more damage than its parity covers).
    pub fn auth_failed(&self) -> bool {
        self.failed
    }

    /// Chunks rebuilt from recovery data so far.
    pub fn repaired(&self) -> usize {
        self.repaired
    }

    /// Reads to the end. Must succeed before trusting the output.
    pub fn finish(mut self) -> io::Result<usize> {
        io::copy(&mut self, &mut io::sink())?;
        if self.failed {
            return Err(unrepairable());
        }
        Ok(self.repaired)
    }

    /// Authenticates and decrypts chunk `index` (`ciphertext` includes its 16-byte tag)
    /// into `out` (`ciphertext.len() - 16` bytes). Same nonce as STREAM-BE32:
    /// prefix || big-endian position || last-chunk flag.
    fn open_into(&self, index: u64, ciphertext: &[u8], out: &mut [u8]) -> bool {
        let (body, tag) = ciphertext.split_at(ciphertext.len() - TAG_LEN);
        let mut nonce = [0u8; NONCE_PREFIX_LEN + 5];
        nonce[..NONCE_PREFIX_LEN].copy_from_slice(&self.nonce_prefix);
        nonce[NONCE_PREFIX_LEN..NONCE_PREFIX_LEN + 4]
            .copy_from_slice(&(index as u32).to_be_bytes());
        nonce[NONCE_PREFIX_LEN + 4] = u8::from(index + 1 == self.layout.chunks);
        out.copy_from_slice(body);
        self.aead
            .decrypt_in_place_detached((&nonce).into(), &self.aad, out, tag.into())
            .is_ok()
    }

    /// Reads one group's shards into `self.group`, in one read when the disk allows.
    /// Returns which shards (data chunks, then parity) could be read.
    fn read_group(&mut self, offset: u64, shard_lens: &[usize]) -> Vec<bool> {
        let total: usize = shard_lens.iter().sum();
        if let Some(p) = &self.progress {
            p.advance(total as u64);
        }
        self.group.resize(total, 0);
        if read_exact_at(&self.file, offset, &mut self.group).is_ok() {
            return vec![true; shard_lens.len()];
        }
        // Something failed (e.g. a bad sector): read shard by shard to isolate it.
        let mut at = 0;
        shard_lens
            .iter()
            .map(|&len| {
                let ok = read_exact_at(
                    &self.file,
                    offset + at as u64,
                    &mut self.group[at..at + len],
                )
                .is_ok();
                at += len;
                ok
            })
            .collect()
    }

    /// Decrypts (and if needed repairs) one group into `self.out`.
    fn load_group(&mut self, group: u64) -> io::Result<()> {
        let layout = self.layout;
        let k = layout.data_chunks_in(group);
        let first = group * DATA_PER_GROUP as u64;
        let shard = layout.shard;

        // Shard lengths in file order: k data chunks (the very last may be short),
        // then the parity shards.
        let mut lens: Vec<usize> = (0..k).map(|j| layout.chunk_len(first + j as u64)).collect();
        lens.extend([shard; PARITY_PER_GROUP]);
        let readable = self.read_group(self.body_start + layout.group_offset(group), &lens);
        let starts: Vec<usize> = lens
            .iter()
            .scan(0, |at, &len| {
                let s = *at;
                *at += len;
                Some(s)
            })
            .collect();

        // Decrypt every readable data chunk straight into the plaintext buffer.
        let plain_len: usize = lens[..k].iter().map(|l| l - TAG_LEN).sum();
        let mut out = std::mem::take(&mut self.out);
        out.resize(plain_len, 0);
        let mut ok = vec![false; k];
        let mut pos = 0;
        for j in 0..k {
            let n = lens[j] - TAG_LEN;
            if readable[j] {
                let ct = &self.group[starts[j]..starts[j] + lens[j]];
                ok[j] = self.open_into(first + j as u64, ct, &mut out[pos..pos + n]);
            }
            pos += n;
        }

        let missing: Vec<usize> = (0..k).filter(|&j| !ok[j]).collect();
        if !missing.is_empty() {
            let result = self.repair(group, k, &lens, &starts, &readable, &ok, &missing, &mut out);
            if let Err(e) = result {
                self.out = out;
                return Err(e);
            }
        }
        self.out = out;
        self.out_pos = 0;
        Ok(())
    }

    /// Rebuilds the `missing` data chunks of a group from the intact ones and the
    /// parity, then decrypts them into their place in `out`.
    #[allow(clippy::too_many_arguments)]
    fn repair(
        &mut self,
        group: u64,
        k: usize,
        lens: &[usize],
        starts: &[usize],
        readable: &[bool],
        ok: &[bool],
        missing: &[usize],
        out: &mut [u8],
    ) -> io::Result<()> {
        if missing.len() > PARITY_PER_GROUP {
            return Err(unrepairable());
        }
        let shard = self.layout.shard;
        let first = group * DATA_PER_GROUP as u64;
        let padded = |j: usize| {
            let mut v = self.group[starts[j]..starts[j] + lens[j]].to_vec();
            v.resize(shard, 0);
            v
        };
        // Only chunks that authenticated are trusted as decoder input. A short last
        // group was encoded with all-zero shards after its real chunks.
        let mut originals: Vec<(usize, Vec<u8>)> =
            (0..k).filter(|&j| ok[j]).map(|j| (j, padded(j))).collect();
        originals.extend((k..DATA_PER_GROUP).map(|j| (j, vec![0u8; shard])));
        let parity: Vec<(usize, &[u8])> = (0..PARITY_PER_GROUP)
            .filter(|&p| readable[k + p])
            .map(|p| (p, &self.group[starts[k + p]..starts[k + p] + shard]))
            .collect();

        // Parity shards have no tag of their own, so a damaged one can't be spotted up
        // front. Rebuild from each combination of exactly as many parity shards as there
        // are missing chunks (at most 6 tries) until every rebuilt chunk authenticates; a
        // damaged parity shard is then simply left out.
        let plain_at = |j: usize| -> usize { lens[..j].iter().map(|l| l - TAG_LEN).sum() };
        for subset in subsets(parity.len(), missing.len()) {
            let chosen = subset.iter().map(|&i| parity[i]);
            let originals = originals.iter().map(|(j, c)| (*j, c));
            let Ok(rebuilt) =
                reed_solomon_simd::decode(DATA_PER_GROUP, PARITY_PER_GROUP, originals, chosen)
            else {
                continue;
            };
            let all_open = missing.iter().all(|&j| {
                let Some(full) = rebuilt.get(&j) else {
                    return false;
                };
                let at = plain_at(j);
                let n = lens[j] - TAG_LEN;
                self.open_into(first + j as u64, &full[..lens[j]], &mut out[at..at + n])
            });
            if all_open {
                self.repaired += missing.len();
                return Ok(());
            }
        }
        Err(unrepairable())
    }
}

impl Read for RecoveringReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            if self.failed {
                return Err(unrepairable());
            }
            if self.out_pos < self.out.len() {
                let n = (self.out.len() - self.out_pos).min(buf.len());
                buf[..n].copy_from_slice(&self.out[self.out_pos..self.out_pos + n]);
                self.out_pos += n;
                return Ok(n);
            }
            if self.next_group == self.layout.groups {
                return Ok(0);
            }
            let group = self.next_group;
            if let Err(e) = self.load_group(group) {
                self.failed = true;
                return Err(e);
            }
            self.next_group += 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout_roundtrips_every_shape() {
        let chunk = 1024u32;
        let shard = shard_len(chunk) as u64;
        for chunks in [1u64, 2, 63, 64, 65, 128, 129, 200] {
            for last_len in [16u64, 17, 500, shard] {
                let groups = chunks.div_ceil(64);
                let body = (chunks - 1) * shard + last_len + groups * 4 * shard;
                let l = Layout::from_body_len(body, chunk).unwrap();
                assert_eq!(
                    (l.chunks, l.groups, l.last_len as u64),
                    (chunks, groups, last_len)
                );
            }
        }
    }

    #[test]
    fn subsets_are_all_combinations() {
        assert_eq!(subsets(4, 2).len(), 6);
        assert_eq!(subsets(4, 4), vec![vec![0, 1, 2, 3]]);
        assert_eq!(subsets(3, 1), vec![vec![0], vec![1], vec![2]]);
        assert!(subsets(2, 3).is_empty());
        assert_eq!(subsets(3, 0), vec![Vec::<usize>::new()]);
    }

    #[test]
    fn impossible_lengths_are_rejected() {
        let chunk = 1024u32;
        let shard = shard_len(chunk) as u64;
        for body in [0, 1, 4 * shard, 4 * shard + 15, shard + 5] {
            assert!(Layout::from_body_len(body, chunk).is_none(), "{body}");
        }
    }
}
