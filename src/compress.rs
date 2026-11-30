//! Automatic compression: the payload (a file's contents, or a folder's tar archive) is
//! compressed with zstd before it is encrypted, when that's worth doing.
//!
//! Radlock decides by compressing a sample from the start of the payload. Photos, video
//! and archives barely shrink, so they're stored as they are; documents and text
//! usually shrink a lot. The decision is recorded in the header's feature flags.

use crate::error::Result;
use std::io::{self, BufReader, Read, Write};

/// zstd level 3: zstd's default, fast and a good ratio.
const LEVEL: i32 = 3;
/// The encoder's window (2 MiB). Fixed, so the decoder's limit below always suffices.
const WINDOW_LOG: u32 = 21;
/// The largest window the decoder accepts (8 MiB), so a crafted file can't make it
/// allocate more than that.
const WINDOW_LOG_MAX: u32 = 23;

/// How much of the payload is sampled.
pub const SAMPLE_LEN: usize = 1 << 20;
/// Below this much data, compression isn't worth a flag.
const MIN_SAMPLE: usize = 512;
/// Compress only if the sample shrinks by at least this many percent.
const MIN_SAVING_PERCENT: usize = 5;

/// Whether to compress, for [`crate::EncryptOptions`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Compression {
    /// Compress if a sample from the start shrinks enough (the default).
    #[default]
    Auto,
    Never,
    Always,
}

/// True if `sample` (the start of the payload) shrinks enough to be worth compressing.
pub fn worth_compressing(sample: &[u8]) -> Result<bool> {
    if sample.len() < MIN_SAMPLE {
        return Ok(false);
    }
    let packed = zstd::bulk::compress(sample, LEVEL)?;
    Ok(packed.len() * 100 <= sample.len() * (100 - MIN_SAVING_PERCENT))
}

pub fn encoder<W: Write>(inner: W) -> Result<zstd::stream::write::Encoder<'static, W>> {
    let mut e = zstd::stream::write::Encoder::new(inner, LEVEL)?;
    e.window_log(WINDOW_LOG)?;
    Ok(e)
}

pub fn decoder<R: Read>(inner: R) -> Result<zstd::stream::read::Decoder<'static, BufReader<R>>> {
    let mut d = zstd::stream::read::Decoder::new(inner)?;
    d.window_log_max(WINDOW_LOG_MAX)?;
    Ok(d)
}

/// A writer that keeps the first [`SAMPLE_LEN`] bytes written to it, then refuses more,
/// so producing a sample of a long stream (like a folder's archive) stops early.
#[derive(Default)]
pub struct SampleSink {
    pub buf: Vec<u8>,
}

impl SampleSink {
    pub fn is_full(&self) -> bool {
        self.buf.len() >= SAMPLE_LEN
    }
}

impl Write for SampleSink {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let room = SAMPLE_LEN - self.buf.len();
        if room == 0 {
            return Err(io::Error::other("sample is complete"));
        }
        let n = data.len().min(room);
        self.buf.extend_from_slice(&data[..n]);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Deterministic bytes that don't compress (xorshift).
    pub(crate) fn noise(len: usize) -> Vec<u8> {
        let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
        (0..len)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x as u8
            })
            .collect()
    }

    #[test]
    fn text_is_worth_compressing_noise_and_tiny_inputs_are_not() {
        let text = "The quick brown fox jumps over the lazy dog. ".repeat(500);
        assert!(worth_compressing(text.as_bytes()).unwrap());
        assert!(!worth_compressing(&noise(SAMPLE_LEN)).unwrap());
        assert!(!worth_compressing(&[0u8; MIN_SAMPLE - 1]).unwrap());
    }

    #[test]
    fn roundtrip_through_encoder_and_decoder() {
        let text = "radlock ".repeat(100_000);
        let mut e = encoder(Vec::new()).unwrap();
        e.write_all(text.as_bytes()).unwrap();
        let packed = e.finish().unwrap();
        assert!(packed.len() < text.len() / 10);
        let mut out = Vec::new();
        decoder(packed.as_slice()).unwrap().read_to_end(&mut out).unwrap();
        assert_eq!(out, text.as_bytes());
    }

    #[test]
    fn decoder_refuses_windows_larger_than_its_limit() {
        let data = noise(1 << 24);
        let mut e = zstd::stream::write::Encoder::new(Vec::new(), LEVEL).unwrap();
        e.window_log(WINDOW_LOG_MAX + 2).unwrap();
        e.include_contentsize(false).unwrap();
        e.write_all(&data).unwrap();
        let packed = e.finish().unwrap();
        let mut out = Vec::new();
        assert!(decoder(packed.as_slice()).unwrap().read_to_end(&mut out).is_err());
    }

    #[test]
    fn sample_sink_stops_at_the_limit() {
        let mut s = SampleSink::default();
        assert_eq!(s.write(&noise(SAMPLE_LEN - 10)).unwrap(), SAMPLE_LEN - 10);
        assert_eq!(s.write(&[1; 100]).unwrap(), 10);
        assert!(s.is_full());
        assert!(s.write(&[1]).is_err());
    }
}
