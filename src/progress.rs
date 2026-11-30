//! How far a long operation has got, for a progress bar.
//!
//! A [`Progress`] is shared between the thread doing the work and the one showing it
//! (clones share the same counters). Each stage of an operation (encrypting, checking
//! the result, deleting the original) starts again from zero, so a bar never runs
//! backwards within a stage.

use std::io::{self, Read, Write};
use std::sync::atomic::{AtomicU64, AtomicU8, Ordering};
use std::sync::Arc;

/// What an operation is doing right now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    /// Deriving keys or other work with no measurable progress.
    Preparing,
    Encrypting,
    Decrypting,
    /// Reading back an encrypted file to make sure it opens (also "Test file").
    Checking,
    /// Overwriting and deleting originals.
    Deleting,
}

impl Stage {
    fn from_u8(v: u8) -> Self {
        match v {
            1 => Stage::Encrypting,
            2 => Stage::Decrypting,
            3 => Stage::Checking,
            4 => Stage::Deleting,
            _ => Stage::Preparing,
        }
    }
}

#[derive(Debug, Default)]
struct Inner {
    stage: AtomicU8,
    done: AtomicU64,
    total: AtomicU64,
}

#[derive(Debug, Clone, Default)]
pub struct Progress(Arc<Inner>);

impl Progress {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn stage(&self) -> Stage {
        Stage::from_u8(self.0.stage.load(Ordering::Relaxed))
    }

    /// How much of the current stage is done (0.0 to 1.0), or None when it can't be
    /// measured.
    pub fn fraction(&self) -> Option<f32> {
        let total = self.0.total.load(Ordering::Relaxed);
        if total == 0 {
            return None;
        }
        let done = self.0.done.load(Ordering::Relaxed);
        Some((done as f64 / total as f64).min(1.0) as f32)
    }

    /// Starts a stage of `total` bytes (0: not measurable).
    pub(crate) fn begin(&self, stage: Stage, total: u64) {
        self.0.done.store(0, Ordering::Relaxed);
        self.0.total.store(total, Ordering::Relaxed);
        self.0.stage.store(stage as u8, Ordering::Relaxed);
    }

    pub(crate) fn advance(&self, bytes: u64) {
        self.0.done.fetch_add(bytes, Ordering::Relaxed);
    }
}

/// Counts the bytes that pass through a reader or writer into a [`Progress`].
pub(crate) struct Counted<T> {
    pub(crate) inner: T,
    progress: Progress,
}

impl<T> Counted<T> {
    pub(crate) fn new(inner: T, progress: Progress) -> Self {
        Self { inner, progress }
    }
}

impl<R: Read> Read for Counted<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.progress.advance(n as u64);
        Ok(n)
    }
}

impl<W: Write> Write for Counted<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.progress.advance(n as u64);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stages_start_from_zero() {
        let p = Progress::new();
        assert_eq!(p.stage(), Stage::Preparing);
        assert_eq!(p.fraction(), None);

        p.begin(Stage::Encrypting, 200);
        let mut w = Counted::new(Vec::new(), p.clone());
        w.write_all(&[0; 50]).unwrap();
        assert_eq!((p.stage(), p.fraction()), (Stage::Encrypting, Some(0.25)));
        w.write_all(&[0; 500]).unwrap();
        assert_eq!(p.fraction(), Some(1.0), "never past the end");

        p.begin(Stage::Checking, 10);
        let mut r = Counted::new(&[0u8; 4][..], p.clone());
        io::copy(&mut r, &mut io::sink()).unwrap();
        assert_eq!((p.stage(), p.fraction()), (Stage::Checking, Some(0.4)));

        p.begin(Stage::Deleting, 0);
        assert_eq!(p.fraction(), None);
    }
}
