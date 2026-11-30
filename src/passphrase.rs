//! Random passphrases from the EFF large wordlist (7,776 words, CC BY 3.0 US,
//! <https://www.eff.org/dice>).
//!
//! Each word adds log2(7776) ≈ 12.9 bits, so the default of six words is about 77 bits:
//! far beyond guessing, even before Argon2 slows each guess down.

use crate::error::{Error, Result};
use std::sync::OnceLock;
use zeroize::Zeroizing;

const WORDLIST: &str = include_str!("../assets/eff_large_wordlist.txt");
const WORD_COUNT: usize = 7776;

pub const DEFAULT_WORDS: usize = 6;
pub const MIN_WORDS: usize = 4;
pub const MAX_WORDS: usize = 20;
pub const SEPARATOR: char = '-';

fn words() -> &'static [&'static str] {
    static WORDS: OnceLock<Vec<&'static str>> = OnceLock::new();
    WORDS.get_or_init(|| {
        let w: Vec<&str> = WORDLIST.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
        assert_eq!(w.len(), WORD_COUNT, "embedded wordlist is incomplete");
        w
    })
}

/// A uniformly random index below `WORD_COUNT`. Draws 16-bit values from the OS and
/// rejects the top sliver that would bias the result.
fn random_index() -> Result<usize> {
    const LIMIT: u32 = (1 << 16) - (1 << 16) % WORD_COUNT as u32;
    loop {
        let mut b = [0u8; 2];
        getrandom::getrandom(&mut b).map_err(|e| Error::Io(std::io::Error::other(e.to_string())))?;
        let v = u16::from_le_bytes(b) as u32;
        if v < LIMIT {
            return Ok(v as usize % WORD_COUNT);
        }
    }
}

fn pick(count: usize) -> Result<Vec<&'static str>> {
    if !(MIN_WORDS..=MAX_WORDS).contains(&count) {
        return Err(Error::Usage(format!(
            "a passphrase needs {MIN_WORDS} to {MAX_WORDS} words"
        )));
    }
    let list = words();
    (0..count).map(|_| Ok(list[random_index()?])).collect()
}

/// `count` random words joined with `-`, e.g. `cradle-unopened-gem-tidal-bonus-shrimp`.
pub fn generate(count: usize) -> Result<Zeroizing<String>> {
    let mut out = Zeroizing::new(String::with_capacity(count * 10));
    for (i, w) in pick(count)?.into_iter().enumerate() {
        if i > 0 {
            out.push(SEPARATOR);
        }
        out.push_str(w);
    }
    Ok(out)
}

/// Approximate strength of a generated passphrase, in bits.
pub fn entropy_bits(count: usize) -> f64 {
    count as f64 * (WORD_COUNT as f64).log2()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn wordlist_is_complete_and_unique() {
        let w = words();
        assert_eq!(w.len(), WORD_COUNT);
        assert_eq!(w.iter().collect::<HashSet<_>>().len(), WORD_COUNT);
        assert_eq!((w[0], w[WORD_COUNT - 1]), ("abacus", "zoom"));
    }

    #[test]
    fn picks_the_requested_number_of_listed_words() {
        let list: HashSet<&str> = words().iter().copied().collect();
        for n in [MIN_WORDS, DEFAULT_WORDS, MAX_WORDS] {
            let picked = pick(n).unwrap();
            assert_eq!(picked.len(), n);
            assert!(picked.iter().all(|w| list.contains(w)));
        }
    }

    #[test]
    fn passphrase_is_lowercase_words_and_separators() {
        let p = generate(DEFAULT_WORDS).unwrap();
        assert!(p.chars().all(|c| c.is_ascii_lowercase() || c == SEPARATOR));
        // Shortest words are 3 letters: 6 words + 5 separators >= 23 characters.
        assert!(p.len() >= 23, "{}", p.len());
    }

    #[test]
    fn rejects_too_few_or_too_many_words() {
        assert!(generate(MIN_WORDS - 1).is_err());
        assert!(generate(MAX_WORDS + 1).is_err());
    }

    #[test]
    fn passphrases_differ() {
        let a = generate(DEFAULT_WORDS).unwrap();
        let b = generate(DEFAULT_WORDS).unwrap();
        assert_ne!(*a, *b);
    }

    #[test]
    fn index_is_roughly_uniform() {
        // 6 buckets of 1296; with 60,000 draws each bucket expects 10,000.
        let mut buckets = [0u32; 6];
        for _ in 0..60_000 {
            buckets[random_index().unwrap() / 1296] += 1;
        }
        for b in buckets {
            assert!((9_000..11_000).contains(&b), "{buckets:?}");
        }
    }

    #[test]
    fn six_words_is_about_77_bits() {
        assert!((77.0..78.0).contains(&entropy_bits(DEFAULT_WORDS)));
    }
}
