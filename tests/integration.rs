use radlock::header::HEADER_LEN;
use radlock::stream::TAG_LEN;
use radlock::{decrypt_path, encrypt_path, EncryptOptions, Error, KdfParams};
use std::fs;
use std::path::Path;

const PW: &[u8] = b"correct horse battery staple";
const CHUNK: u32 = 1024;

/// Cheap Argon2 settings and small chunks so tests are fast and multi-chunk.
fn opts() -> EncryptOptions {
    EncryptOptions {
        kdf: KdfParams {
            mem_kib: 64,
            iterations: 1,
            parallelism: 1,
        },
        chunk_size: CHUNK,
        force: false,
    }
}

fn data(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 31 % 251) as u8).collect()
}

fn roundtrip(len: usize) {
    let dir = tempfile::tempdir().unwrap();
    let plain = dir.path().join("a.bin");
    let original = data(len);
    fs::write(&plain, &original).unwrap();

    let enc = encrypt_path(&plain, None, PW, &opts()).unwrap();
    assert_eq!(enc, dir.path().join("a.bin.radlock"));
    let out = dir.path().join("out.bin");
    decrypt_path(&enc, Some(&out), PW, false).unwrap();
    assert_eq!(fs::read(&out).unwrap(), original, "len {len}");
}

#[test]
fn roundtrip_sizes() {
    let c = CHUNK as usize;
    for len in [0, 1, c - 1, c, c + 1, 3 * c, 3 * c + 7, 100_000] {
        roundtrip(len);
    }
}

/// Encrypts `len` bytes and returns (tempdir, path to .radlock).
fn encrypted(len: usize) -> (tempfile::TempDir, std::path::PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let plain = dir.path().join("a.bin");
    fs::write(&plain, data(len)).unwrap();
    let enc = encrypt_path(&plain, None, PW, &opts()).unwrap();
    (dir, enc)
}

fn decrypt_err(enc: &Path) -> Error {
    let out = enc.with_file_name("out.bin");
    let err = decrypt_path(enc, Some(&out), PW, false).unwrap_err();
    assert!(!out.exists(), "failed decrypt must not leave output behind");
    // No stray temp files either.
    for e in fs::read_dir(enc.parent().unwrap()).unwrap() {
        let name = e.unwrap().file_name();
        assert!(!name.to_string_lossy().starts_with(".radlock-"), "leftover {name:?}");
    }
    err
}

#[test]
fn wrong_password() {
    let (_d, enc) = encrypted(5000);
    let out = enc.with_file_name("out.bin");
    let err = decrypt_path(&enc, Some(&out), b"wrong", false).unwrap_err();
    assert!(matches!(err, Error::Authentication));
    assert!(!out.exists());
}

#[test]
fn tampered_body_each_chunk() {
    let (_d, enc) = encrypted(3 * CHUNK as usize + 10);
    let original = fs::read(&enc).unwrap();
    let ct = CHUNK as usize + TAG_LEN;
    // first byte of chunk 0, middle of chunk 1, tag of the last chunk
    for pos in [HEADER_LEN, HEADER_LEN + ct + 500, original.len() - 1] {
        let mut b = original.clone();
        b[pos] ^= 1;
        fs::write(&enc, &b).unwrap();
        assert!(matches!(decrypt_err(&enc), Error::Authentication), "pos {pos}");
    }
}

#[test]
fn tampered_header() {
    let (_d, enc) = encrypted(2000);
    let original = fs::read(&enc).unwrap();
    // reserved byte, salt, nonce prefix, chunk size, kind
    for pos in [7, 24, 45, 58, 20, 6] {
        let mut b = original.clone();
        b[pos] ^= 1;
        fs::write(&enc, &b).unwrap();
        decrypt_err(&enc);
    }
}

#[test]
fn rejects_absurd_kdf_params_before_kdf() {
    let (_d, enc) = encrypted(100);
    let mut b = fs::read(&enc).unwrap();
    b[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
    fs::write(&enc, &b).unwrap();
    assert!(matches!(decrypt_err(&enc), Error::InvalidHeader(_)));
}

#[test]
fn truncation_is_detected() {
    let c = CHUNK as usize;
    let ct = c + TAG_LEN;
    // Plaintext exactly 3 chunks: dropping the last whole chunk leaves a valid-looking
    // sequence of full chunks, which only the STREAM last-flag catches.
    let (_d, enc) = encrypted(3 * c);
    let original = fs::read(&enc).unwrap();
    for keep in [
        HEADER_LEN,             // no chunks at all
        HEADER_LEN + 5,         // partial first chunk
        HEADER_LEN + ct,        // exactly one whole chunk
        HEADER_LEN + 2 * ct,    // drop final chunk
        original.len() - 1,     // cut last byte
    ] {
        fs::write(&enc, &original[..keep]).unwrap();
        assert!(matches!(decrypt_err(&enc), Error::Authentication), "keep {keep}");
    }
    fs::write(&enc, &original[..HEADER_LEN - 1]).unwrap();
    assert!(matches!(decrypt_err(&enc), Error::Truncated));
}

#[test]
fn appended_data_is_detected() {
    let (_d, enc) = encrypted(2500);
    let mut b = fs::read(&enc).unwrap();
    b.extend_from_slice(b"extra");
    fs::write(&enc, &b).unwrap();
    assert!(matches!(decrypt_err(&enc), Error::Authentication));
}

#[test]
fn reordered_chunks_are_detected() {
    let ct = CHUNK as usize + TAG_LEN;
    let (_d, enc) = encrypted(3 * CHUNK as usize + 1);
    let mut b = fs::read(&enc).unwrap();
    let (c0, c1) = (HEADER_LEN, HEADER_LEN + ct);
    let first: Vec<u8> = b[c0..c0 + ct].to_vec();
    let second: Vec<u8> = b[c1..c1 + ct].to_vec();
    b[c0..c0 + ct].copy_from_slice(&second);
    b[c1..c1 + ct].copy_from_slice(&first);
    fs::write(&enc, &b).unwrap();
    assert!(matches!(decrypt_err(&enc), Error::Authentication));
}

#[test]
fn encrypting_twice_differs() {
    let dir = tempfile::tempdir().unwrap();
    let plain = dir.path().join("a.bin");
    fs::write(&plain, data(500)).unwrap();
    let a = encrypt_path(&plain, Some(&dir.path().join("1.radlock")), PW, &opts()).unwrap();
    let b = encrypt_path(&plain, Some(&dir.path().join("2.radlock")), PW, &opts()).unwrap();
    assert_ne!(fs::read(a).unwrap(), fs::read(b).unwrap());
}

#[test]
fn refuses_to_overwrite_without_force() {
    let (dir, enc) = encrypted(10);
    let plain = dir.path().join("a.bin");
    assert!(matches!(
        encrypt_path(&plain, None, PW, &opts()),
        Err(Error::OutputExists(_))
    ));
    let forced = EncryptOptions {
        force: true,
        ..opts()
    };
    encrypt_path(&plain, None, PW, &forced).unwrap();
    assert!(matches!(
        decrypt_path(&enc, Some(&plain), PW, false),
        Err(Error::OutputExists(_))
    ));
    decrypt_path(&enc, Some(&plain), PW, true).unwrap();
}

#[test]
fn folder_roundtrip() {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("docs");
    fs::create_dir_all(src.join("nested/deeper")).unwrap();
    fs::create_dir_all(src.join("empty")).unwrap();
    fs::write(src.join("top.txt"), b"hello").unwrap();
    fs::write(src.join("nested/mid.bin"), data(5000)).unwrap();
    fs::write(src.join("nested/deeper/zero.txt"), b"").unwrap();

    let enc = encrypt_path(&src, None, PW, &opts()).unwrap();
    assert_eq!(enc, dir.path().join("docs.radlock"));

    let out = dir.path().join("restored");
    decrypt_path(&enc, Some(&out), PW, false).unwrap();
    assert_eq!(fs::read(out.join("top.txt")).unwrap(), b"hello");
    assert_eq!(fs::read(out.join("nested/mid.bin")).unwrap(), data(5000));
    assert_eq!(fs::read(out.join("nested/deeper/zero.txt")).unwrap(), b"");
    assert!(out.join("empty").is_dir());
}

#[test]
fn folder_tamper_leaves_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("docs");
    fs::create_dir_all(&src).unwrap();
    fs::write(src.join("big.bin"), data(20_000)).unwrap();
    let enc = encrypt_path(&src, None, PW, &opts()).unwrap();

    let mut b = fs::read(&enc).unwrap();
    let last = b.len() - 1;
    b[last] ^= 1;
    fs::write(&enc, &b).unwrap();

    let out = dir.path().join("restored");
    let err = decrypt_path(&enc, Some(&out), PW, false).unwrap_err();
    assert!(matches!(err, Error::Authentication));
    assert!(!out.exists());
}

#[test]
fn refuses_output_inside_source_folder() {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("docs");
    fs::create_dir_all(&src).unwrap();
    let err = encrypt_path(&src, Some(&src.join("x.radlock")), PW, &opts()).unwrap_err();
    assert!(matches!(err, Error::Usage(_)));
}

/// Slow: 100 MB with production defaults. Run with `cargo test --release -- --ignored`.
#[test]
#[ignore]
fn large_file_default_params() {
    let dir = tempfile::tempdir().unwrap();
    let plain = dir.path().join("big.bin");
    let original = data(100 * 1024 * 1024 + 123);
    fs::write(&plain, &original).unwrap();
    let t = std::time::Instant::now();
    let enc = encrypt_path(&plain, None, PW, &EncryptOptions::default()).unwrap();
    let out = dir.path().join("big.out");
    decrypt_path(&enc, Some(&out), PW, false).unwrap();
    eprintln!("100 MB encrypt+decrypt: {:?}", t.elapsed());
    assert_eq!(fs::read(&out).unwrap(), original);
}

mod relock {
    use super::*;
    use radlock::{find_files_in_use, relock_folder};

    /// Encrypts a sample folder and decrypts it again, like a GUI unlock session.
    fn unlocked() -> (tempfile::TempDir, std::path::PathBuf, std::path::PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("vault");
        fs::create_dir_all(src.join("sub")).unwrap();
        fs::write(src.join("a.txt"), b"original").unwrap();
        fs::write(src.join("sub/b.bin"), data(4000)).unwrap();
        let enc = encrypt_path(&src, None, PW, &opts()).unwrap();
        fs::remove_dir_all(&src).unwrap();
        decrypt_path(&enc, None, PW, false).unwrap();
        (dir, src, enc)
    }

    #[test]
    fn saves_changes_and_removes_plaintext() {
        let (dir, folder, enc) = unlocked();
        fs::write(folder.join("a.txt"), b"edited").unwrap();
        fs::write(folder.join("new.txt"), b"added").unwrap();
        fs::remove_file(folder.join("sub/b.bin")).unwrap();

        relock_folder(&folder, &enc, PW, &opts()).unwrap();
        assert!(!folder.exists(), "decrypted folder should be gone");
        let leftovers: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .filter(|n| n != "vault.radlock")
            .collect();
        assert!(leftovers.is_empty(), "leftover files: {leftovers:?}");

        let out = dir.path().join("check");
        decrypt_path(&enc, Some(&out), PW, false).unwrap();
        assert_eq!(fs::read(out.join("a.txt")).unwrap(), b"edited");
        assert_eq!(fs::read(out.join("new.txt")).unwrap(), b"added");
        assert!(!out.join("sub/b.bin").exists());
    }

    #[test]
    fn readonly_files_are_still_cleaned_up() {
        let (_dir, folder, enc) = unlocked();
        let f = folder.join("a.txt");
        let mut perms = fs::metadata(&f).unwrap().permissions();
        perms.set_readonly(true);
        fs::set_permissions(&f, perms).unwrap();
        relock_folder(&folder, &enc, PW, &opts()).unwrap();
        assert!(!folder.exists());
    }

    #[cfg(windows)]
    #[test]
    fn open_file_blocks_relock_and_changes_nothing() {
        let (dir, folder, enc) = unlocked();
        let before = fs::read(&enc).unwrap();
        let held = fs::File::open(folder.join("sub/b.bin")).unwrap();

        assert_eq!(
            find_files_in_use(&folder).unwrap(),
            vec![folder.join("sub").join("b.bin")]
        );
        let err = relock_folder(&folder, &enc, PW, &opts()).unwrap_err();
        assert!(matches!(&err, Error::FilesInUse(v) if v.len() == 1), "{err:?}");
        assert!(folder.join("a.txt").exists(), "folder must be untouched");
        assert_eq!(fs::read(&enc).unwrap(), before, ".radlock must be unchanged");
        let names: Vec<_> = fs::read_dir(dir.path()).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert_eq!(names.len(), 2, "no staging/temp leftovers: {names:?}");

        drop(held);
        relock_folder(&folder, &enc, PW, &opts()).unwrap();
        assert!(!folder.exists());
    }
}

mod delete_original {
    use super::*;
    use radlock::encrypt_and_delete;

    #[test]
    fn file_is_deleted_after_verified_encrypt() {
        let dir = tempfile::tempdir().unwrap();
        let plain = dir.path().join("a.bin");
        fs::write(&plain, data(3000)).unwrap();
        let enc = encrypt_and_delete(&plain, None, PW, &opts()).unwrap();
        assert!(!plain.exists());
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1, "no leftovers");
        decrypt_path(&enc, None, PW, false).unwrap();
        assert_eq!(fs::read(&plain).unwrap(), data(3000));
    }

    #[test]
    fn readonly_file_is_deleted() {
        let dir = tempfile::tempdir().unwrap();
        let plain = dir.path().join("ro.txt");
        fs::write(&plain, b"x").unwrap();
        let mut p = fs::metadata(&plain).unwrap().permissions();
        p.set_readonly(true);
        fs::set_permissions(&plain, p).unwrap();
        encrypt_and_delete(&plain, None, PW, &opts()).unwrap();
        assert!(!plain.exists());
    }

    #[test]
    fn folder_is_deleted_after_verified_encrypt() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("docs");
        fs::create_dir_all(src.join("n")).unwrap();
        fs::write(src.join("n/f.txt"), b"hello").unwrap();
        let enc = encrypt_and_delete(&src, None, PW, &opts()).unwrap();
        assert!(!src.exists());
        decrypt_path(&enc, None, PW, false).unwrap();
        assert_eq!(fs::read(src.join("n/f.txt")).unwrap(), b"hello");
    }

    #[test]
    fn existing_output_keeps_original() {
        let dir = tempfile::tempdir().unwrap();
        let plain = dir.path().join("a.txt");
        fs::write(&plain, b"keep me").unwrap();
        fs::write(dir.path().join("a.txt.radlock"), b"old").unwrap();
        let err = encrypt_and_delete(&plain, None, PW, &opts()).unwrap_err();
        assert!(matches!(err, Error::OutputExists(_)));
        assert_eq!(fs::read(&plain).unwrap(), b"keep me");
        assert_eq!(fs::read(dir.path().join("a.txt.radlock")).unwrap(), b"old");
    }

    #[cfg(windows)]
    #[test]
    fn open_file_is_not_deleted() {
        let dir = tempfile::tempdir().unwrap();
        let plain = dir.path().join("a.txt");
        fs::write(&plain, b"busy").unwrap();
        let held = fs::File::open(&plain).unwrap();
        let err = encrypt_and_delete(&plain, None, PW, &opts()).unwrap_err();
        assert!(matches!(err, Error::FilesInUse(_)));
        assert!(plain.exists());
        assert!(!dir.path().join("a.txt.radlock").exists());
        drop(held);
    }
}
