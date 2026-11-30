use radlock::header::header_len;
use radlock::stream::TAG_LEN;
use radlock::{
    decrypt_path, encrypt_path, Compression, Credentials, EncryptOptions, Error, KdfParams,
};
use std::fs;
use std::path::Path;

const PASSWORD: &[u8] = b"correct horse battery staple";
/// A v2 header with its single key slot.
const HEADER_LEN: usize = header_len(1);

fn pw() -> Credentials {
    Credentials::password(PASSWORD)
}
const CHUNK: u32 = 1024;

/// Cheap Argon2 settings and small chunks so tests are fast and multi-chunk. No
/// compression, so the body is the plaintext's size and byte offsets are predictable;
/// the `compression` module covers compressed files.
fn opts() -> EncryptOptions {
    EncryptOptions {
        kdf: KdfParams {
            mem_kib: 64,
            iterations: 1,
            parallelism: 1,
        },
        chunk_size: CHUNK,
        force: false,
        recovery: false,
        compression: Compression::Never,
        progress: Default::default(),
    }
}

/// `opts()` with recovery data.
fn ropts() -> EncryptOptions {
    EncryptOptions {
        recovery: true,
        ..opts()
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

    let enc = encrypt_path(&plain, None, &pw(), &opts()).unwrap();
    assert_eq!(enc, dir.path().join("a.bin.radlock"));
    let out = dir.path().join("out.bin");
    decrypt_path(&enc, Some(&out), &pw(), false).unwrap();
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
    let enc = encrypt_path(&plain, None, &pw(), &opts()).unwrap();
    (dir, enc)
}

fn decrypt_err(enc: &Path) -> Error {
    let out = enc.with_file_name("out.bin");
    let err = decrypt_path(enc, Some(&out), &pw(), false).unwrap_err();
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
    let err = decrypt_path(&enc, Some(&out), &Credentials::password(b"wrong"), false).unwrap_err();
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
    // Fixed part: kind, reserved, chunk size, nonce prefix (start and end).
    // Slot: count, type, reserved, KDF params, salt, wrap nonce, wrapped key, tag.
    for pos in [6, 7, 8, 12, 30, 31, 32, 33, 40, 48, 70, 100, HEADER_LEN - 1] {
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
    let mem = header_len(0) + 4; // first slot's Argon2 memory cost
    b[mem..mem + 4].copy_from_slice(&u32::MAX.to_le_bytes());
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
    let a = encrypt_path(&plain, Some(&dir.path().join("1.radlock")), &pw(), &opts()).unwrap();
    let b = encrypt_path(&plain, Some(&dir.path().join("2.radlock")), &pw(), &opts()).unwrap();
    assert_ne!(fs::read(a).unwrap(), fs::read(b).unwrap());
}

#[test]
fn refuses_to_overwrite_without_force() {
    let (dir, enc) = encrypted(10);
    let plain = dir.path().join("a.bin");
    assert!(matches!(
        encrypt_path(&plain, None, &pw(), &opts()),
        Err(Error::OutputExists(_))
    ));
    let forced = EncryptOptions {
        force: true,
        ..opts()
    };
    encrypt_path(&plain, None, &pw(), &forced).unwrap();
    assert!(matches!(
        decrypt_path(&enc, Some(&plain), &pw(), false),
        Err(Error::OutputExists(_))
    ));
    decrypt_path(&enc, Some(&plain), &pw(), true).unwrap();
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

    let enc = encrypt_path(&src, None, &pw(), &opts()).unwrap();
    assert_eq!(enc, dir.path().join("docs.radlock"));

    let out = dir.path().join("restored");
    decrypt_path(&enc, Some(&out), &pw(), false).unwrap();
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
    let enc = encrypt_path(&src, None, &pw(), &opts()).unwrap();

    let mut b = fs::read(&enc).unwrap();
    let last = b.len() - 1;
    b[last] ^= 1;
    fs::write(&enc, &b).unwrap();

    let out = dir.path().join("restored");
    let err = decrypt_path(&enc, Some(&out), &pw(), false).unwrap_err();
    assert!(matches!(err, Error::Authentication));
    assert!(!out.exists());
}

#[test]
fn refuses_output_inside_source_folder() {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("docs");
    fs::create_dir_all(&src).unwrap();
    let err = encrypt_path(&src, Some(&src.join("x.radlock")), &pw(), &opts()).unwrap_err();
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
    let enc = encrypt_path(&plain, None, &pw(), &EncryptOptions::default()).unwrap();
    let out = dir.path().join("big.out");
    decrypt_path(&enc, Some(&out), &pw(), false).unwrap();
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
        let enc = encrypt_path(&src, None, &pw(), &opts()).unwrap();
        fs::remove_dir_all(&src).unwrap();
        decrypt_path(&enc, None, &pw(), false).unwrap();
        (dir, src, enc)
    }

    #[test]
    fn saves_changes_and_removes_plaintext() {
        let (dir, folder, enc) = unlocked();
        fs::write(folder.join("a.txt"), b"edited").unwrap();
        fs::write(folder.join("new.txt"), b"added").unwrap();
        fs::remove_file(folder.join("sub/b.bin")).unwrap();

        relock_folder(&folder, &enc, &pw(), &opts()).unwrap();
        assert!(!folder.exists(), "decrypted folder should be gone");
        let leftovers: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .filter(|n| n != "vault.radlock")
            .collect();
        assert!(leftovers.is_empty(), "leftover files: {leftovers:?}");

        let out = dir.path().join("check");
        decrypt_path(&enc, Some(&out), &pw(), false).unwrap();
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
        relock_folder(&folder, &enc, &pw(), &opts()).unwrap();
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
        let err = relock_folder(&folder, &enc, &pw(), &opts()).unwrap_err();
        assert!(matches!(&err, Error::FilesInUse(v) if v.len() == 1), "{err:?}");
        assert!(folder.join("a.txt").exists(), "folder must be untouched");
        assert_eq!(fs::read(&enc).unwrap(), before, ".radlock must be unchanged");
        let names: Vec<_> = fs::read_dir(dir.path()).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert_eq!(names.len(), 2, "no staging/temp leftovers: {names:?}");

        drop(held);
        relock_folder(&folder, &enc, &pw(), &opts()).unwrap();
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
        let enc = encrypt_and_delete(&plain, None, &pw(), &opts()).unwrap();
        assert!(!plain.exists());
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1, "no leftovers");
        decrypt_path(&enc, None, &pw(), false).unwrap();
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
        encrypt_and_delete(&plain, None, &pw(), &opts()).unwrap();
        assert!(!plain.exists());
    }

    #[test]
    fn folder_is_deleted_after_verified_encrypt() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("docs");
        fs::create_dir_all(src.join("n")).unwrap();
        fs::write(src.join("n/f.txt"), b"hello").unwrap();
        let enc = encrypt_and_delete(&src, None, &pw(), &opts()).unwrap();
        assert!(!src.exists());
        decrypt_path(&enc, None, &pw(), false).unwrap();
        assert_eq!(fs::read(src.join("n/f.txt")).unwrap(), b"hello");
    }

    #[test]
    fn existing_output_keeps_original() {
        let dir = tempfile::tempdir().unwrap();
        let plain = dir.path().join("a.txt");
        fs::write(&plain, b"keep me").unwrap();
        fs::write(dir.path().join("a.txt.radlock"), b"old").unwrap();
        let err = encrypt_and_delete(&plain, None, &pw(), &opts()).unwrap_err();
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
        let err = encrypt_and_delete(&plain, None, &pw(), &opts()).unwrap_err();
        assert!(matches!(err, Error::FilesInUse(_)));
        assert!(plain.exists());
        assert!(!dir.path().join("a.txt.radlock").exists());
        drop(held);
    }
}

mod keyfile {
    use super::*;

    fn kf(dir: &Path, name: &str, content: &[u8]) -> std::path::PathBuf {
        let p = dir.join(name);
        fs::write(&p, content).unwrap();
        p
    }

    fn with_kf(path: &Path) -> Credentials {
        Credentials::with_keyfile(PASSWORD, path).unwrap()
    }

    #[test]
    fn file_and_folder_roundtrip_with_keyfile() {
        let dir = tempfile::tempdir().unwrap();
        let key = kf(dir.path(), "photo.jpg", &data(70_000));
        let plain = dir.path().join("a.bin");
        fs::write(&plain, data(5000)).unwrap();
        let enc = encrypt_path(&plain, None, &with_kf(&key), &opts()).unwrap();
        assert!(radlock::needs_keyfile(&enc).unwrap());
        let out = dir.path().join("out.bin");
        decrypt_path(&enc, Some(&out), &with_kf(&key), false).unwrap();
        assert_eq!(fs::read(&out).unwrap(), data(5000));

        let src = dir.path().join("docs");
        fs::create_dir_all(src.join("n")).unwrap();
        fs::write(src.join("n/f.txt"), b"hello").unwrap();
        let enc = encrypt_path(&src, None, &with_kf(&key), &opts()).unwrap();
        let out = dir.path().join("docs-out");
        decrypt_path(&enc, Some(&out), &with_kf(&key), false).unwrap();
        assert_eq!(fs::read(out.join("n/f.txt")).unwrap(), b"hello");
    }

    #[test]
    fn keyfile_errors() {
        let dir = tempfile::tempdir().unwrap();
        let key = kf(dir.path(), "key", b"the right key");
        let other = kf(dir.path(), "other", b"the wrong key");
        let plain = dir.path().join("a.bin");
        fs::write(&plain, data(100)).unwrap();
        let enc = encrypt_path(&plain, None, &with_kf(&key), &opts()).unwrap();
        let out = dir.path().join("out");

        let err = |c: &Credentials| decrypt_path(&enc, Some(&out), c, false).unwrap_err();
        assert!(matches!(err(&pw()), Error::KeyfileRequired));
        assert!(matches!(err(&with_kf(&other)), Error::Authentication));
        let wrong_pw = Credentials::with_keyfile(b"nope", &key).unwrap();
        assert!(matches!(err(&wrong_pw), Error::Authentication));
        assert!(!out.exists());

        // A keyfile on a file that doesn't use one is reported, not silently ignored.
        let plain_enc =
            encrypt_path(&plain, Some(&dir.path().join("p.radlock")), &pw(), &opts()).unwrap();
        assert!(!radlock::needs_keyfile(&plain_enc).unwrap());
        assert!(matches!(
            decrypt_path(&plain_enc, Some(&out), &with_kf(&key), false),
            Err(Error::KeyfileNotUsed)
        ));

        // An empty keyfile is refused up front.
        let empty = kf(dir.path(), "empty", b"");
        assert!(Credentials::with_keyfile(PASSWORD, &empty).is_err());
    }

    #[test]
    fn edited_keyfile_no_longer_opens() {
        let dir = tempfile::tempdir().unwrap();
        let key = kf(dir.path(), "key", b"original contents");
        let plain = dir.path().join("a.bin");
        fs::write(&plain, data(10)).unwrap();
        let enc = encrypt_path(&plain, None, &with_kf(&key), &opts()).unwrap();
        fs::write(&key, b"original contents!").unwrap();
        assert!(matches!(
            decrypt_path(&enc, Some(&dir.path().join("o")), &with_kf(&key), false),
            Err(Error::Authentication)
        ));
    }
}

mod change_password {
    use super::*;
    use radlock::change_credentials;

    fn new_pw() -> Credentials {
        Credentials::password(b"a brand new password")
    }

    fn body(path: &Path) -> Vec<u8> {
        fs::read(path).unwrap()[HEADER_LEN..].to_vec()
    }

    #[test]
    fn new_password_works_old_does_not_and_body_is_untouched() {
        let (dir, enc) = encrypted(3 * CHUNK as usize + 5);
        let before = body(&enc);
        change_credentials(&enc, &pw(), &new_pw()).unwrap();
        assert_eq!(body(&enc), before, "only the header may change");
        assert!(!dir.path().join("a.bin.radlock-rekey").exists(), "backup removed");

        let out = dir.path().join("out.bin");
        assert!(matches!(
            decrypt_path(&enc, Some(&out), &pw(), false),
            Err(Error::Authentication)
        ));
        decrypt_path(&enc, Some(&out), &new_pw(), false).unwrap();
        assert_eq!(fs::read(&out).unwrap(), data(3 * CHUNK as usize + 5));
    }

    #[test]
    fn wrong_current_password_changes_nothing() {
        let (_d, enc) = encrypted(100);
        let before = fs::read(&enc).unwrap();
        let err = change_credentials(&enc, &Credentials::password(b"x"), &new_pw()).unwrap_err();
        assert!(matches!(err, Error::Authentication));
        assert_eq!(fs::read(&enc).unwrap(), before);
    }

    #[test]
    fn add_and_remove_a_keyfile() {
        let (dir, enc) = encrypted(2000);
        let key = dir.path().join("key");
        fs::write(&key, b"usb stick secret").unwrap();
        let with_kf = Credentials::with_keyfile(b"pw2", &key).unwrap();

        change_credentials(&enc, &pw(), &with_kf).unwrap();
        assert!(radlock::needs_keyfile(&enc).unwrap());
        decrypt_path(&enc, Some(&dir.path().join("o1")), &with_kf, false).unwrap();

        change_credentials(&enc, &with_kf, &pw()).unwrap();
        assert!(!radlock::needs_keyfile(&enc).unwrap());
        decrypt_path(&enc, Some(&dir.path().join("o2")), &pw(), false).unwrap();
    }

    #[test]
    fn interrupted_change_is_rolled_back_on_next_open() {
        let (dir, enc) = encrypted(1500);
        let original = fs::read(&enc).unwrap();
        // Simulate a crash mid-write: backup saved, header half-overwritten.
        let backup = dir.path().join("a.bin.radlock-rekey");
        fs::write(&backup, &original[..HEADER_LEN]).unwrap();
        let mut torn = original.clone();
        for b in &mut torn[HEADER_LEN - 40..HEADER_LEN] {
            *b = 0;
        }
        fs::write(&enc, &torn).unwrap();

        decrypt_path(&enc, Some(&dir.path().join("out")), &pw(), false).unwrap();
        assert!(!backup.exists());
        assert_eq!(fs::read(&enc).unwrap(), original);
    }

    #[test]
    fn unrelated_backup_is_left_alone() {
        let (dir, enc) = encrypted(100);
        let (_d2, other) = encrypted(100);
        let backup = dir.path().join("a.bin.radlock-rekey");
        let foreign = fs::read(&other).unwrap()[..HEADER_LEN].to_vec();
        fs::write(&backup, &foreign).unwrap();
        let before = fs::read(&enc).unwrap();
        decrypt_path(&enc, Some(&dir.path().join("out")), &pw(), false).unwrap();
        assert_eq!(fs::read(&enc).unwrap(), before, "must not take another file's header");
        assert!(backup.exists());
    }

    #[test]
    fn v1_files_are_refused_with_a_clear_error() {
        let dir = tempfile::tempdir().unwrap();
        let v1 = dir.path().join("v1.radlock");
        fs::copy("tests/fixtures/v1-file.radlock", &v1).unwrap();
        assert!(matches!(
            change_credentials(&v1, &pw(), &new_pw()),
            Err(Error::Usage(_))
        ));
    }

    /// Slow: 1 GB file with production KDF settings; the change should take about as
    /// long as two key derivations. Run with `cargo test --release -- --ignored`.
    #[test]
    #[ignore]
    fn large_file_changes_password_quickly() {
        let dir = tempfile::tempdir().unwrap();
        let plain = dir.path().join("big.bin");
        {
            let f = fs::File::create(&plain).unwrap();
            f.set_len(1024 * 1024 * 1024).unwrap();
        }
        let enc = encrypt_path(&plain, None, &pw(), &EncryptOptions::default()).unwrap();
        let t = std::time::Instant::now();
        change_credentials(&enc, &pw(), &new_pw()).unwrap();
        let took = t.elapsed();
        eprintln!("1 GB password change: {took:?}");
        assert!(took < std::time::Duration::from_secs(10), "took {took:?}");
        radlock::verify_path(&enc, &new_pw()).unwrap();
    }
}

mod v1_compat {
    use super::*;

    /// Written by Radlock 0.2 (format v1) before format v2 existed.
    #[test]
    fn decrypts_v1_file_and_folder() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("hello.txt");
        decrypt_path(Path::new("tests/fixtures/v1-file.radlock"), Some(&out), &pw(), false)
            .unwrap();
        let expected: Vec<u8> = (0..3000u32).map(|i| (i * 31 % 251) as u8).collect();
        assert_eq!(fs::read(&out).unwrap(), expected);

        let folder = dir.path().join("folder");
        decrypt_path(Path::new("tests/fixtures/v1-folder.radlock"), Some(&folder), &pw(), false)
            .unwrap();
        assert_eq!(fs::read(folder.join("a.txt")).unwrap(), b"alpha");
        assert_eq!(fs::read(folder.join("sub/b.txt")).unwrap(), b"beta");
    }

    #[test]
    fn v1_rejects_wrong_password_and_keyfiles() {
        let dir = tempfile::tempdir().unwrap();
        let fixture = Path::new("tests/fixtures/v1-file.radlock");
        assert!(!radlock::needs_keyfile(fixture).unwrap());
        let out = dir.path().join("o");
        assert!(matches!(
            decrypt_path(fixture, Some(&out), &Credentials::password(b"nope"), false),
            Err(Error::Authentication)
        ));
        let key = dir.path().join("k");
        fs::write(&key, b"k").unwrap();
        let with_key = Credentials::with_keyfile(PASSWORD, &key).unwrap();
        assert!(matches!(
            decrypt_path(fixture, Some(&out), &with_key, false),
            Err(Error::KeyfileNotUsed)
        ));
    }
}

mod existing_folder {
    use super::*;
    use radlock::{free_path, inspect, PayloadKind};

    #[test]
    fn inspect_reads_kind_and_keyfile_need() {
        let (dir, file_enc) = encrypted(10);
        let info = inspect(&file_enc).unwrap();
        assert_eq!((info.kind, info.needs_keyfile), (PayloadKind::File, false));

        let src = dir.path().join("docs");
        fs::create_dir_all(&src).unwrap();
        let key = dir.path().join("k");
        fs::write(&key, b"k").unwrap();
        let creds = Credentials::with_keyfile(PASSWORD, &key).unwrap();
        let enc = encrypt_path(&src, None, &creds, &opts()).unwrap();
        let info = inspect(&enc).unwrap();
        assert_eq!((info.kind, info.needs_keyfile), (PayloadKind::Folder, true));
    }

    #[test]
    fn free_path_numbers_clashes() {
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join("Test Folder");
        assert_eq!(free_path(&folder), folder);
        fs::create_dir(&folder).unwrap();
        fs::create_dir(dir.path().join("Test Folder (2)")).unwrap();
        assert_eq!(free_path(&folder), dir.path().join("Test Folder (3)"));
        let file = dir.path().join("notes.txt");
        fs::write(&file, b"x").unwrap();
        assert_eq!(free_path(&file), dir.path().join("notes (2).txt"));
    }

    #[test]
    fn existing_folder_is_never_replaced_but_free_name_works() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("Test Folder");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("a.txt"), b"alpha").unwrap();
        let enc = encrypt_path(&src, None, &pw(), &opts()).unwrap();
        assert!(matches!(
            decrypt_path(&enc, None, &pw(), true),
            Err(Error::OutputExists(_))
        ));
        let out = free_path(&src);
        decrypt_path(&enc, Some(&out), &pw(), false).unwrap();
        assert_eq!(fs::read(out.join("a.txt")).unwrap(), b"alpha");
        assert_eq!(fs::read(src.join("a.txt")).unwrap(), b"alpha", "original untouched");
    }
}

mod hostile_archives {
    use super::*;
    use radlock::header::{Header, PayloadKind};
    use radlock::keys;
    use radlock::stream::EncryptWriter;
    use std::io::Write;

    /// One raw tar entry with an arbitrary name (no validation, unlike tar::Builder).
    fn entry(name: &[u8], kind: u8, link: &[u8], data: &[u8]) -> Vec<u8> {
        let mut h = tar::Header::new_old();
        {
            let old = h.as_old_mut();
            old.name[..name.len()].copy_from_slice(name);
            old.linkname[..link.len()].copy_from_slice(link);
            old.linkflag = [kind];
        }
        h.set_mode(0o644);
        h.set_size(data.len() as u64);
        h.set_mtime(0);
        h.set_cksum();
        let mut out = h.as_bytes().to_vec();
        out.extend_from_slice(data);
        out.resize(out.len().div_ceil(512) * 512, 0);
        out
    }

    fn tar_of(entries: &[Vec<u8>]) -> Vec<u8> {
        let mut t: Vec<u8> = entries.concat();
        t.extend_from_slice(&[0u8; 1024]);
        t
    }

    /// A genuine, correctly encrypted v2 folder file whose archive is `tar_bytes`.
    fn radlock_with_tar(dir: &Path, tar_bytes: &[u8]) -> std::path::PathBuf {
        let mut h = Header::new(PayloadKind::Folder, CHUNK).unwrap();
        let fixed = h.fixed_bytes();
        let dek = keys::new_data_key().unwrap();
        h.slots.push(keys::new_slot(&pw(), opts().kdf, &fixed, &dek).unwrap());
        let mut w = EncryptWriter::new(Vec::new(), &dek, &h.nonce_prefix, &fixed, CHUNK);
        w.write_all(tar_bytes).unwrap();
        let mut file = h.to_bytes();
        file.extend(w.finish().unwrap());
        let path = dir.join("evil.radlock");
        fs::write(&path, file).unwrap();
        path
    }

    fn assert_refused(name: &[u8], kind: u8, link: &[u8]) {
        let dir = tempfile::tempdir().unwrap();
        let ok = entry(b"fine.txt", b'0', b"", b"harmless");
        let bad = entry(name, kind, link, b"payload");
        let enc = radlock_with_tar(dir.path(), &tar_of(&[ok, bad]));
        let out = dir.path().join("out");
        let label = String::from_utf8_lossy(name);
        match decrypt_path(&enc, Some(&out), &pw(), false) {
            Err(Error::UnsafeArchive(why)) => eprintln!("refused {label:?}: {why}"),
            other => panic!("{label:?} (type {}) was not refused: {other:?}", kind as char),
        }
        assert!(!out.exists(), "{label:?}: nothing may be extracted");
        let leftovers: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .filter(|n| n != "evil.radlock")
            .collect();
        assert!(leftovers.is_empty(), "{label:?}: leftovers {leftovers:?}");
        // Nothing escaped next to the temp folder either.
        assert!(!dir.path().join("escape.txt").exists());
    }

    #[test]
    fn a_well_formed_crafted_archive_still_decrypts() {
        let dir = tempfile::tempdir().unwrap();
        let tar = tar_of(&[
            entry(b"./", b'5', b"", b""),
            entry(b"./docs/", b'5', b"", b""),
            entry(b"./docs/a.txt", b'0', b"", b"alpha"),
        ]);
        let enc = radlock_with_tar(dir.path(), &tar);
        let out = dir.path().join("out");
        decrypt_path(&enc, Some(&out), &pw(), false).unwrap();
        assert_eq!(fs::read(out.join("docs/a.txt")).unwrap(), b"alpha");
    }

    #[test]
    fn links_and_special_entries_are_refused() {
        assert_refused(b"link-out", b'2', b"C:\\Windows");
        assert_refused(b"link-up", b'2', b"../../secret");
        assert_refused(b"hard", b'1', b"fine.txt");
        assert_refused(b"device", b'3', b"");
        assert_refused(b"pipe", b'6', b"");
    }

    #[test]
    fn traversal_and_absolute_paths_are_refused() {
        assert_refused(b"../escape.txt", b'0', b"");
        assert_refused(b"sub/../../escape.txt", b'0', b"");
        assert_refused(b"/escape.txt", b'0', b"");
        #[cfg(windows)]
        assert_refused(b"C:/escape.txt", b'0', b"");
    }

    #[cfg(windows)]
    #[test]
    fn windows_special_names_are_refused() {
        for name in [
            &b"fine.txt:hidden"[..], b"CON", b"nul.txt", b"sub/COM1.log", b"LPT1",
            b"trailing.", b"what?.txt",
        ] {
            assert_refused(name, b'0', b"");
        }
    }

    #[cfg(windows)]
    #[test]
    fn folders_with_links_are_not_encrypted() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("docs");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("a.txt"), b"a").unwrap();
        // Creating symlinks needs Developer Mode or admin; skip if not allowed here.
        if std::os::windows::fs::symlink_file(src.join("a.txt"), src.join("link.txt")).is_err() {
            eprintln!("skipped: this account can't create symbolic links");
            return;
        }
        match encrypt_path(&src, None, &pw(), &opts()) {
            Err(Error::FolderHasLinks(links)) => assert_eq!(links, vec![src.join("link.txt")]),
            other => panic!("expected FolderHasLinks, got {other:?}"),
        }
        assert!(!dir.path().join("docs.radlock").exists());
    }
}

mod recovery_data {
    use super::*;
    use radlock::header::COPY_FOOTER_LEN;
    use radlock::ops::decrypt;
    use radlock::recovery::{DATA_PER_GROUP, PARITY_PER_GROUP};

    const SHARD: usize = CHUNK as usize + TAG_LEN;
    const GROUP: usize = (DATA_PER_GROUP + PARITY_PER_GROUP) * SHARD;

    /// Byte offset of data chunk `i` (all groups before it are full).
    fn chunk_at(i: usize) -> usize {
        HEADER_LEN + (i / DATA_PER_GROUP) * GROUP + (i % DATA_PER_GROUP) * SHARD
    }

    /// Byte offset of parity shard `p` of full group `g`.
    fn parity_at(g: usize, p: usize) -> usize {
        HEADER_LEN + g * GROUP + DATA_PER_GROUP * SHARD + p * SHARD
    }

    fn encrypted_r(len: usize) -> (tempfile::TempDir, std::path::PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let plain = dir.path().join("a.bin");
        fs::write(&plain, data(len)).unwrap();
        let enc = encrypt_path(&plain, None, &pw(), &ropts()).unwrap();
        fs::remove_file(&plain).unwrap();
        (dir, enc)
    }

    fn flip(path: &Path, positions: &[usize]) {
        let mut b = fs::read(path).unwrap();
        for &p in positions {
            b[p] ^= 0x5a;
        }
        fs::write(path, b).unwrap();
    }

    #[test]
    fn roundtrips_every_shape_and_reports_no_repairs() {
        let c = CHUNK as usize;
        for len in [0, 1, c - 1, c, 64 * c, 64 * c + 1, 65 * c, 200 * c + 7] {
            let (dir, enc) = encrypted_r(len);
            assert!(radlock::inspect(&enc).unwrap().recovery);
            let out = dir.path().join("out.bin");
            let d = decrypt(&enc, Some(&out), &pw(), false).unwrap();
            assert_eq!(fs::read(&out).unwrap(), data(len), "len {len}");
            assert!(!d.was_repaired(), "len {len}");
        }
    }

    #[test]
    fn overhead_is_about_six_percent() {
        let len = 640 * CHUNK as usize; // 10 full groups
        let (_d, enc) = encrypted_r(len);
        let size = fs::metadata(&enc).unwrap().len() as f64;
        let overhead = size / len as f64 - 1.0;
        assert!((0.06..0.09).contains(&overhead), "overhead {overhead}");
    }

    #[test]
    fn repairs_up_to_four_damaged_chunks_per_group() {
        let len = 150 * CHUNK as usize + 300; // groups of 64, 64, 23 chunks
        let (dir, enc) = encrypted_r(len);
        let last_chunk = 150;
        flip(
            &enc,
            &[
                chunk_at(0) + 5,            // group 0: first chunk
                chunk_at(63) + 900,         // group 0: last chunk
                parity_at(0, 2) + 7,        // group 0: a parity shard (not counted)
                chunk_at(64) + 1,           // group 1: four chunks
                chunk_at(70) + 1,
                chunk_at(99) + 1000,
                chunk_at(127) + 3,
                chunk_at(last_chunk) + 10,  // group 2: the short final chunk
            ],
        );
        let out = dir.path().join("out.bin");
        let d = decrypt(&enc, Some(&out), &pw(), false).unwrap();
        assert_eq!(fs::read(&out).unwrap(), data(len));
        assert_eq!(d.repaired_chunks, 7);
        assert!(!d.used_header_copy);
    }

    #[test]
    fn verify_reports_repairable_damage_without_changing_the_file() {
        let (_dir, enc) = encrypted_r(100 * CHUNK as usize);
        flip(&enc, &[chunk_at(3) + 2, chunk_at(70) + 9]);
        let before = fs::read(&enc).unwrap();
        let v = radlock::verify(&enc, &pw()).unwrap();
        assert_eq!((v.repaired_chunks, v.used_header_copy), (2, false));
        assert!(v.was_repaired());
        assert_eq!(fs::read(&enc).unwrap(), before, "verify must not write");

        // Chunk 3 plus four more makes five in group 0: one more than can be rebuilt.
        flip(&enc, &[chunk_at(4), chunk_at(5), chunk_at(6), chunk_at(7)]);
        assert!(matches!(radlock::verify(&enc, &pw()), Err(Error::Unrepairable)));
    }

    #[test]
    fn five_damaged_chunks_in_one_group_is_too_many() {
        let (dir, enc) = encrypted_r(100 * CHUNK as usize);
        flip(&enc, &[chunk_at(1), chunk_at(2), chunk_at(3), chunk_at(4), chunk_at(5)]);
        let out = dir.path().join("out.bin");
        assert!(matches!(decrypt(&enc, Some(&out), &pw(), false), Err(Error::Unrepairable)));
        assert!(!out.exists());
    }

    #[test]
    fn damage_in_data_and_parity_counts_together() {
        // 3 data + 2 parity = 5 lost shards in one group: not repairable.
        let (dir, enc) = encrypted_r(100 * CHUNK as usize);
        flip(&enc, &[chunk_at(1), chunk_at(2), chunk_at(3), parity_at(0, 0), parity_at(0, 3)]);
        let out = dir.path().join("out.bin");
        assert!(matches!(decrypt(&enc, Some(&out), &pw(), false), Err(Error::Unrepairable)));
    }

    #[test]
    fn damaged_header_falls_back_to_the_copy() {
        // Wiped header start, and separately a damaged key slot.
        for wipe in [0..HEADER_LEN, 32 + 60..32 + 70] {
            let (dir, enc) = encrypted_r(3000);
            let mut b = fs::read(&enc).unwrap();
            for x in &mut b[wipe.clone()] {
                *x = 0;
            }
            fs::write(&enc, b).unwrap();
            let out = dir.path().join("out.bin");
            let d = decrypt(&enc, Some(&out), &pw(), false).unwrap();
            assert_eq!(fs::read(&out).unwrap(), data(3000), "{wipe:?}");
            assert!(d.used_header_copy, "{wipe:?}");
            // A wrong password is still just a wrong password.
            assert!(decrypt(&enc, Some(&dir.path().join("x")), &Credentials::password(b"no"), false)
                .is_err());
        }
    }

    #[test]
    fn both_headers_damaged_fails_cleanly() {
        let (dir, enc) = encrypted_r(3000);
        let mut b = fs::read(&enc).unwrap();
        let n = b.len();
        for x in b[..HEADER_LEN].iter_mut() {
            *x = 0;
        }
        for x in b[n - COPY_FOOTER_LEN - HEADER_LEN..n - COPY_FOOTER_LEN].iter_mut() {
            *x = 0;
        }
        fs::write(&enc, b).unwrap();
        let out = dir.path().join("out.bin");
        assert!(decrypt(&enc, Some(&out), &pw(), false).is_err());
        assert!(!out.exists());
    }

    #[test]
    fn truncation_appending_and_group_swaps_are_still_detected() {
        let len = 130 * CHUNK as usize;
        let (dir, enc) = encrypted_r(len);
        let original = fs::read(&enc).unwrap();
        let out = dir.path().join("out.bin");
        let fails = |bytes: &[u8]| {
            fs::write(&enc, bytes).unwrap();
            let r = decrypt(&enc, Some(&out), &pw(), false);
            assert!(!out.exists());
            r.is_err()
        };
        assert!(fails(&original[..original.len() - 100]), "truncated tail");
        assert!(fails(&original[..original.len() - GROUP]), "dropped a group");
        let mut longer = original.clone();
        longer.extend_from_slice(&[7u8; 2000]);
        assert!(fails(&longer), "appended data");
        let mut swapped = original.clone();
        let (g0, g1) = (HEADER_LEN, HEADER_LEN + GROUP);
        let a = original[g0..g0 + GROUP].to_vec();
        let b = original[g1..g1 + GROUP].to_vec();
        swapped[g0..g0 + GROUP].copy_from_slice(&b);
        swapped[g1..g1 + GROUP].copy_from_slice(&a);
        assert!(fails(&swapped), "swapped groups");
    }

    #[test]
    fn folders_are_repaired_too() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("docs");
        fs::create_dir_all(src.join("n")).unwrap();
        fs::write(src.join("n/big.bin"), data(90_000)).unwrap();
        let enc = encrypt_path(&src, None, &pw(), &ropts()).unwrap();
        flip(&enc, &[chunk_at(10) + 4, chunk_at(40) + 4]);
        let out = dir.path().join("restored");
        let d = decrypt(&enc, Some(&out), &pw(), false).unwrap();
        assert_eq!(fs::read(out.join("n/big.bin")).unwrap(), data(90_000));
        assert_eq!(d.repaired_chunks, 2);
    }

    #[test]
    fn password_change_updates_both_header_copies() {
        let (dir, enc) = encrypted_r(5000);
        let new = Credentials::password(b"new password");
        radlock::change_credentials(&enc, &pw(), &new).unwrap();
        // Wipe the start: only the (rewritten) copy remains, and it has the new password.
        let mut b = fs::read(&enc).unwrap();
        for x in &mut b[..HEADER_LEN] {
            *x = 0;
        }
        fs::write(&enc, b).unwrap();
        let out = dir.path().join("out.bin");
        assert!(decrypt(&enc, Some(&out), &pw(), false).is_err());
        let d = decrypt(&enc, Some(&out), &new, false).unwrap();
        assert!(d.used_header_copy);
        assert_eq!(fs::read(&out).unwrap(), data(5000));
    }

    #[test]
    fn password_change_heals_a_damaged_header() {
        let (dir, enc) = encrypted_r(5000);
        flip(&enc, &[40, 100]); // damage the key slot at the start
        let new = Credentials::password(b"new password");
        radlock::change_credentials(&enc, &pw(), &new).unwrap();
        let d = decrypt(&enc, Some(&dir.path().join("o")), &new, false).unwrap();
        assert!(!d.used_header_copy, "the start header should be rewritten intact");
    }

    #[test]
    fn interrupted_password_change_restores_both_copies() {
        let (dir, enc) = encrypted_r(5000);
        let original = fs::read(&enc).unwrap();
        let header = original[..HEADER_LEN].to_vec();
        fs::write(dir.path().join("a.bin.radlock-rekey"), &header).unwrap();
        // Simulate a crash after both copies were half-written.
        let mut torn = original.clone();
        let n = torn.len();
        for x in torn[HEADER_LEN - 30..HEADER_LEN].iter_mut() {
            *x = 0;
        }
        for x in torn[n - COPY_FOOTER_LEN - 30..n - COPY_FOOTER_LEN].iter_mut() {
            *x = 0;
        }
        fs::write(&enc, torn).unwrap();
        decrypt(&enc, Some(&dir.path().join("o")), &pw(), false).unwrap();
        assert_eq!(fs::read(&enc).unwrap(), original);
    }

    /// Slow: 1 GB with production settings. Run with `cargo test --release -- --ignored`.
    #[test]
    #[ignore]
    fn large_file_timing_with_and_without_recovery() {
        let dir = tempfile::tempdir().unwrap();
        let plain = dir.path().join("big.bin");
        fs::write(&plain, data(1024 * 1024 * 1024)).unwrap();
        for recovery in [false, true] {
            let opts = EncryptOptions {
                recovery,
                ..EncryptOptions::default()
            };
            let enc = dir.path().join(format!("big-{recovery}.radlock"));
            let t = std::time::Instant::now();
            encrypt_path(&plain, Some(&enc), &pw(), &opts).unwrap();
            let e = t.elapsed();
            let t = std::time::Instant::now();
            let out = dir.path().join(format!("out-{recovery}"));
            decrypt(&enc, Some(&out), &pw(), false).unwrap();
            eprintln!(
                "1 GB recovery={recovery}: encrypt {e:?}, decrypt {:?}, size {} MB",
                t.elapsed(),
                fs::metadata(&enc).unwrap().len() / 1_000_000
            );
            fs::remove_file(out).unwrap();
        }
    }
}

mod combined_items {
    use super::*;
    use radlock::{encrypt_items, encrypt_items_and_delete};

    /// Two files and a folder side by side, like a multi-selection in Explorer.
    fn selection() -> (tempfile::TempDir, Vec<std::path::PathBuf>) {
        let dir = tempfile::tempdir().unwrap();
        let a = dir.path().join("report.pdf");
        let b = dir.path().join("notes.txt");
        let c = dir.path().join("Photos");
        fs::write(&a, data(5000)).unwrap();
        fs::write(&b, b"notes").unwrap();
        fs::create_dir_all(c.join("2024")).unwrap();
        fs::write(c.join("2024/img.jpg"), data(3000)).unwrap();
        (dir, vec![a, b, c])
    }

    #[test]
    fn combined_archive_decrypts_to_a_folder_of_the_items() {
        let (dir, items) = selection();
        let out = dir.path().join("report and 2 more.radlock");
        encrypt_items(&items, &out, &pw(), &opts()).unwrap();
        assert!(items.iter().all(|i| i.exists()), "originals kept");
        let info = radlock::inspect(&out).unwrap();
        assert_eq!(info.kind, radlock::PayloadKind::Folder);

        let restored = dir.path().join("restored");
        decrypt_path(&out, Some(&restored), &pw(), false).unwrap();
        assert_eq!(fs::read(restored.join("report.pdf")).unwrap(), data(5000));
        assert_eq!(fs::read(restored.join("notes.txt")).unwrap(), b"notes");
        assert_eq!(fs::read(restored.join("Photos/2024/img.jpg")).unwrap(), data(3000));
    }

    #[test]
    fn combined_with_recovery_and_delete_originals() {
        let (dir, items) = selection();
        let out = dir.path().join("bundle.radlock");
        encrypt_items_and_delete(&items, &out, &pw(), &ropts()).unwrap();
        assert!(items.iter().all(|i| !i.exists()), "originals deleted");
        assert!(radlock::inspect(&out).unwrap().recovery);
        let names: Vec<_> = fs::read_dir(dir.path()).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert_eq!(names, vec!["bundle.radlock"], "no leftovers");
        let restored = dir.path().join("bundle");
        decrypt_path(&out, None, &pw(), false).unwrap();
        assert_eq!(fs::read(restored.join("notes.txt")).unwrap(), b"notes");
    }

    #[test]
    fn refuses_existing_output_duplicates_and_output_inside_an_item() {
        let (dir, items) = selection();
        let out = dir.path().join("x.radlock");
        fs::write(&out, b"old").unwrap();
        assert!(matches!(encrypt_items(&items, &out, &pw(), &opts()), Err(Error::OutputExists(_))));
        assert_eq!(fs::read(&out).unwrap(), b"old");

        let inside = items[2].join("x.radlock");
        assert!(matches!(encrypt_items(&items, &inside, &pw(), &opts()), Err(Error::Usage(_))));

        let dup = vec![items[0].clone(), items[0].clone()];
        let out2 = dir.path().join("y.radlock");
        assert!(matches!(encrypt_items(&dup, &out2, &pw(), &opts()), Err(Error::Usage(_))));
        assert!(!out2.exists());
    }

    #[cfg(windows)]
    #[test]
    fn open_item_blocks_delete_and_changes_nothing() {
        let (dir, items) = selection();
        let held = fs::File::open(&items[1]).unwrap();
        let out = dir.path().join("bundle.radlock");
        assert!(matches!(
            encrypt_items_and_delete(&items, &out, &pw(), &opts()),
            Err(Error::FilesInUse(_))
        ));
        assert!(!out.exists());
        assert!(items.iter().all(|i| i.exists()));
        drop(held);
    }

    #[cfg(windows)]
    #[test]
    fn links_among_items_are_refused() {
        let (dir, mut items) = selection();
        let link = dir.path().join("link.txt");
        if std::os::windows::fs::symlink_file(&items[1], &link).is_err() {
            eprintln!("skipped: this account can't create symbolic links");
            return;
        }
        items.push(link);
        let out = dir.path().join("bundle.radlock");
        assert!(matches!(encrypt_items(&items, &out, &pw(), &opts()), Err(Error::FolderHasLinks(_))));
        assert!(!out.exists());
    }
}

/// Files written by a later version may carry key slot types this version doesn't know.
mod newer_slot_types {
    use super::*;
    use radlock::header::{read_header, AnyHeader, Slot, SLOT_LEN};

    /// Rewrites `enc` with an extra slot of `kind` in front of its own. The body
    /// authenticates only the header's fixed part, so it is reused byte for byte.
    fn add_unknown_slot(enc: &Path, kind: u8) -> [u8; SLOT_LEN] {
        let bytes = fs::read(enc).unwrap();
        let mut r = bytes.as_slice();
        let AnyHeader::V2(mut h) = read_header(&mut r).unwrap() else {
            panic!("expected v2")
        };
        let mut raw = [0xC3; SLOT_LEN];
        raw[0] = kind;
        h.slots.insert(0, Slot::Unknown(Box::new(raw)));
        let mut out = h.to_bytes();
        out.extend_from_slice(r);
        fs::write(enc, out).unwrap();
        raw
    }

    fn encrypted() -> (tempfile::TempDir, std::path::PathBuf, Vec<u8>) {
        let dir = tempfile::tempdir().unwrap();
        let plain = dir.path().join("a.bin");
        let original = data(3 * CHUNK as usize + 9);
        fs::write(&plain, &original).unwrap();
        let enc = encrypt_path(&plain, None, &pw(), &opts()).unwrap();
        fs::remove_file(&plain).unwrap();
        (dir, enc, original)
    }

    #[test]
    fn file_still_opens_with_the_password() {
        let (dir, enc, original) = encrypted();
        add_unknown_slot(&enc, 42);
        assert!(!radlock::needs_keyfile(&enc).unwrap());
        let out = dir.path().join("out.bin");
        decrypt_path(&enc, Some(&out), &pw(), false).unwrap();
        assert_eq!(fs::read(&out).unwrap(), original);
    }

    #[test]
    fn changing_the_password_keeps_the_unknown_slot() {
        let (dir, enc, original) = encrypted();
        let raw = add_unknown_slot(&enc, 42);
        let new = Credentials::password(b"another password");
        radlock::change_credentials(&enc, &pw(), &new).unwrap();

        let AnyHeader::V2(h) = read_header(&mut fs::File::open(&enc).unwrap()).unwrap() else {
            panic!("expected v2")
        };
        assert_eq!(h.slots[0], Slot::Unknown(Box::new(raw)));
        let out = dir.path().join("out.bin");
        decrypt_path(&enc, Some(&out), &new, false).unwrap();
        assert_eq!(fs::read(&out).unwrap(), original);
    }

    #[test]
    fn only_unknown_slots_asks_for_a_newer_version() {
        let (dir, enc, _) = encrypted();
        add_unknown_slot(&enc, 42);
        // Replace the password slot (now second) with another unknown one.
        let mut bytes = fs::read(&enc).unwrap();
        let second = radlock::header::FIXED_LEN + 1 + SLOT_LEN;
        bytes[second] = 43;
        fs::write(&enc, bytes).unwrap();
        let out = dir.path().join("out.bin");
        assert!(matches!(
            decrypt_path(&enc, Some(&out), &pw(), false),
            Err(Error::NeedsNewerVersion)
        ));
        assert!(!out.exists());
    }
}

mod verify {
    use super::*;
    use radlock::verify;

    fn encrypted(len: usize) -> (tempfile::TempDir, std::path::PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let plain = dir.path().join("a.bin");
        fs::write(&plain, data(len)).unwrap();
        let enc = encrypt_path(&plain, None, &pw(), &opts()).unwrap();
        fs::remove_file(&plain).unwrap();
        (dir, enc)
    }

    fn entries(dir: &Path) -> usize {
        fs::read_dir(dir).unwrap().count()
    }

    #[test]
    fn intact_file_passes_and_nothing_is_written() {
        let (dir, enc) = encrypted(5 * CHUNK as usize + 3);
        let v = verify(&enc, &pw()).unwrap();
        assert!(!v.was_repaired());
        assert_eq!(entries(dir.path()), 1, "only the .radlock file");
    }

    #[test]
    fn wrong_password_fails() {
        let (_dir, enc) = encrypted(100);
        assert!(matches!(
            verify(&enc, &Credentials::password(b"wrong")),
            Err(Error::Authentication)
        ));
    }

    #[test]
    fn damage_anywhere_in_the_body_fails() {
        let len = 5 * CHUNK as usize;
        let (_dir, enc) = encrypted(len);
        let mut b = fs::read(&enc).unwrap();
        let last = b.len() - 1;
        b[last] ^= 1; // the final chunk's tag
        fs::write(&enc, &b).unwrap();
        assert!(matches!(verify(&enc, &pw()), Err(Error::Authentication)));
    }

    #[test]
    fn truncation_fails() {
        let (_dir, enc) = encrypted(5 * CHUNK as usize);
        let b = fs::read(&enc).unwrap();
        fs::write(&enc, &b[..b.len() - (CHUNK as usize + TAG_LEN)]).unwrap();
        assert!(verify(&enc, &pw()).is_err());
    }

    #[test]
    fn folders_verify_too() {
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join("Photos");
        fs::create_dir(&folder).unwrap();
        fs::write(folder.join("a.txt"), b"alpha").unwrap();
        let enc = encrypt_path(&folder, None, &pw(), &opts()).unwrap();
        assert!(!verify(&enc, &pw()).unwrap().was_repaired());
    }
}

mod compression {
    use super::*;
    use radlock::header::{read_header, AnyHeader};

    /// Deterministic bytes that don't compress (xorshift).
    fn noise(len: usize) -> Vec<u8> {
        let mut x: u64 = 0x2545_F491_4F6C_DD1D;
        (0..len)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x as u8
            })
            .collect()
    }

    fn text(len: usize) -> Vec<u8> {
        "Dear diary, today the padlock held. "
            .bytes()
            .cycle()
            .take(len)
            .collect()
    }

    fn auto() -> EncryptOptions {
        EncryptOptions {
            compression: Compression::Auto,
            ..opts()
        }
    }

    fn is_compressed(enc: &Path) -> bool {
        match read_header(&mut fs::File::open(enc).unwrap()).unwrap() {
            AnyHeader::V2(h) => h.compressed,
            AnyHeader::V1(..) => false,
        }
    }

    fn encrypt_bytes(dir: &Path, bytes: &[u8], o: &EncryptOptions) -> std::path::PathBuf {
        let plain = dir.join("a.bin");
        fs::write(&plain, bytes).unwrap();
        encrypt_path(&plain, Some(&dir.join("a.radlock")), &pw(), o).unwrap()
    }

    fn decrypts_to(enc: &Path, expected: &[u8]) {
        let out = enc.with_extension("out");
        decrypt_path(enc, Some(&out), &pw(), false).unwrap();
        assert_eq!(fs::read(&out).unwrap(), expected);
        fs::remove_file(out).unwrap();
    }

    #[test]
    fn text_is_compressed_automatically_and_roundtrips() {
        let dir = tempfile::tempdir().unwrap();
        let original = text(300_000);
        let enc = encrypt_bytes(dir.path(), &original, &auto());
        assert!(is_compressed(&enc));
        assert!(fs::metadata(&enc).unwrap().len() < original.len() as u64 / 10);
        decrypts_to(&enc, &original);
    }

    #[test]
    fn inspect_reports_compression_and_size() {
        let dir = tempfile::tempdir().unwrap();
        let enc = encrypt_bytes(dir.path(), &text(300_000), &auto());
        let info = radlock::inspect(&enc).unwrap();
        assert!(info.compressed);
        assert_eq!(info.size, fs::metadata(&enc).unwrap().len());

        fs::remove_file(&enc).unwrap();
        let plain = encrypt_bytes(dir.path(), &noise(10_000), &auto());
        assert!(!radlock::inspect(&plain).unwrap().compressed);
    }

    #[test]
    fn noise_and_tiny_files_are_not_compressed() {
        let dir = tempfile::tempdir().unwrap();
        for original in [noise(300_000), b"hi".to_vec(), Vec::new()] {
            let enc = encrypt_bytes(dir.path(), &original, &auto());
            assert!(!is_compressed(&enc), "len {}", original.len());
            decrypts_to(&enc, &original);
            fs::remove_file(enc).unwrap();
        }
    }

    #[test]
    fn never_and_always_override_the_sample() {
        let dir = tempfile::tempdir().unwrap();
        let t = text(50_000);
        let never = EncryptOptions {
            compression: Compression::Never,
            ..auto()
        };
        let enc = encrypt_bytes(dir.path(), &t, &never);
        assert!(!is_compressed(&enc));
        fs::remove_file(&enc).unwrap();

        let n = noise(50_000);
        let always = EncryptOptions {
            compression: Compression::Always,
            ..auto()
        };
        let enc = encrypt_bytes(dir.path(), &n, &always);
        assert!(is_compressed(&enc));
        decrypts_to(&enc, &n);
    }

    #[test]
    fn folders_and_combined_items_compress_and_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join("Notes");
        fs::create_dir_all(folder.join("sub")).unwrap();
        fs::write(folder.join("a.txt"), text(400_000)).unwrap();
        fs::write(folder.join("sub/b.txt"), text(2_000_000)).unwrap();
        fs::write(folder.join("noise.bin"), noise(10_000)).unwrap();
        let enc = encrypt_path(&folder, None, &pw(), &auto()).unwrap();
        assert!(is_compressed(&enc));
        let out = dir.path().join("restored");
        decrypt_path(&enc, Some(&out), &pw(), false).unwrap();
        assert_eq!(fs::read(out.join("sub/b.txt")).unwrap(), text(2_000_000));
        assert_eq!(fs::read(out.join("noise.bin")).unwrap(), noise(10_000));

        let combined = dir.path().join("both.radlock");
        let items = [folder.clone(), dir.path().join("restored")];
        radlock::encrypt_items(&items, &combined, &pw(), &auto()).unwrap();
        assert!(is_compressed(&combined));
        let out = dir.path().join("both");
        decrypt_path(&combined, Some(&out), &pw(), false).unwrap();
        assert_eq!(fs::read(out.join("Notes/a.txt")).unwrap(), text(400_000));
    }

    #[test]
    fn works_with_recovery_data_and_repairs_damage() {
        let dir = tempfile::tempdir().unwrap();
        let original = text(500_000);
        let o = EncryptOptions {
            recovery: true,
            ..auto()
        };
        let enc = encrypt_bytes(dir.path(), &original, &o);
        assert!(is_compressed(&enc));
        let mut b = fs::read(&enc).unwrap();
        b[HEADER_LEN + 10] ^= 0x40; // first chunk
        fs::write(&enc, b).unwrap();
        let v = radlock::verify(&enc, &pw()).unwrap();
        assert_eq!(v.repaired_chunks, 1);
        decrypts_to(&enc, &original);
    }

    #[test]
    fn password_change_keeps_the_flag() {
        let dir = tempfile::tempdir().unwrap();
        let original = text(100_000);
        let enc = encrypt_bytes(dir.path(), &original, &auto());
        let new = Credentials::password(b"new password here");
        radlock::change_credentials(&enc, &pw(), &new).unwrap();
        assert!(is_compressed(&enc));
        let out = dir.path().join("out");
        decrypt_path(&enc, Some(&out), &new, false).unwrap();
        assert_eq!(fs::read(&out).unwrap(), original);
    }

    #[test]
    fn clearing_the_flag_is_detected() {
        let dir = tempfile::tempdir().unwrap();
        let enc = encrypt_bytes(dir.path(), &text(100_000), &auto());
        let mut b = fs::read(&enc).unwrap();
        b[7] = 0; // pretend it isn't compressed
        fs::write(&enc, b).unwrap();
        let out = dir.path().join("out");
        assert!(matches!(
            decrypt_path(&enc, Some(&out), &pw(), false),
            Err(Error::Authentication)
        ));
        assert!(!out.exists());
    }

    #[test]
    fn verify_and_tamper_detection_still_work() {
        let dir = tempfile::tempdir().unwrap();
        let enc = encrypt_bytes(dir.path(), &text(200_000), &auto());
        assert!(!radlock::verify(&enc, &pw()).unwrap().was_repaired());
        let mut b = fs::read(&enc).unwrap();
        let mid = b.len() / 2;
        b[mid] ^= 1;
        fs::write(&enc, &b).unwrap();
        assert!(matches!(radlock::verify(&enc, &pw()), Err(Error::Authentication)));
        let out = dir.path().join("out");
        assert!(matches!(
            decrypt_path(&enc, Some(&out), &pw(), false),
            Err(Error::Authentication)
        ));
    }
}

/// "Delete the original" overwrites before deleting, but never through other names.
mod overwrite_before_delete {
    use super::*;

    #[test]
    fn a_hard_linked_original_keeps_its_other_name_intact() {
        let dir = tempfile::tempdir().unwrap();
        let original = dir.path().join("report.txt");
        let other = dir.path().join("also-report.txt");
        fs::write(&original, data(5000)).unwrap();
        fs::hard_link(&original, &other).unwrap();
        let enc = radlock::encrypt_and_delete(&original, None, &pw(), &opts()).unwrap();
        assert!(!original.exists());
        assert_eq!(fs::read(&other).unwrap(), data(5000));
        let out = dir.path().join("out.txt");
        decrypt_path(&enc, Some(&out), &pw(), false).unwrap();
        assert_eq!(fs::read(&out).unwrap(), data(5000));
    }

    #[test]
    fn deleting_leaves_no_temporary_files_behind() {
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join("Photos");
        fs::create_dir_all(folder.join("2025")).unwrap();
        fs::write(folder.join("2025/a.jpg"), data(70_000)).unwrap();
        fs::write(folder.join("b.jpg"), data(10)).unwrap();
        radlock::encrypt_and_delete(&folder, None, &pw(), &opts()).unwrap();
        let left: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(left, ["Photos.radlock"]);
    }
}

mod progress {
    use super::*;
    use radlock::{Progress, Stage};

    #[test]
    fn encrypting_counts_the_original_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let plain = dir.path().join("a.bin");
        fs::write(&plain, data(50_000)).unwrap();
        let p = Progress::new();
        let o = EncryptOptions {
            progress: p.clone(),
            ..opts()
        };
        encrypt_path(&plain, None, &pw(), &o).unwrap();
        assert_eq!((p.stage(), p.fraction()), (Stage::Encrypting, Some(1.0)));
    }

    #[test]
    fn folders_count_every_file() {
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join("f");
        fs::create_dir_all(folder.join("sub")).unwrap();
        fs::write(folder.join("a"), data(20_000)).unwrap();
        fs::write(folder.join("sub/b"), data(30_000)).unwrap();
        let p = Progress::new();
        let o = EncryptOptions {
            progress: p.clone(),
            ..opts()
        };
        encrypt_path(&folder, None, &pw(), &o).unwrap();
        // The archive adds headers, so it reaches the end (and stops there).
        assert_eq!(p.fraction(), Some(1.0));
    }

    #[test]
    fn decrypt_and_verify_read_the_whole_file() {
        for o in [opts(), ropts()] {
            let dir = tempfile::tempdir().unwrap();
            let plain = dir.path().join("a.bin");
            fs::write(&plain, data(50_000)).unwrap();
            let enc = encrypt_path(&plain, None, &pw(), &o).unwrap();

            let p = Progress::new();
            radlock::verify_with_progress(&enc, &pw(), &p).unwrap();
            assert_eq!(p.stage(), Stage::Checking);
            assert!(p.fraction().unwrap() > 0.95, "{:?}", p.fraction());

            let p = Progress::new();
            let out = dir.path().join("out.bin");
            radlock::decrypt_with_progress(&enc, Some(&out), &pw(), false, &p).unwrap();
            assert_eq!(p.stage(), Stage::Decrypting);
            assert!(p.fraction().unwrap() > 0.95, "{:?}", p.fraction());
        }
    }

    #[test]
    fn a_wrong_password_never_starts_decrypting() {
        let dir = tempfile::tempdir().unwrap();
        let plain = dir.path().join("a.bin");
        fs::write(&plain, data(1000)).unwrap();
        let enc = encrypt_path(&plain, None, &pw(), &opts()).unwrap();
        let p = Progress::new();
        let wrong = Credentials::password(b"nope");
        assert!(radlock::verify_with_progress(&enc, &wrong, &p).is_err());
        assert_eq!((p.stage(), p.fraction()), (Stage::Preparing, None));
    }

    #[test]
    fn encrypt_and_delete_ends_on_deleting() {
        let dir = tempfile::tempdir().unwrap();
        let plain = dir.path().join("a.bin");
        fs::write(&plain, data(10_000)).unwrap();
        let p = Progress::new();
        let o = EncryptOptions {
            progress: p.clone(),
            ..opts()
        };
        radlock::encrypt_and_delete(&plain, None, &pw(), &o).unwrap();
        assert_eq!(p.stage(), Stage::Deleting);
        assert!(!plain.exists());
    }
}
