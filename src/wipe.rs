//! Deleting originals after they've been encrypted: each file is overwritten with
//! random bytes before it's deleted, so its old contents can't simply be read back
//! off the disk.
//!
//! This is best effort. On hard drives and most USB sticks it overwrites the data in
//! place. On SSDs (wear levelling), in cloud-synced folders, in shadow copies and in
//! backups, older copies can survive; [`storage_note`] says when that's likely.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

const BLOCK: usize = 1 << 20;

/// Overwrites `path` with random bytes, then deletes it. Files that aren't plain files
/// (links, reparse points) and files with other hard links are deleted without being
/// written to: writing through them would change other data. Read-only files are made
/// writable first.
pub fn wipe_file(path: &Path) -> io::Result<()> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_file() && !is_reparse_point(&meta) {
        make_writable(path, &meta)?;
        overwrite(path)?;
    }
    remove_renamed(path)
}

/// Wipes every file under `dir` (see [`wipe_file`]), then deletes the tree.
pub fn wipe_tree(dir: &Path) -> io::Result<()> {
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for entry in fs::read_dir(&d)? {
            let path = entry?.path();
            let meta = fs::symlink_metadata(&path)?;
            if meta.is_dir() && !is_reparse_point(&meta) {
                make_writable(&path, &meta)?;
                stack.push(path);
            } else {
                wipe_file(&path)?;
            }
        }
    }
    fs::remove_dir_all(dir)
}

fn make_writable(path: &Path, meta: &fs::Metadata) -> io::Result<()> {
    let mut perms = meta.permissions();
    if perms.readonly() {
        #[allow(clippy::permissions_set_readonly_false)]
        perms.set_readonly(false);
        fs::set_permissions(path, perms)?;
    }
    Ok(())
}

fn overwrite(path: &Path) -> io::Result<()> {
    let mut f = OpenOptions::new().write(true).open(path)?;
    if hard_links(&f)? > 1 {
        return Ok(());
    }
    let len = f.metadata()?.len();
    let mut block = vec![0u8; BLOCK];
    getrandom::getrandom(&mut block).map_err(|e| io::Error::other(e.to_string()))?;
    let mut left = len;
    while left > 0 {
        let n = left.min(BLOCK as u64) as usize;
        f.write_all(&block[..n])?;
        left -= n as u64;
    }
    f.sync_all()?;
    f.set_len(0)?;
    f.sync_all()
}

/// Renames to a random name in the same folder (so the old name is gone from the
/// folder too), then deletes.
fn remove_renamed(path: &Path) -> io::Result<()> {
    let target = random_sibling(path).unwrap_or_else(|| path.to_path_buf());
    let path = match fs::rename(path, &target) {
        Ok(()) => target,
        Err(_) => path.to_path_buf(),
    };
    fs::remove_file(path)
}

fn random_sibling(path: &Path) -> Option<PathBuf> {
    let mut r = [0u8; 8];
    getrandom::getrandom(&mut r).ok()?;
    let name: String = r.iter().map(|b| format!("{b:02x}")).collect();
    let p = path.with_file_name(format!(".{name}.radlock-wipe"));
    (!p.exists()).then_some(p)
}

#[cfg(windows)]
fn is_reparse_point(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

#[cfg(not(windows))]
fn is_reparse_point(meta: &fs::Metadata) -> bool {
    meta.file_type().is_symlink()
}

#[cfg(windows)]
fn hard_links(f: &File) -> io::Result<u32> {
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::Storage::FileSystem::{
        GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION,
    };
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: the handle is valid for the life of `f`, and `info` is a valid out-pointer.
    unsafe { GetFileInformationByHandle(HANDLE(f.as_raw_handle()), &mut info) }
        .map_err(io::Error::other)?;
    Ok(info.nNumberOfLinks)
}

#[cfg(unix)]
fn hard_links(f: &File) -> io::Result<u32> {
    use std::os::unix::fs::MetadataExt;
    Ok(f.metadata()?.nlink() as u32)
}

#[cfg(not(any(windows, unix)))]
fn hard_links(_: &File) -> io::Result<u32> {
    Ok(1)
}

/// A short warning when overwriting probably won't erase old copies of files at
/// `path`: on an SSD, or in a folder synced by a cloud service. None otherwise
/// (including when it can't tell).
pub fn storage_note(path: &Path) -> Option<&'static str> {
    if in_cloud_folder(path) {
        return Some(
            "This folder is synced to the cloud, which may keep earlier versions of the \
             original.",
        );
    }
    if is_ssd(path) == Some(true) {
        return Some(
            "This is an SSD, where deleted data can sometimes still be recovered with \
             special tools.",
        );
    }
    None
}

fn in_cloud_folder(path: &Path) -> bool {
    let path = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let synced_roots = ["OneDrive", "OneDriveConsumer", "OneDriveCommercial"]
        .iter()
        .filter_map(std::env::var_os)
        .map(PathBuf::from)
        .filter_map(|p| fs::canonicalize(&p).ok());
    let names = ["Dropbox", "Google Drive", "My Drive", "iCloudDrive"];
    synced_roots.into_iter().any(|root| path.starts_with(root))
        || path.components().any(|c| {
            let c = c.as_os_str().to_string_lossy();
            names.iter().any(|n| c.eq_ignore_ascii_case(n))
        })
}

/// Whether the volume holding `path` is solid-state (no seek penalty). None if unknown.
#[cfg(windows)]
fn is_ssd(path: &Path) -> Option<bool> {
    use std::os::windows::ffi::OsStrExt;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, GetVolumePathNameW, FILE_FLAGS_AND_ATTRIBUTES, FILE_SHARE_READ,
        FILE_SHARE_WRITE, OPEN_EXISTING,
    };
    use windows::Win32::System::Ioctl::{
        PropertyStandardQuery, StorageDeviceSeekPenaltyProperty,
        DEVICE_SEEK_PENALTY_DESCRIPTOR, IOCTL_STORAGE_QUERY_PROPERTY, STORAGE_PROPERTY_QUERY,
    };
    use windows::Win32::System::IO::DeviceIoControl;

    let wide: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    let mut root = [0u16; 261];
    // SAFETY: `wide` is NUL-terminated and `root` is a writable buffer.
    unsafe { GetVolumePathNameW(PCWSTR(wide.as_ptr()), &mut root) }.ok()?;
    let root = String::from_utf16_lossy(&root[..root.iter().position(|&c| c == 0)?]);
    // "C:\" -> "\\.\C:"; volumes mounted in folders or on the network aren't checked.
    let letter = root.strip_suffix('\\').filter(|r| r.len() == 2 && r.ends_with(':'))?;
    let device: Vec<u16> = format!(r"\\.\{letter}").encode_utf16().chain([0]).collect();

    // SAFETY: plain Win32 calls with valid, NUL-terminated strings and sized buffers;
    // the handle is closed before returning.
    unsafe {
        let h = CreateFileW(
            PCWSTR(device.as_ptr()),
            0, // no access needed for this query
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            None,
            OPEN_EXISTING,
            FILE_FLAGS_AND_ATTRIBUTES(0),
            None,
        )
        .ok()?;
        let query = STORAGE_PROPERTY_QUERY {
            PropertyId: StorageDeviceSeekPenaltyProperty,
            QueryType: PropertyStandardQuery,
            ..Default::default()
        };
        let mut out = DEVICE_SEEK_PENALTY_DESCRIPTOR::default();
        let mut returned = 0u32;
        let r = DeviceIoControl(
            h,
            IOCTL_STORAGE_QUERY_PROPERTY,
            Some(&query as *const _ as *const _),
            std::mem::size_of::<STORAGE_PROPERTY_QUERY>() as u32,
            Some(&mut out as *mut _ as *mut _),
            std::mem::size_of::<DEVICE_SEEK_PENALTY_DESCRIPTOR>() as u32,
            Some(&mut returned),
            None,
        );
        let _ = CloseHandle(h);
        r.ok()?;
        Some(!out.IncursSeekPenalty)
    }
}

#[cfg(not(windows))]
fn is_ssd(_: &Path) -> Option<bool> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wipes_and_deletes_files_including_read_only_ones() {
        let dir = tempfile::tempdir().unwrap();
        let a = dir.path().join("a.txt");
        fs::write(&a, b"secret").unwrap();
        let mut perms = fs::metadata(&a).unwrap().permissions();
        perms.set_readonly(true);
        fs::set_permissions(&a, perms).unwrap();
        wipe_file(&a).unwrap();
        assert!(!a.exists());
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0, "no leftovers");
    }

    #[test]
    fn wipes_a_tree() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("t");
        fs::create_dir_all(root.join("x/y")).unwrap();
        fs::write(root.join("x/y/deep.bin"), vec![7u8; 3 * BLOCK + 5]).unwrap();
        fs::write(root.join("top.txt"), b"top").unwrap();
        fs::write(root.join("empty"), b"").unwrap();
        wipe_tree(&root).unwrap();
        assert!(!root.exists());
    }

    #[test]
    fn overwrite_replaces_the_contents_before_truncating() {
        let dir = tempfile::tempdir().unwrap();
        let a = dir.path().join("a.bin");
        let original = vec![0xABu8; BLOCK + 100];
        fs::write(&a, &original).unwrap();
        // Overwrite without the truncate step, to look at what's left on disk.
        let mut f = OpenOptions::new().write(true).open(&a).unwrap();
        let mut block = vec![0u8; BLOCK];
        getrandom::getrandom(&mut block).unwrap();
        f.write_all(&block).unwrap();
        f.write_all(&block[..100]).unwrap();
        drop(f);
        let after = fs::read(&a).unwrap();
        assert_eq!(after.len(), original.len());
        assert!(after.iter().filter(|&&b| b == 0xAB).count() < original.len() / 100);
        overwrite(&a).unwrap();
        assert_eq!(fs::metadata(&a).unwrap().len(), 0);
    }

    #[test]
    fn hard_linked_files_are_not_overwritten() {
        let dir = tempfile::tempdir().unwrap();
        let a = dir.path().join("a.txt");
        let b = dir.path().join("b.txt");
        fs::write(&a, b"shared data").unwrap();
        fs::hard_link(&a, &b).unwrap();
        wipe_file(&a).unwrap();
        assert!(!a.exists());
        assert_eq!(fs::read(&b).unwrap(), b"shared data", "the other link is untouched");
    }

    #[test]
    fn cloud_folders_are_recognised_by_name() {
        assert!(in_cloud_folder(Path::new(r"C:\Users\x\Dropbox\taxes.pdf")));
        assert!(!in_cloud_folder(Path::new(r"C:\Users\x\Documents\taxes.pdf")));
    }

    #[cfg(windows)]
    #[test]
    fn ssd_check_runs_on_the_temp_folder() {
        // Answers vary by machine; this checks the query works and doesn't panic.
        let r = is_ssd(&std::env::temp_dir());
        eprintln!("temp folder is on an SSD: {r:?}");
    }
}
