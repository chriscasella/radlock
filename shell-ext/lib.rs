//! Windows 11 Explorer context menu handler for Radlock.
//!
//! Explorer only shows third-party commands on its new top-level right-click menu when
//! they are `IExplorerCommand` COM objects declared by an MSIX package. Radlock's
//! installer (`radlock::shell::package`) registers a manifest-only ("sparse") package
//! whose external location is the install dir, pointing Explorer at this DLL.
//!
//! The DLL does no cryptography. "Invoke" just starts `radlock-gui.exe <verb> <path>`
//! (found next to this DLL) once per selected item, like the classic registry verbs.
//!
//! It also holds the `.radlock` **icon handler** (`IExtractIconW`, registered per user
//! by the installer): an encrypted folder and an encrypted file are both `.radlock`
//! files, so it reads the payload-kind byte from each file's header to pick the
//! folder or file icon.
#![cfg(windows)]
#![allow(non_snake_case)]
// COM method names
// MSVC suggests marking DllCanUnloadNow PRIVATE; rustc generates the export list itself.
#![allow(unknown_lints, linker_messages)]

use std::ffi::c_void;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicIsize, AtomicUsize, Ordering};

use windows::Win32::Foundation::{
    CLASS_E_CLASSNOTAVAILABLE, CLASS_E_NOAGGREGATION, E_NOTIMPL, E_POINTER, HINSTANCE, HMODULE,
    S_FALSE, S_OK,
};
use windows::Win32::System::Com::{
    CoTaskMemFree, IBindCtx, IClassFactory, IClassFactory_Impl, IPersistFile, IPersistFile_Impl,
    IPersist_Impl, STGM,
};
use windows::Win32::UI::WindowsAndMessaging::HICON;
use windows::Win32::System::LibraryLoader::GetModuleFileNameW;
use windows::Win32::System::SystemServices::DLL_PROCESS_ATTACH;
use windows::Win32::UI::Shell::{
    IEnumExplorerCommand, IExplorerCommand, IExplorerCommand_Impl, IExtractIconW,
    IExtractIconW_Impl, IShellItemArray, SHStrDupW, ECF_DEFAULT, ECS_ENABLED, ECS_HIDDEN,
    GIL_ASYNC, GIL_PERINSTANCE, SIGDN_FILESYSPATH,
};
use windows_core::{implement, IUnknown, Interface, Ref, BOOL, GUID, HRESULT, PCWSTR, PWSTR};

/// Must match `CLSID_ENCRYPT` in src/shell/package.rs (the package manifest).
const CLSID_ENCRYPT: GUID = GUID::from_u128(0x57508ea2_a053_4d15_91d7_265a625de942);
/// Must match `CLSID_DECRYPT` in src/shell/package.rs.
const CLSID_DECRYPT: GUID = GUID::from_u128(0xdce9ee82_4ce6_46aa_a6ab_49a1201f6196);
/// `.radlock` icon handler. Must match `ICON_HANDLER_CLSID` in src/shell.rs.
const CLSID_ICON: GUID = GUID::from_u128(0xe610efff_50d0_48e0_9de1_95eda9bf9c3d);

/// "Call me again without GIL_ASYNC" (winerror.h; not in the windows crate's Shell module).
const E_PENDING: HRESULT = HRESULT(0x8000_000A_u32 as i32);

/// Icons the installer writes next to this DLL.
const FILE_ICON: &str = "radlock-file.ico";
const FOLDER_ICON: &str = "radlock-folder.ico";

const GUI_EXE: &str = "radlock-gui.exe";
const EXT: &str = "radlock";
/// Above this many selected items the command is hidden. One window handles the whole
/// selection, so this just keeps the command line (and the window's list) sane.
const MAX_ITEMS: u32 = 100;
/// Windows' command-line limit is 32,767 characters; leave room for the exe and verb.
const MAX_COMMAND_LINE: usize = 32_000;

/// Live COM objects plus `LockServer` locks; Explorer may unload the DLL when zero.
static REFS: AtomicUsize = AtomicUsize::new(0);
static MODULE: AtomicIsize = AtomicIsize::new(0);

#[derive(Clone, Copy, PartialEq)]
enum Verb {
    Encrypt,
    Decrypt,
}

impl Verb {
    fn from_clsid(clsid: &GUID) -> Option<Self> {
        match *clsid {
            CLSID_ENCRYPT => Some(Verb::Encrypt),
            CLSID_DECRYPT => Some(Verb::Decrypt),
            _ => None,
        }
    }
    fn clsid(self) -> GUID {
        match self {
            Verb::Encrypt => CLSID_ENCRYPT,
            Verb::Decrypt => CLSID_DECRYPT,
        }
    }
    fn title(self) -> &'static str {
        match self {
            Verb::Encrypt => "Encrypt with Radlock",
            Verb::Decrypt => "Decrypt with Radlock",
        }
    }
    fn arg(self) -> &'static str {
        match self {
            Verb::Encrypt => "encrypt",
            Verb::Decrypt => "decrypt",
        }
    }
    /// Whether this command applies to the selection.
    fn applies_to(self, paths: &[PathBuf]) -> bool {
        if paths.is_empty() || paths.len() > MAX_ITEMS as usize {
            return false;
        }
        // Each path is passed quoted, plus a separating space.
        let line: usize = paths.iter().map(|p| p.as_os_str().len() + 3).sum();
        if line > MAX_COMMAND_LINE {
            return false;
        }
        match self {
            Verb::Decrypt => paths.iter().all(|p| is_radlock_file(p)),
            // Re-encrypting an encrypted file is never what someone means; folders are fine.
            Verb::Encrypt => !paths.iter().all(|p| is_radlock_file(p)),
        }
    }
}

fn is_radlock_file(p: &Path) -> bool {
    p.extension().is_some_and(|e| e.eq_ignore_ascii_case(EXT)) && p.is_file()
}

fn dll_dir() -> Option<PathBuf> {
    let module = HMODULE(MODULE.load(Ordering::Relaxed) as *mut c_void);
    let mut buf = vec![0u16; 32_768];
    // SAFETY: valid buffer; module is this DLL's handle (or null = host exe, unused).
    let n = unsafe { GetModuleFileNameW(Some(module), &mut buf) } as usize;
    if n == 0 || n >= buf.len() {
        return None;
    }
    let path = PathBuf::from(String::from_utf16_lossy(&buf[..n]));
    path.parent().map(Path::to_path_buf)
}

/// File-system paths of the selected items. Returns `None` if any item has none
/// (virtual items such as Control Panel entries or phones).
fn selection_paths(items: Option<&IShellItemArray>) -> Option<Vec<PathBuf>> {
    let items = items?;
    // SAFETY: plain COM calls on a valid interface; the PWSTR is freed with CoTaskMemFree.
    unsafe {
        let count = items.GetCount().ok()?;
        if count > MAX_ITEMS {
            return Some(Vec::new()); // too many: callers hide the command
        }
        let mut out = Vec::with_capacity(count as usize);
        for i in 0..count {
            let item = items.GetItemAt(i).ok()?;
            let name = item.GetDisplayName(SIGDN_FILESYSPATH).ok()?;
            let s = name.to_string();
            CoTaskMemFree(Some(name.0 as *const c_void));
            out.push(PathBuf::from(s.ok()?));
        }
        Some(out)
    }
}

fn dup(s: &str) -> windows_core::Result<PWSTR> {
    let wide: Vec<u16> = s.encode_utf16().chain(Some(0)).collect();
    // SAFETY: NUL-terminated buffer; SHStrDupW allocates with CoTaskMemAlloc for the caller.
    unsafe { SHStrDupW(PCWSTR(wide.as_ptr())) }
}

#[implement(IExplorerCommand)]
struct Command {
    verb: Verb,
}

impl Command {
    fn new(verb: Verb) -> Self {
        REFS.fetch_add(1, Ordering::SeqCst);
        Self { verb }
    }
}

impl Drop for Command {
    fn drop(&mut self) {
        REFS.fetch_sub(1, Ordering::SeqCst);
    }
}

impl IExplorerCommand_Impl for Command_Impl {
    fn GetTitle(&self, _items: Ref<'_, IShellItemArray>) -> windows_core::Result<PWSTR> {
        dup(self.verb.title())
    }

    fn GetIcon(&self, _items: Ref<'_, IShellItemArray>) -> windows_core::Result<PWSTR> {
        let dir = dll_dir().ok_or(E_NOTIMPL)?;
        dup(&format!("{},0", dir.join(GUI_EXE).display()))
    }

    fn GetToolTip(&self, _items: Ref<'_, IShellItemArray>) -> windows_core::Result<PWSTR> {
        Err(E_NOTIMPL.into())
    }

    fn GetCanonicalName(&self) -> windows_core::Result<GUID> {
        Ok(self.verb.clsid())
    }

    fn GetState(&self, items: Ref<'_, IShellItemArray>, _slow: BOOL) -> windows_core::Result<u32> {
        let show = selection_paths(items.as_ref()).is_some_and(|p| self.verb.applies_to(&p));
        Ok(if show {
            ECS_ENABLED.0 as u32
        } else {
            ECS_HIDDEN.0 as u32
        })
    }

    fn Invoke(
        &self,
        items: Ref<'_, IShellItemArray>,
        _bc: Ref<'_, IBindCtx>,
    ) -> windows_core::Result<()> {
        let paths = selection_paths(items.as_ref()).ok_or(E_POINTER)?;
        let gui = dll_dir().ok_or(E_NOTIMPL)?.join(GUI_EXE);
        // One window for the whole selection (it offers per-item or combined handling).
        std::process::Command::new(&gui)
            .arg(self.verb.arg())
            .args(&paths)
            .spawn()
            .map_err(windows_core::Error::from)?;
        Ok(())
    }

    fn GetFlags(&self) -> windows_core::Result<u32> {
        Ok(ECF_DEFAULT.0 as u32)
    }

    fn EnumSubCommands(&self) -> windows_core::Result<IEnumExplorerCommand> {
        Err(E_NOTIMPL.into())
    }
}

// ---------------------------------------------------------------------------
// .radlock icon handler
// ---------------------------------------------------------------------------

/// Header byte 6 is the payload kind in every format version: 0 = file, 1 = folder.
const KIND_OFFSET: usize = 6;
const KIND_FOLDER: u8 = 1;

/// True if `path` is a Radlock file holding a folder. Reads 7 bytes, but never opens
/// files that aren't stored locally (cloud placeholders, offline files): opening those
/// would download them just to draw an icon.
fn is_encrypted_folder(path: &Path) -> bool {
    use std::io::Read;
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_OFFLINE: u32 = 0x1000;
    const FILE_ATTRIBUTE_RECALL_ON_OPEN: u32 = 0x4_0000;
    const FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS: u32 = 0x40_0000;
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    let remote =
        FILE_ATTRIBUTE_OFFLINE | FILE_ATTRIBUTE_RECALL_ON_OPEN | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS;
    if meta.file_attributes() & remote != 0 {
        return false;
    }
    let mut head = [0u8; KIND_OFFSET + 1];
    std::fs::File::open(path)
        .and_then(|mut f| f.read_exact(&mut head))
        .is_ok()
        && &head[..4] == b"RDLK"
        && head[KIND_OFFSET] == KIND_FOLDER
}

/// Explorer gives it a `.radlock` path (IPersistFile::Load), then asks which icon to
/// show (IExtractIconW::GetIconLocation).
#[implement(IExtractIconW, IPersistFile)]
struct IconHandler {
    path: std::sync::Mutex<Option<PathBuf>>,
}

impl IconHandler {
    fn new() -> Self {
        REFS.fetch_add(1, Ordering::SeqCst);
        Self {
            path: std::sync::Mutex::new(None),
        }
    }
}

impl Drop for IconHandler {
    fn drop(&mut self) {
        REFS.fetch_sub(1, Ordering::SeqCst);
    }
}

impl IExtractIconW_Impl for IconHandler_Impl {
    fn GetIconLocation(
        &self,
        flags: u32,
        out: PWSTR,
        cap: u32,
        index: *mut i32,
        out_flags: *mut u32,
    ) -> windows_core::Result<()> {
        // Reading the header touches the disk; let Explorer call again off its UI thread.
        if flags & GIL_ASYNC != 0 {
            return Err(E_PENDING.into());
        }
        if out.is_null() || index.is_null() || out_flags.is_null() {
            return Err(E_POINTER.into());
        }
        let path = self
            .path
            .lock()
            .map_err(|_| E_POINTER)?
            .clone()
            .ok_or(E_POINTER)?;
        let icon = if is_encrypted_folder(&path) {
            FOLDER_ICON
        } else {
            FILE_ICON
        };
        let location = dll_dir().ok_or(E_NOTIMPL)?.join(icon);
        let wide: Vec<u16> = location.as_os_str().encode_wide().chain(Some(0)).collect();
        if wide.len() > cap as usize {
            return Err(E_POINTER.into());
        }
        // SAFETY: `out` holds `cap` u16s (checked above); index/out_flags are non-null.
        unsafe {
            std::ptr::copy_nonoverlapping(wide.as_ptr(), out.0, wide.len());
            *index = 0;
            // Each file can differ, but the icon itself is cached by location.
            *out_flags = GIL_PERINSTANCE;
        }
        Ok(())
    }

    fn Extract(
        &self,
        _file: &PCWSTR,
        _index: u32,
        _large: *mut HICON,
        _small: *mut HICON,
        _sizes: u32,
    ) -> windows_core::Result<()> {
        // S_FALSE: "extract it yourself from the location I gave".
        Err(S_FALSE.into())
    }
}

impl IPersist_Impl for IconHandler_Impl {
    fn GetClassID(&self) -> windows_core::Result<GUID> {
        Ok(CLSID_ICON)
    }
}

impl IPersistFile_Impl for IconHandler_Impl {
    fn IsDirty(&self) -> HRESULT {
        S_FALSE
    }

    fn Load(&self, file: &PCWSTR, _mode: STGM) -> windows_core::Result<()> {
        if file.is_null() {
            return Err(E_POINTER.into());
        }
        // SAFETY: COM passes a NUL-terminated path.
        let path = unsafe { file.to_string() }.map_err(|_| E_POINTER)?;
        *self.path.lock().map_err(|_| E_POINTER)? = Some(PathBuf::from(path));
        Ok(())
    }

    fn Save(&self, _file: &PCWSTR, _remember: BOOL) -> windows_core::Result<()> {
        Err(E_NOTIMPL.into())
    }

    fn SaveCompleted(&self, _file: &PCWSTR) -> windows_core::Result<()> {
        Err(E_NOTIMPL.into())
    }

    fn GetCurFile(&self) -> windows_core::Result<PWSTR> {
        Err(E_NOTIMPL.into())
    }
}

// ---------------------------------------------------------------------------
// COM plumbing
// ---------------------------------------------------------------------------

/// What a class factory creates.
#[derive(Clone, Copy)]
enum Class {
    Command(Verb),
    Icon,
}

impl Class {
    fn from_clsid(clsid: &GUID) -> Option<Self> {
        if *clsid == CLSID_ICON {
            return Some(Class::Icon);
        }
        Verb::from_clsid(clsid).map(Class::Command)
    }
}

#[implement(IClassFactory)]
struct Factory {
    class: Class,
}

impl IClassFactory_Impl for Factory_Impl {
    fn CreateInstance(
        &self,
        outer: Ref<'_, IUnknown>,
        riid: *const GUID,
        ppv: *mut *mut c_void,
    ) -> windows_core::Result<()> {
        if ppv.is_null() || riid.is_null() {
            return Err(E_POINTER.into());
        }
        // SAFETY: checked non-null; COM requires *ppv to be cleared on failure.
        unsafe { *ppv = std::ptr::null_mut() };
        if outer.is_some() {
            return Err(CLASS_E_NOAGGREGATION.into());
        }
        let obj: IUnknown = match self.class {
            Class::Command(verb) => IExplorerCommand::from(Command::new(verb)).cast()?,
            Class::Icon => IExtractIconW::from(IconHandler::new()).cast()?,
        };
        // SAFETY: riid/ppv are valid per the checks above.
        unsafe { obj.query(riid, ppv).ok() }
    }

    fn LockServer(&self, lock: BOOL) -> windows_core::Result<()> {
        if lock.as_bool() {
            REFS.fetch_add(1, Ordering::SeqCst);
        } else {
            REFS.fetch_sub(1, Ordering::SeqCst);
        }
        Ok(())
    }
}

#[no_mangle]
extern "system" fn DllMain(module: HINSTANCE, reason: u32, _reserved: *mut c_void) -> BOOL {
    if reason == DLL_PROCESS_ATTACH {
        MODULE.store(module.0 as isize, Ordering::Relaxed);
    }
    true.into()
}

/// # Safety
/// Called by COM with valid pointers.
#[no_mangle]
unsafe extern "system" fn DllGetClassObject(
    clsid: *const GUID,
    riid: *const GUID,
    ppv: *mut *mut c_void,
) -> HRESULT {
    if ppv.is_null() {
        return E_POINTER;
    }
    *ppv = std::ptr::null_mut();
    if clsid.is_null() || riid.is_null() {
        return E_POINTER;
    }
    let Some(class) = Class::from_clsid(&*clsid) else {
        return CLASS_E_CLASSNOTAVAILABLE;
    };
    let factory: IClassFactory = Factory { class }.into();
    factory.query(riid, ppv)
}

#[no_mangle]
extern "system" fn DllCanUnloadNow() -> HRESULT {
    if REFS.load(Ordering::SeqCst) == 0 {
        S_OK
    } else {
        S_FALSE
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verbs_apply_to_the_right_selections() {
        let dir = std::env::temp_dir().join(format!("radlock-shell-test-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("folder.radlock")).unwrap();
        let locked = dir.join("a.radlock");
        let plain = dir.join("b.txt");
        std::fs::write(&locked, b"x").unwrap();
        std::fs::write(&plain, b"x").unwrap();
        let folder = dir.join("folder.radlock");

        use std::slice::from_ref;
        assert!(Verb::Decrypt.applies_to(from_ref(&locked)));
        assert!(!Verb::Decrypt.applies_to(&[locked.clone(), plain.clone()]));
        assert!(!Verb::Decrypt.applies_to(from_ref(&folder)));
        assert!(!Verb::Encrypt.applies_to(from_ref(&locked)));
        assert!(Verb::Encrypt.applies_to(&[locked.clone(), plain.clone()]));
        assert!(Verb::Encrypt.applies_to(&[folder]));
        assert!(!Verb::Encrypt.applies_to(&[]));
        assert!(!Verb::Encrypt.applies_to(&vec![plain; MAX_ITEMS as usize + 1]));

        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn icon_handler_tells_folders_from_files() {
        let dir = std::env::temp_dir().join(format!("radlock-icon-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let write = |name: &str, bytes: &[u8]| {
            let p = dir.join(name);
            std::fs::write(&p, bytes).unwrap();
            p
        };
        // v2 and v1 headers both keep the payload kind at byte 6.
        assert!(is_encrypted_folder(&write("f2.radlock", b"RDLK\x02\x01\x01\x00rest")));
        assert!(is_encrypted_folder(&write("f1.radlock", b"RDLK\x01\x01\x01\x00rest")));
        assert!(!is_encrypted_folder(&write("file.radlock", b"RDLK\x02\x01\x00\x00rest")));
        assert!(!is_encrypted_folder(&write("junk.radlock", b"not radlock")));
        assert!(!is_encrypted_folder(&write("short.radlock", b"RDLK")));
        assert!(!is_encrypted_folder(&dir.join("missing.radlock")));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn clsids_round_trip() {
        for v in [Verb::Encrypt, Verb::Decrypt] {
            assert!(Verb::from_clsid(&v.clsid()) == Some(v));
        }
    }
}
