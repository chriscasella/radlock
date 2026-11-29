//! Windows 11 Explorer context menu handler for Radlock.
//!
//! Explorer only shows third-party commands on its new top-level right-click menu when
//! they are `IExplorerCommand` COM objects declared by an MSIX package. Radlock's
//! installer (`radlock::shell::package`) registers a manifest-only ("sparse") package
//! whose external location is the install dir, pointing Explorer at this DLL.
//!
//! The DLL does no cryptography. "Invoke" just starts `radlock-gui.exe <verb> <path>`
//! (found next to this DLL) once per selected item, like the classic registry verbs.
#![cfg(windows)]
#![allow(non_snake_case)]
// COM method names
// MSVC suggests marking DllCanUnloadNow PRIVATE; rustc generates the export list itself.
#![allow(unknown_lints, linker_messages)]

use std::ffi::c_void;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicIsize, AtomicUsize, Ordering};

use windows::Win32::Foundation::{
    CLASS_E_CLASSNOTAVAILABLE, CLASS_E_NOAGGREGATION, E_NOTIMPL, E_POINTER, HINSTANCE, HMODULE,
    S_FALSE, S_OK,
};
use windows::Win32::System::Com::{CoTaskMemFree, IBindCtx, IClassFactory, IClassFactory_Impl};
use windows::Win32::System::LibraryLoader::GetModuleFileNameW;
use windows::Win32::System::SystemServices::DLL_PROCESS_ATTACH;
use windows::Win32::UI::Shell::{
    IEnumExplorerCommand, IExplorerCommand, IExplorerCommand_Impl, IShellItemArray, SHStrDupW,
    ECF_DEFAULT, ECS_ENABLED, ECS_HIDDEN, SIGDN_FILESYSPATH,
};
use windows_core::{implement, IUnknown, Interface, Ref, BOOL, GUID, HRESULT, PCWSTR, PWSTR};

/// Must match `CLSID_ENCRYPT` in src/shell/package.rs (the package manifest).
const CLSID_ENCRYPT: GUID = GUID::from_u128(0x57508ea2_a053_4d15_91d7_265a625de942);
/// Must match `CLSID_DECRYPT` in src/shell/package.rs.
const CLSID_DECRYPT: GUID = GUID::from_u128(0xdce9ee82_4ce6_46aa_a6ab_49a1201f6196);

const GUI_EXE: &str = "radlock-gui.exe";
const EXT: &str = "radlock";
/// Same limit Explorer applies to classic verbs: beyond this many items, hide the command
/// rather than open dozens of password windows.
const MAX_ITEMS: u32 = 15;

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
        for p in paths {
            // Fire and forget: one password window per item, as with the classic menu.
            std::process::Command::new(&gui)
                .arg(self.verb.arg())
                .arg(&p)
                .spawn()
                .map_err(windows_core::Error::from)?;
        }
        Ok(())
    }

    fn GetFlags(&self) -> windows_core::Result<u32> {
        Ok(ECF_DEFAULT.0 as u32)
    }

    fn EnumSubCommands(&self) -> windows_core::Result<IEnumExplorerCommand> {
        Err(E_NOTIMPL.into())
    }
}

#[implement(IClassFactory)]
struct Factory {
    verb: Verb,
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
        let cmd: IExplorerCommand = Command::new(self.verb).into();
        // SAFETY: riid/ppv are valid per the checks above.
        unsafe { cmd.query(riid, ppv).ok() }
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
    let Some(verb) = Verb::from_clsid(&*clsid) else {
        return CLASS_E_CLASSNOTAVAILABLE;
    };
    let factory: IClassFactory = Factory { verb }.into();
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
    fn clsids_round_trip() {
        for v in [Verb::Encrypt, Verb::Decrypt] {
            assert!(Verb::from_clsid(&v.clsid()) == Some(v));
        }
    }
}
