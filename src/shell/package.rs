//! Windows 11 top-level context menu: a sparse MSIX package for `radlock_shell.dll`.
//!
//! Explorer only puts third-party commands on its new right-click menu (instead of
//! under "Show more options") when they come from an MSIX package that declares
//! `windows.fileExplorerContextMenus` plus a COM server implementing `IExplorerCommand`.
//! Radlock isn't packaged, so it registers a *sparse* package: just a manifest and a
//! logo, whose "external location" is the install dir holding the real exe and DLL.
//!
//! Everything uses APIs and tools that ship with Windows, so end users need no SDK:
//! 1. Build the manifest and pack it (`IAppxPackageWriter`, appxpackaging).
//! 2. Packages must be signed by a certificate the machine trusts. Radlock has no
//!    commercial certificate, so we create a throwaway self-signed one and sign with it
//!    (`SignerSignEx2`, mssign32), then **delete its private key**. The certificate can
//!    never sign anything else, so trusting it adds no lasting risk.
//! 3. Trust it: Windows' deployment service only honours *machine-wide* trust for
//!    package signatures (per-user Trusted People fails with 0x800B0109), so ask once
//!    for admin approval and run Windows' own `certutil -addstore TrustedPeople`.
//! 4. Register with `PackageManager` (per-user, no admin), external location = the
//!    install dir.
//!
//! The package version is a hash of the manifest, so reinstalling or updating Radlock
//! skips all of this (and the prompt) unless the manifest itself changed. The DLL is
//! replaced in place. Uninstall removes the package and, with one more approval, the
//! certificate.

use std::ffi::c_void;
use std::path::Path;

use windows::core::{IUnknown, Interface, HSTRING, PCSTR, PCWSTR, PSTR, PWSTR};
use windows::Foundation::Uri;
use windows::Management::Deployment::{AddPackageOptions, PackageManager};
use windows::Win32::Foundation::{HANDLE, HWND, SYSTEMTIME};
use windows::Win32::Security::Cryptography::*;
use windows::Win32::Storage::Packaging::Appx::{
    AppxFactory, IAppxFactory, APPX_COMPRESSION_OPTION_NORMAL, APPX_PACKAGE_SETTINGS,
};
use windows::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CoUninitialize, CreateUri, IStream, CLSCTX_INPROC_SERVER,
    COINIT_MULTITHREADED, URI_CREATE_FLAGS,
};
use windows::Win32::System::SystemInformation::GetSystemTime;
use windows::Win32::UI::Shell::{SHCreateMemStream, SHCreateStreamOnFileEx};

/// Package identity. Changing these orphans packages registered by older versions.
const PACKAGE_NAME: &str = "Radlock.ExplorerMenu";
/// Subject of the per-install signing certificate; must equal the manifest Publisher.
const PUBLISHER: &str = "CN=Radlock Explorer Menu (signed on this PC)";
/// Must match the CLSIDs in shell-ext/lib.rs.
const CLSID_ENCRYPT: &str = "57508ea2-a053-4d15-91d7-265a625de942";
const CLSID_DECRYPT: &str = "dce9ee82-4ce6-46aa-a6ab-49a1201f6196";

pub(super) const DLL: &str = "radlock_shell.dll";
const LOGO: &[u8] = include_bytes!("../../assets/icon.png");

/// Common name in [`PUBLISHER`], as certutil matches it.
const PUBLISHER_CN: &str = "Radlock Explorer Menu (signed on this PC)";

/// "1.0.<hi>.<lo>" from a hash of the manifest: changes exactly when the manifest does,
/// so an unchanged registration can be kept across Radlock updates.
fn package_version() -> String {
    // FNV-1a: tiny and stable across builds and platforms.
    let h = manifest_with("0.0.0.0")
        .bytes()
        .fold(0x811c_9dc5u32, |h, b| {
            (h ^ b as u32).wrapping_mul(0x0100_0193)
        });
    format!("1.0.{}.{}", h >> 16, h & 0xffff)
}

fn manifest() -> String {
    manifest_with(&package_version())
}

fn manifest_with(version: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<Package
  xmlns="http://schemas.microsoft.com/appx/manifest/foundation/windows10"
  xmlns:uap="http://schemas.microsoft.com/appx/manifest/uap/windows10"
  xmlns:uap10="http://schemas.microsoft.com/appx/manifest/uap/windows10/10"
  xmlns:rescap="http://schemas.microsoft.com/appx/manifest/foundation/windows10/restrictedcapabilities"
  xmlns:desktop4="http://schemas.microsoft.com/appx/manifest/desktop/windows10/4"
  xmlns:desktop5="http://schemas.microsoft.com/appx/manifest/desktop/windows10/5"
  xmlns:com="http://schemas.microsoft.com/appx/manifest/com/windows10"
  IgnorableNamespaces="uap uap10 rescap desktop4 desktop5 com">
  <Identity Name="{PACKAGE_NAME}" Publisher="{PUBLISHER}" Version="{version}" ProcessorArchitecture="x64" />
  <Properties>
    <DisplayName>Radlock</DisplayName>
    <PublisherDisplayName>Radlock</PublisherDisplayName>
    <Logo>Assets\Logo.png</Logo>
    <uap10:AllowExternalContent>true</uap10:AllowExternalContent>
  </Properties>
  <Resources>
    <Resource Language="en-us" />
  </Resources>
  <Dependencies>
    <TargetDeviceFamily Name="Windows.Desktop" MinVersion="10.0.19041.0" MaxVersionTested="10.0.26100.0" />
  </Dependencies>
  <Capabilities>
    <rescap:Capability Name="runFullTrust" />
  </Capabilities>
  <Applications>
    <Application Id="Radlock" Executable="radlock-gui.exe" uap10:TrustLevel="mediumIL" uap10:RuntimeBehavior="win32App">
      <uap:VisualElements AppListEntry="none" DisplayName="Radlock" Description="Radlock Explorer menu"
        BackgroundColor="transparent" Square150x150Logo="Assets\Logo.png" Square44x44Logo="Assets\Logo.png" />
      <Extensions>
        <desktop4:Extension Category="windows.fileExplorerContextMenus">
          <desktop4:FileExplorerContextMenus>
            <desktop5:ItemType Type="*">
              <desktop5:Verb Id="RadlockEncrypt" Clsid="{CLSID_ENCRYPT}" />
              <desktop5:Verb Id="RadlockDecrypt" Clsid="{CLSID_DECRYPT}" />
            </desktop5:ItemType>
            <desktop5:ItemType Type="Directory">
              <desktop5:Verb Id="RadlockEncrypt" Clsid="{CLSID_ENCRYPT}" />
            </desktop5:ItemType>
          </desktop4:FileExplorerContextMenus>
        </desktop4:Extension>
        <com:Extension Category="windows.comServer">
          <com:ComServer>
            <com:SurrogateServer DisplayName="Radlock context menu">
              <com:Class Id="{CLSID_ENCRYPT}" Path="{DLL}" ThreadingModel="STA" />
              <com:Class Id="{CLSID_DECRYPT}" Path="{DLL}" ThreadingModel="STA" />
            </com:SurrogateServer>
          </com:ComServer>
        </com:Extension>
      </Extensions>
    </Application>
  </Applications>
</Package>
"#
    )
}

/// Runs `f` on a fresh thread with COM initialised as MTA, so callers (like the GUI's
/// STA UI thread) can block on WinRT async operations safely.
fn with_com<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    std::thread::spawn(move || {
        // SAFETY: balanced with CoUninitialize on this thread.
        unsafe { CoInitializeEx(None, COINIT_MULTITHREADED).ok() }
            .map_err(|e| format!("COM init failed: {e}"))?;
        let r = f();
        unsafe { CoUninitialize() };
        r
    })
    .join()
    .unwrap_or_else(|_| Err("package thread panicked".into()))
}

/// Registers the package, external location `dir` (must hold radlock-gui.exe and the
/// DLL). Keeps an identical existing registration; otherwise replaces it, which asks
/// for administrator approval once (to trust the new signing certificate).
pub fn register(dir: &Path) -> Result<(), String> {
    let dir = dir.to_path_buf();
    with_com(move || {
        if registered_version().as_deref() == Some(package_version().as_str()) {
            return Ok(());
        }
        remove_packages()?;
        let staging = tempfile::tempdir().map_err(|e| e.to_string())?;
        let msix = staging.path().join("radlock-menu.msix");
        pack(&msix).map_err(|e| format!("could not build the package: {e}"))?;

        let signer = Signer::new().map_err(|e| format!("could not create a signing key: {e}"))?;
        let signed = signer.sign(&msix);
        let cer = staging.path().join("radlock-menu.cer");
        let saved = std::fs::write(&cer, signer.public_der());
        drop(signer); // deletes the private key before anything is trusted
        signed.map_err(|e| format!("could not sign the package: {e}"))?;
        saved.map_err(|e| e.to_string())?;

        let cer_arg = format!("-f -addstore TrustedPeople \"{}\"", cer.display());
        run_certutil_elevated(&cer_arg)
            .map_err(|e| format!("could not trust the signing certificate: {e}"))?;
        add_package(&msix, &dir)
    })
}

/// Removes the package. With `remove_certificate`, also removes Radlock's signing
/// certificates from the machine store, which asks for administrator approval if any
/// exist; declining leaves them behind (harmless: their private keys no longer exist).
pub fn unregister(remove_certificate: bool) -> Result<(), String> {
    with_com(move || {
        remove_packages()?;
        if remove_certificate && trusted_cert_count() > 0 {
            let _ = run_certutil_elevated(&format!("-delstore TrustedPeople \"{PUBLISHER_CN}\""));
        }
        Ok(())
    })
}

/// Runs `%SystemRoot%\System32\certutil.exe <args>` elevated (one UAC prompt) and waits.
fn run_certutil_elevated(args: &str) -> Result<(), String> {
    use windows::Win32::Foundation::{CloseHandle, ERROR_CANCELLED};
    use windows::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject, INFINITE};
    use windows::Win32::UI::Shell::{
        ShellExecuteExW, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
    };
    use windows::Win32::UI::WindowsAndMessaging::SW_HIDE;

    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    let exe = wide(&format!(r"{root}\System32\certutil.exe"));
    let verb = wide("runas");
    let params = wide(args);
    let mut info = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC,
        lpVerb: PCWSTR(verb.as_ptr()),
        lpFile: PCWSTR(exe.as_ptr()),
        lpParameters: PCWSTR(params.as_ptr()),
        nShow: SW_HIDE.0,
        ..Default::default()
    };
    // SAFETY: all strings outlive the call; the process handle is closed below.
    unsafe {
        if let Err(e) = ShellExecuteExW(&mut info) {
            return Err(if e.code() == ERROR_CANCELLED.to_hresult() {
                "administrator approval was declined".into()
            } else {
                e.message()
            });
        }
        if info.hProcess.is_invalid() {
            return Err("certutil did not start".into());
        }
        WaitForSingleObject(info.hProcess, INFINITE);
        let mut code = 1u32;
        let got = GetExitCodeProcess(info.hProcess, &mut code);
        let _ = CloseHandle(info.hProcess);
        got.map_err(|e| e.message())?;
        if code != 0 {
            return Err(format!("certutil failed (exit code {code})"));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Packing
// ---------------------------------------------------------------------------

fn mem_stream(bytes: &[u8]) -> windows::core::Result<IStream> {
    // SAFETY: SHCreateMemStream copies the buffer.
    unsafe { SHCreateMemStream(Some(bytes)) }.ok_or_else(windows::core::Error::from_win32)
}

fn pack(out: &Path) -> windows::core::Result<()> {
    const STGM_WRITE: u32 = 0x1;
    const STGM_SHARE_EXCLUSIVE: u32 = 0x10;
    const STGM_CREATE: u32 = 0x1000;
    const FILE_ATTRIBUTE_NORMAL: u32 = 0x80;
    // SAFETY: COM calls with valid arguments; MTA initialised by `with_com`.
    unsafe {
        let factory: IAppxFactory = CoCreateInstance(&AppxFactory, None, CLSCTX_INPROC_SERVER)?;
        let file = SHCreateStreamOnFileEx(
            &HSTRING::from(out.as_os_str()),
            STGM_CREATE | STGM_WRITE | STGM_SHARE_EXCLUSIVE,
            FILE_ATTRIBUTE_NORMAL,
            true,
            None,
        )?;
        let sha256 = CreateUri(
            &HSTRING::from("http://www.w3.org/2001/04/xmlenc#sha256"),
            URI_CREATE_FLAGS(0),
            None,
        )?;
        let settings = APPX_PACKAGE_SETTINGS {
            forceZip32: false.into(),
            hashMethod: std::mem::ManuallyDrop::new(Some(sha256)),
        };
        let writer = factory.CreatePackageWriter(&file, &settings);
        drop(std::mem::ManuallyDrop::into_inner(settings.hashMethod));
        let writer = writer?;
        writer.AddPayloadFile(
            &HSTRING::from(r"Assets\Logo.png"),
            &HSTRING::from("image/png"),
            APPX_COMPRESSION_OPTION_NORMAL,
            &mem_stream(LOGO)?,
        )?;
        writer.Close(&mem_stream(manifest().as_bytes())?)?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Signing
// ---------------------------------------------------------------------------

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

/// A self-signed code-signing certificate whose CNG private key is deleted on drop.
struct Signer {
    key: NCRYPT_KEY_HANDLE,
    cert: *const CERT_CONTEXT,
}

impl Signer {
    fn new() -> windows::core::Result<Self> {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or_default();
        let mut container = wide(&format!(
            "Radlock-menu-signing-{}-{nonce}",
            std::process::id()
        ));
        let mut provider_name = wide("Microsoft Software Key Storage Provider");

        // SAFETY: standard CNG / CryptoAPI calls; every buffer outlives the call using it,
        // and on failure the half-made key is deleted before returning.
        unsafe {
            let mut prov = NCRYPT_PROV_HANDLE::default();
            NCryptOpenStorageProvider(&mut prov, MS_KEY_STORAGE_PROVIDER, 0)?;
            let mut key = NCRYPT_KEY_HANDLE::default();
            let created = NCryptCreatePersistedKey(
                prov,
                &mut key,
                BCRYPT_RSA_ALGORITHM,
                PCWSTR(container.as_ptr()),
                CERT_KEY_SPEC(0),
                NCRYPT_OVERWRITE_KEY_FLAG,
            );
            let _ = NCryptFreeObject(NCRYPT_HANDLE(prov.0));
            created?;
            let mut signer = Signer {
                key,
                cert: std::ptr::null(),
            };

            NCryptSetProperty(
                NCRYPT_HANDLE(key.0),
                NCRYPT_LENGTH_PROPERTY,
                &3072u32.to_le_bytes(),
                NCRYPT_FLAGS(0),
            )?;
            NCryptFinalizeKey(key, NCRYPT_FLAGS(0))?;

            let subject = encode_name(PUBLISHER)?;
            let subject_blob = CRYPT_INTEGER_BLOB {
                cbData: subject.len() as u32,
                pbData: subject.as_ptr() as *mut u8,
            };
            let prov_info = CRYPT_KEY_PROV_INFO {
                pwszContainerName: PWSTR(container.as_mut_ptr()),
                pwszProvName: PWSTR(provider_name.as_mut_ptr()),
                dwProvType: 0,
                dwFlags: CRYPT_KEY_FLAGS(0),
                cProvParam: 0,
                rgProvParam: std::ptr::null_mut(),
                dwKeySpec: 0,
            };
            let alg = CRYPT_ALGORITHM_IDENTIFIER {
                pszObjId: PSTR(szOID_RSA_SHA256RSA.0 as *mut u8),
                Parameters: CRYPT_INTEGER_BLOB::default(),
            };

            // Extended key usage: code signing. Basic constraints: not a CA.
            let mut code_signing = PSTR(szOID_PKIX_KP_CODE_SIGNING.0 as *mut u8);
            let eku = CTL_USAGE {
                cUsageIdentifier: 1,
                rgpszUsageIdentifier: &mut code_signing,
            };
            let eku = encode(X509_ENHANCED_KEY_USAGE, &eku as *const _ as *const c_void)?;
            let bc = CERT_BASIC_CONSTRAINTS2_INFO::default();
            let bc = encode(X509_BASIC_CONSTRAINTS2, &bc as *const _ as *const c_void)?;
            let mut exts = [
                CERT_EXTENSION {
                    pszObjId: PSTR(szOID_ENHANCED_KEY_USAGE.0 as *mut u8),
                    fCritical: false.into(),
                    Value: CRYPT_INTEGER_BLOB {
                        cbData: eku.len() as u32,
                        pbData: eku.as_ptr() as *mut u8,
                    },
                },
                CERT_EXTENSION {
                    pszObjId: PSTR(szOID_BASIC_CONSTRAINTS2.0 as *mut u8),
                    fCritical: true.into(),
                    Value: CRYPT_INTEGER_BLOB {
                        cbData: bc.len() as u32,
                        pbData: bc.as_ptr() as *mut u8,
                    },
                },
            ];
            let extensions = CERT_EXTENSIONS {
                cExtension: exts.len() as u32,
                rgExtension: exts.as_mut_ptr(),
            };

            // Valid from yesterday (clock skew) for 30 years. There's no timestamp, so the
            // signature is only valid while the certificate is.
            let mut start: SYSTEMTIME = GetSystemTime();
            let mut end = start;
            end.wYear += 30;
            if end.wMonth == 2 && end.wDay == 29 {
                end.wDay = 28;
            }
            start.wYear -= 1;
            if start.wMonth == 2 && start.wDay == 29 {
                start.wDay = 28;
            }

            let cert = CertCreateSelfSignCertificate(
                Some(HCRYPTPROV_OR_NCRYPT_KEY_HANDLE(key.0)),
                &subject_blob,
                CERT_CREATE_SELFSIGN_FLAGS(0),
                Some(&prov_info),
                Some(&alg),
                Some(&start),
                Some(&end),
                Some(&extensions),
            );
            if cert.is_null() {
                return Err(windows::core::Error::from_win32());
            }
            signer.cert = cert;
            Ok(signer)
        }
    }

    fn sign(&self, msix: &Path) -> windows::core::Result<()> {
        #[repr(C)]
        struct SignerSignEx2Params {
            dw_flags: u32,
            p_subject_info: *const SIGNER_SUBJECT_INFO,
            p_signing_cert: *const SIGNER_CERT,
            p_signature_info: *const SIGNER_SIGNATURE_INFO,
            p_provider_info: *const SIGNER_PROVIDER_INFO,
            dw_timestamp_flags: u32,
            psz_algorithm_oid: PCSTR,
            pwsz_timestamp_url: PCWSTR,
            p_crypt_attrs: *const CRYPT_ATTRIBUTES,
            p_sip_data: *const c_void,
            p_signer_context: *mut *mut SIGNER_CONTEXT,
            p_crypto_policy: *const c_void,
            p_reserved: *const c_void,
        }
        /// appxsip.h: the APPX SIP needs the parameters again and hands back state to release.
        #[repr(C)]
        struct AppxSipClientData {
            p_signer_params: *const SignerSignEx2Params,
            p_appx_sip_state: *mut c_void,
        }

        let path = wide(&msix.to_string_lossy());
        let mut file_info = SIGNER_FILE_INFO {
            cbSize: std::mem::size_of::<SIGNER_FILE_INFO>() as u32,
            pwszFileName: PCWSTR(path.as_ptr()),
            hFile: HANDLE::default(),
        };
        let mut index = 0u32;
        let subject = SIGNER_SUBJECT_INFO {
            cbSize: std::mem::size_of::<SIGNER_SUBJECT_INFO>() as u32,
            pdwIndex: &mut index,
            dwSubjectChoice: SIGNER_SUBJECT_FILE,
            Anonymous: SIGNER_SUBJECT_INFO_0 {
                pSignerFileInfo: &mut file_info,
            },
        };
        let mut store_info = SIGNER_CERT_STORE_INFO {
            cbSize: std::mem::size_of::<SIGNER_CERT_STORE_INFO>() as u32,
            pSigningCert: self.cert,
            dwCertPolicy: SIGNER_CERT_POLICY_CHAIN,
            hCertStore: HCERTSTORE::default(),
        };
        let cert = SIGNER_CERT {
            cbSize: std::mem::size_of::<SIGNER_CERT>() as u32,
            dwCertChoice: SIGNER_CERT_STORE,
            Anonymous: SIGNER_CERT_0 {
                pCertStoreInfo: &mut store_info,
            },
            hwnd: HWND::default(),
        };
        let signature = SIGNER_SIGNATURE_INFO {
            cbSize: std::mem::size_of::<SIGNER_SIGNATURE_INFO>() as u32,
            algidHash: CALG_SHA_256, // must match the package's block map hash
            dwAttrChoice: SIGNER_NO_ATTR,
            Anonymous: SIGNER_SIGNATURE_INFO_0 {
                pAttrAuthcode: std::ptr::null_mut(),
            },
            psAuthenticated: std::ptr::null_mut(),
            psUnauthenticated: std::ptr::null_mut(),
        };
        let mut context: *mut SIGNER_CONTEXT = std::ptr::null_mut();
        let params = SignerSignEx2Params {
            dw_flags: 0,
            p_subject_info: &subject,
            p_signing_cert: &cert,
            p_signature_info: &signature,
            p_provider_info: std::ptr::null(),
            dw_timestamp_flags: 0,
            psz_algorithm_oid: PCSTR::null(),
            pwsz_timestamp_url: PCWSTR::null(),
            p_crypt_attrs: std::ptr::null(),
            p_sip_data: std::ptr::null(),
            p_signer_context: &mut context,
            p_crypto_policy: std::ptr::null(),
            p_reserved: std::ptr::null(),
        };
        let mut sip = AppxSipClientData {
            p_signer_params: &params,
            p_appx_sip_state: std::ptr::null_mut(),
        };

        // SAFETY: mirrors Microsoft's "How to programmatically sign an app package"
        // sample; all pointers reference locals that outlive the call.
        let r = unsafe {
            SignerSignEx2(
                SIGNER_SIGN_FLAGS(0),
                &subject,
                &cert,
                &signature,
                None,
                None,
                PCSTR::null(),
                PCWSTR::null(),
                None,
                Some(&mut sip as *mut _ as *const c_void),
                &mut context,
                None,
                None,
            )
        };
        // SAFETY: release what the signer allocated, per the sample.
        unsafe {
            if !context.is_null() {
                let _ = SignerFreeSignerContext(context);
            }
            if !sip.p_appx_sip_state.is_null() {
                drop(IUnknown::from_raw(sip.p_appx_sip_state));
            }
        }
        r
    }

    /// The certificate alone (DER), without any reference to the private key.
    fn public_der(&self) -> Vec<u8> {
        // SAFETY: self.cert is a valid context for the lifetime of self.
        unsafe {
            let c = &*self.cert;
            std::slice::from_raw_parts(c.pbCertEncoded, c.cbCertEncoded as usize).to_vec()
        }
    }
}

impl Drop for Signer {
    fn drop(&mut self) {
        // SAFETY: handles were created in `new` and are released exactly once here.
        unsafe {
            if !self.cert.is_null() {
                let _ = CertFreeCertificateContext(Some(self.cert));
            }
            // Deleting also frees the handle.
            if NCryptDeleteKey(self.key, 0).is_err() {
                let _ = NCryptFreeObject(NCRYPT_HANDLE(self.key.0));
            }
        }
    }
}

fn encode_name(x500: &str) -> windows::core::Result<Vec<u8>> {
    let name = HSTRING::from(x500);
    let mut len = 0u32;
    // SAFETY: two-call size pattern with a buffer of the reported size.
    unsafe {
        CertStrToNameW(
            X509_ASN_ENCODING,
            &name,
            CERT_X500_NAME_STR,
            None,
            None,
            &mut len,
            None,
        )?;
        let mut buf = vec![0u8; len as usize];
        CertStrToNameW(
            X509_ASN_ENCODING,
            &name,
            CERT_X500_NAME_STR,
            None,
            Some(buf.as_mut_ptr()),
            &mut len,
            None,
        )?;
        buf.truncate(len as usize);
        Ok(buf)
    }
}

fn encode(kind: PCSTR, info: *const c_void) -> windows::core::Result<Vec<u8>> {
    let mut len = 0u32;
    // SAFETY: `info` points to the struct type that `kind` names.
    unsafe {
        CryptEncodeObjectEx(
            X509_ASN_ENCODING,
            kind,
            info,
            CRYPT_ENCODE_OBJECT_FLAGS(0),
            None,
            None,
            &mut len,
        )?;
        let mut buf = vec![0u8; len as usize];
        CryptEncodeObjectEx(
            X509_ASN_ENCODING,
            kind,
            info,
            CRYPT_ENCODE_OBJECT_FLAGS(0),
            None,
            Some(buf.as_mut_ptr() as *mut c_void),
            &mut len,
        )?;
        buf.truncate(len as usize);
        Ok(buf)
    }
}

/// Number of Radlock signing certificates in the machine's Trusted People store
/// (opened read-only, which needs no admin).
fn trusted_cert_count() -> usize {
    let Ok(ours) = encode_name(PUBLISHER) else {
        return 0;
    };
    let name = wide("TrustedPeople");
    // SAFETY: read-only open of a system store; enumeration frees each previous context.
    unsafe {
        let Ok(store) = CertOpenStore(
            CERT_STORE_PROV_SYSTEM_W,
            CERT_QUERY_ENCODING_TYPE(0),
            None,
            CERT_OPEN_STORE_FLAGS(
                (CERT_SYSTEM_STORE_LOCAL_MACHINE_ID << CERT_SYSTEM_STORE_LOCATION_SHIFT)
                    | CERT_STORE_READONLY_FLAG.0,
            ),
            Some(name.as_ptr() as *const c_void),
        ) else {
            return 0;
        };
        let mut n = 0;
        let mut c: *const CERT_CONTEXT = std::ptr::null();
        loop {
            c = CertEnumCertificatesInStore(store, Some(c));
            if c.is_null() {
                break;
            }
            let subject = &(*(*c).pCertInfo).Subject;
            if std::slice::from_raw_parts(subject.pbData, subject.cbData as usize) == ours {
                n += 1;
            }
        }
        let _ = CertCloseStore(Some(store), 0);
        n
    }
}

// ---------------------------------------------------------------------------
// Registration
// ---------------------------------------------------------------------------

fn file_uri(p: &Path) -> windows::core::Result<Uri> {
    Uri::CreateUri(&HSTRING::from(format!(
        "file:///{}",
        p.to_string_lossy().replace('\\', "/")
    )))
}

fn add_package(msix: &Path, external: &Path) -> Result<(), String> {
    let fail = |e: windows::core::Error| format!("could not register the package: {}", e.message());
    let pm = PackageManager::new().map_err(fail)?;
    let opts = AddPackageOptions::new().map_err(fail)?;
    opts.SetExternalLocationUri(&file_uri(external).map_err(fail)?)
        .map_err(fail)?;
    let op = pm
        .AddPackageByUriAsync(&file_uri(msix).map_err(fail)?, &opts)
        .map_err(fail)?;
    // A failed deployment can still complete the async operation "successfully"; the
    // outcome is in the DeploymentResult, so check its error code too.
    let result = op
        .get()
        .or_else(|e| op.GetResults().map_err(|_| e))
        .map_err(fail)?;
    let code = result.ExtendedErrorCode().map_err(fail)?;
    if code.is_ok() {
        return Ok(());
    }
    // The deployment result carries a much more useful message than the HRESULT.
    let detail = result
        .ErrorText()
        .map(|t| t.to_string())
        .unwrap_or_default();
    Err(format!(
        "could not register the package ({code}): {}",
        if detail.is_empty() {
            code.message()
        } else {
            detail
        }
    ))
}

fn remove_packages() -> Result<(), String> {
    let fail =
        |e: windows::core::Error| format!("could not remove the old package: {}", e.message());
    let pm = PackageManager::new().map_err(fail)?;
    let found = pm
        .FindPackagesByUserSecurityIdNamePublisher(
            &HSTRING::new(),
            &HSTRING::from(PACKAGE_NAME),
            &HSTRING::from(PUBLISHER),
        )
        .map_err(fail)?;
    for pkg in found {
        let name = pkg.Id().and_then(|id| id.FullName()).map_err(fail)?;
        pm.RemovePackageAsync(&name)
            .map_err(fail)?
            .get()
            .map_err(fail)?;
    }
    Ok(())
}

/// Version of our package registered for this user, if any. Call with COM initialised.
fn registered_version() -> Option<String> {
    let pm = PackageManager::new().ok()?;
    let found = pm
        .FindPackagesByUserSecurityIdNamePublisher(
            &HSTRING::new(),
            &HSTRING::from(PACKAGE_NAME),
            &HSTRING::from(PUBLISHER),
        )
        .ok()?;
    let pkg = found.into_iter().next()?;
    let v = pkg.Id().and_then(|id| id.Version()).ok()?;
    Some(format!(
        "{}.{}.{}.{}",
        v.Major, v.Minor, v.Build, v.Revision
    ))
}

/// True if our package is registered for this user.
pub fn is_registered() -> bool {
    with_com(|| Ok(registered_version().is_some())).unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_has_four_parts() {
        let v = package_version();
        assert_eq!(v.split('.').count(), 4);
        assert!(v.split('.').all(|p| p.parse::<u16>().is_ok()));
        assert_eq!(v, package_version(), "must be deterministic");
    }

    #[test]
    fn publisher_cn_matches_publisher() {
        assert_eq!(PUBLISHER, format!("CN={PUBLISHER_CN}"));
    }

    #[test]
    fn manifest_names_both_clsids_and_the_dll() {
        let m = manifest();
        assert!(m.contains(CLSID_ENCRYPT) && m.contains(CLSID_DECRYPT));
        assert!(m.contains(&format!("Path=\"{DLL}\"")));
        assert!(m.contains(&format!("Publisher=\"{PUBLISHER}\"")));
    }

    #[test]
    fn clsids_match_the_dll() {
        let dll_src = include_str!("../../shell-ext/lib.rs");
        for id in [CLSID_ENCRYPT, CLSID_DECRYPT] {
            let hex = format!("0x{}", id.replace('-', "_"));
            assert!(dll_src.contains(&hex), "{id} missing from shell-ext/lib.rs");
        }
    }

    /// Packs and signs for real, without touching any certificate store or registering.
    #[test]
    fn packs_and_signs() {
        with_com(|| {
            let dir = tempfile::tempdir().unwrap();
            let msix = dir.path().join("t.msix");
            pack(&msix).map_err(|e| format!("pack: {e}"))?;
            let signer = Signer::new().map_err(|e| format!("key: {e}"))?;
            signer.sign(&msix).map_err(|e| format!("sign: {e}"))?;
            let zip = std::fs::read(&msix).unwrap();
            let has = |n: &[u8]| zip.windows(n.len()).any(|w| w == n);
            assert!(has(b"AppxSignature.p7x"), "package was not signed");
            assert!(has(b"AppxManifest.xml"));
            Ok(())
        })
        .unwrap();
    }
}
