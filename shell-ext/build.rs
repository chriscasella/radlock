//! Embeds version-info metadata into radlock_shell.dll (shown in file Properties;
//! required by code-signing services).

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        #[cfg(windows)]
        {
            let mut res = winresource::WindowsResource::new();
            res.set("ProductName", "Radlock");
            res.set("FileDescription", "Radlock Explorer context menu");
            res.compile()
                .expect("failed to embed version info (is the Windows SDK installed?)");
        }
    }
}
