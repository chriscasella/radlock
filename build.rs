//! Embeds the program icon (assets/app.ico) and version info into the Windows executables.
//! Regenerate the icons with `python assets/make_icons.py`.

fn main() {
    println!("cargo:rerun-if-changed=assets/app.ico");
    println!("cargo:rerun-if-changed=build.rs");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        #[cfg(windows)]
        {
            let mut res = winresource::WindowsResource::new();
            res.set_icon("assets/app.ico");
            // Version-info metadata (shown in file Properties; required by code-signing
            // services). Product version comes from Cargo.toml.
            res.set("ProductName", "Radlock");
            res.set("FileDescription", "Radlock file encryption");
            res.compile().expect("failed to embed icon (is the Windows SDK installed?)");
        }
    }
}
