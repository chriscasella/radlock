//! Embeds the program icon (assets/app.ico) into the Windows executables.
//! Regenerate the icons with `python assets/make_icons.py`.

fn main() {
    println!("cargo:rerun-if-changed=assets/app.ico");
    println!("cargo:rerun-if-changed=build.rs");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        #[cfg(windows)]
        {
            let mut res = winresource::WindowsResource::new();
            res.set_icon("assets/app.ico");
            res.compile().expect("failed to embed icon (is the Windows SDK installed?)");
        }
    }
}
