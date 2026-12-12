//! Windows: the icon Explorer, shortcuts and the taskbar show for sshore.exe.

fn main() {
    println!("cargo::rerun-if-changed=assets/app/sshore.ico");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        winresource::WindowsResource::new().set_icon("assets/app/sshore.ico").compile().expect("embedding the Windows icon");
    }
}
