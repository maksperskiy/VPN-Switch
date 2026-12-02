use std::env;
use std::fs;
use std::os::unix::fs::symlink;
use std::path::PathBuf;

fn main() {
    if env::var("CARGO_CFG_TARGET_OS").ok().as_deref() != Some("linux") {
        return;
    }

    let search = [
        "/usr/lib/x86_64-linux-gnu",
        "/usr/lib/aarch64-linux-gnu",
        "/usr/lib64",
        "/usr/lib",
    ];

    for dir in search {
        let so3 = PathBuf::from(format!("{dir}/libxdo.so.3"));
        let so = PathBuf::from(format!("{dir}/libxdo.so"));
        if so.exists() {
            println!("cargo:rustc-link-search=native={dir}");
            println!("cargo:rustc-link-lib=dylib=xdo");
            return;
        }
        if so3.exists() {
            // muda passes `-lxdo`; without libxdo-dev there is no libxdo.so — shim in OUT_DIR.
            let out = PathBuf::from(env::var("OUT_DIR").unwrap());
            let link = out.join("libxdo.so");
            let _ = fs::remove_file(&link);
            symlink(&so3, &link).expect("symlink libxdo.so -> libxdo.so.3");
            println!("cargo:rustc-link-search=native={}", out.display());
            println!("cargo:rustc-link-search=native={dir}");
            println!("cargo:rerun-if-changed={}", so3.display());
            return;
        }
    }
}
