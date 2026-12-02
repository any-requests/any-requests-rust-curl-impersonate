// Detect whether the BoringSSL being linked carries
// SSL_CTX_set_server_padding_request (extension 4832).
//
// Stock BoringSSL has no such symbol; scripts/boringssl/chrome4832.patch adds
// it. The check reads the btls-sys bindings that this build produced, so it
// follows whichever BoringSSL btls-sys chose - prebuilt or source-built.
//
// The result becomes `cfg(chrome_4832)`, which gates the call so a default
// build still compiles and simply leaves the extension off.

use std::env;
use std::fs;
use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");

    let out_dir = match env::var_os("OUT_DIR") {
        Some(dir) => PathBuf::from(dir),
        None => return,
    };
    // See the comment in the crate's own `build.rs`: cargo and cargo-llvm-cov
    // lay out `build/<pkg>-<hash>/out` and `build/<pkg>/<hash>/out`
    // respectively, so the root is found by ascending to `build`.
    let build_root = match out_dir.ancestors().find(|dir| dir.file_name().is_some_and(|name| name == "build")) {
        Some(dir) => dir.to_path_buf(),
        None => return,
    };
    let target_dir = build_root;

    let mut found = false;
    if let Ok(entries) = fs::read_dir(&target_dir) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            // Cargo writes `<pkg>-<hash>/out`; cargo-llvm-cov writes
            // `<pkg>/<hash>/out` in its own target directory. Read both, or
            // the coverage build loses cfg(chrome_4832) and extension 4832
            // silently stops being sent there.
            let roots: Vec<std::path::PathBuf> = if name.starts_with("btls-sys-") {
                vec![entry.path()]
            } else if name == "btls-sys" {
                fs::read_dir(entry.path()).into_iter().flatten().flatten().map(|child| child.path()).collect()
            } else {
                continue;
            };
            for root in roots {
                let bindings = root.join("out").join("bindings.rs");
                println!("cargo:rerun-if-changed={}", bindings.display());
                if let Ok(text) = fs::read_to_string(&bindings) {
                    if text.contains("SSL_CTX_set_server_padding_request") {
                        found = true;
                        break;
                    }
                }
            }
            if found {
                break;
            }
        }
    }

    if found {
        println!("cargo:rustc-cfg=chrome_4832");
    }
}
