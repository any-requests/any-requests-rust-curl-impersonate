// Detect whether the BoringSSL this crate links carries Chromium's private
// ClientHello extensions.
//
// The vendored `vendor/btls-sys` applies `patches/boringssl-chrome-extensions.patch`
// unconditionally, so a plain `cargo build` - and therefore every CI run, every
// release archive and every downstream `path`/`git` consumer - links a BoringSSL
// that can send extension 4832 (server padding request), an empty ChannelID
// (30032) and exact-length padding (21). That is what makes `chrome160` match
// its capture instead of silently dropping 4832.
//
// The check reads the bindings btls-sys generated. A build that swaps in a
// stock btls-sys has no such symbol; this crate then compiles with
// `chrome_extensions` off and names the gap in the record's deviation.
//
// A build script is used rather than a runtime probe because the probe would
// have to reference the symbol itself, which is exactly what does not exist on
// a stock build. The script writes no files, so llvm-cov sees an ordinary
// compile.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};

/// The symbol only the patched BoringSSL exports.
const MARKER: &str = "SSL_CTX_set_server_padding_request";

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    // Re-run whenever the vendored btls-sys can produce different bindings:
    // its build script and the patch it applies. Cargo does not propagate
    // another crate's `rerun-if-changed` to this one.
    println!("cargo:rerun-if-changed=vendor/btls-sys/build/main.rs");
    println!("cargo:rerun-if-changed=vendor/btls-sys/patches/boringssl-chrome-extensions.patch");

    let out_dir = match env::var_os("OUT_DIR") {
        Some(dir) => PathBuf::from(dir),
        None => return,
    };
    // The directory every build unit's artifacts live in:
    //
    //   cargo         target/<profile>/build/<pkg>-<hash>/out
    //   cargo-llvm-cov target/<profile>/build/<pkg>/<hash>/out
    //
    // Ascend to the `build` directory instead of assuming one fixed depth:
    // llvm-cov's `<pkg>/<hash>` layout puts the root one level higher.
    let build_root = match out_dir.ancestors().find(|dir| dir.file_name().is_some_and(|name| name == "build")) {
        Some(dir) => dir.to_path_buf(),
        None => return,
    };

    let mut found = false;
    if let Ok(entries) = fs::read_dir(&build_root) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            // Cargo writes `<pkg>-<hash>/out`; cargo-llvm-cov, which runs
            // builds in its own target directory, writes `<pkg>/<hash>/out`.
            // Both layouts name the package `btls-sys`.
            let roots = if name.starts_with("btls-sys-") {
                vec![entry.path()]
            } else if name == "btls-sys" {
                fs::read_dir(entry.path()).into_iter().flatten().flatten().map(|child| child.path()).collect()
            } else {
                continue;
            };
            for root in roots {
                let bindings = root.join("out").join("bindings.rs");
                println!("cargo:rerun-if-changed={}", bindings.display());
                if contains_marker(&bindings) {
                    found = true;
                    break;
                }
            }
            if found {
                break;
            }
        }
    }

    if found {
        println!("cargo:rustc-cfg=chrome_extensions");
    }
}

fn contains_marker(bindings: &Path) -> bool {
    fs::read_to_string(bindings).is_ok_and(|text| text.contains(MARKER))
}
