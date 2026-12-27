//! Embeds the built browser app (`web/dist`, e2ee.md §12.2.1) in the server
//! binary. `web/dist` is committed and CI checks that it rebuilds byte for
//! byte from `web/`, so building the server never needs Node or a WASM
//! toolchain. Without the folder the table is empty and `/app/` answers 404.

use std::fs;
use std::path::Path;

fn main() {
    let dist = Path::new("web/dist");
    println!("cargo:rerun-if-changed=web/dist");

    let mut names: Vec<String> = fs::read_dir(dist)
        .map(|entries| {
            entries
                .filter_map(Result::ok)
                .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
                .filter_map(|e| e.file_name().into_string().ok())
                .collect()
        })
        .unwrap_or_default();
    names.sort();

    let mut out = String::from(
        "/// The files of `web/dist`, by name.\npub static FILES: &[(&str, &[u8])] = &[\n",
    );
    for name in &names {
        // The app is one flat folder of plain file names.
        assert!(
            name.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)),
            "unexpected file name in web/dist: {name}"
        );
        println!("cargo:rerun-if-changed=web/dist/{name}");
        out.push_str(&format!(
            "    ({name:?}, include_bytes!(concat!(env!(\"CARGO_MANIFEST_DIR\"), \"/web/dist/{name}\"))),\n"
        ));
    }
    out.push_str("];\n");

    let target = Path::new(&std::env::var("OUT_DIR").expect("OUT_DIR is set")).join("web_app.rs");
    fs::write(target, out).expect("write web_app.rs");
}
