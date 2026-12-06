//! The engine's identity crate draws the phrase of every new Warren wallet,
//! with its length beside the one reader. A crate of this workspace that
//! drew its own would keep its own length, and the wallets it creates would
//! drift from every other client's.

use std::path::{Path, PathBuf};

fn rust_sources(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("read a source directory") {
        let path = entry.expect("a directory entry").path();
        if path.is_dir() {
            if path.file_name().is_some_and(|n| n != "target") {
                rust_sources(&path, out);
            }
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

#[test]
fn no_client_crate_draws_a_phrase_of_its_own() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut sources = Vec::new();
    for krate in std::fs::read_dir(&crates).expect("read crates/") {
        let src = krate.expect("a crate entry").path().join("src");
        if src.is_dir() {
            rust_sources(&src, &mut sources);
        }
    }
    let needle = ["Mnemonic::", "generate("].concat();

    let drawing: Vec<_> = sources
        .iter()
        .filter(|p| {
            std::fs::read_to_string(p)
                .expect("read a source file")
                .contains(&needle)
        })
        .collect();

    assert!(
        drawing.is_empty(),
        "these draw a phrase instead of calling the engine's new_wallet_mnemonic: {drawing:?}"
    );
}
