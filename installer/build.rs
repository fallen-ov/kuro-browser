//! Build script for the Kuro Setup installer.
//!
//! Copies the packed payload (`payload/kuro.exe.gz` + `payload/payload-meta.json`, produced by
//! `scripts/build-installer.ps1`) into `OUT_DIR` so `main.rs` can always
//! `include_bytes!(concat!(env!("OUT_DIR"), "/kuro.exe.gz"))`. When the payload has not been packed
//! yet (early `cargo check` / `cargo test`), a tiny *valid* placeholder gzip + matching meta JSON is
//! generated instead and `KURO_PAYLOAD_PLACEHOLDER=1` is exported, so the installer refuses to
//! install it (fail-closed) while the build itself never breaks.

use std::env;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use flate2::write::GzEncoder;
use flate2::Compression;
use sha2::{Digest, Sha256};

const PLACEHOLDER_BYTES: &[u8] = b"KURO-SETUP-PLACEHOLDER-PAYLOAD: run scripts/build-installer.ps1\n";

fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

fn write_placeholder(out_dir: &Path, version: &str) {
    let mut enc = GzEncoder::new(Vec::new(), Compression::best());
    enc.write_all(PLACEHOLDER_BYTES)
        .expect("placeholder gzip write failed");
    let gz = enc.finish().expect("placeholder gzip finish failed");
    let digest = Sha256::digest(PLACEHOLDER_BYTES);
    let meta = format!(
        "{{\"version\":\"{}\",\"uncompressedSize\":{},\"sha256\":\"{}\"}}",
        version,
        PLACEHOLDER_BYTES.len(),
        to_hex(digest.as_slice())
    );
    fs::write(out_dir.join("kuro.exe.gz"), gz).expect("cannot write placeholder kuro.exe.gz");
    fs::write(out_dir.join("payload-meta.json"), meta)
        .expect("cannot write placeholder payload-meta.json");
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=payload");
    println!("cargo:rerun-if-changed=payload/kuro.exe.gz");
    println!("cargo:rerun-if-changed=payload/payload-meta.json");
    println!("cargo:rerun-if-changed=icons/icon.ico");

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let version = env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| "0.0.0".into());

    let payload_dir = manifest_dir.join("payload");
    let gz_src = payload_dir.join("kuro.exe.gz");
    let meta_src = payload_dir.join("payload-meta.json");

    let real = gz_src.is_file()
        && meta_src.is_file()
        && fs::metadata(&gz_src).map(|m| m.len() > 18).unwrap_or(false)
        && fs::copy(&gz_src, out_dir.join("kuro.exe.gz")).is_ok()
        && fs::copy(&meta_src, out_dir.join("payload-meta.json")).is_ok();

    if !real {
        write_placeholder(&out_dir, &version);
    }
    println!(
        "cargo:rustc-env=KURO_PAYLOAD_PLACEHOLDER={}",
        if real { "0" } else { "1" }
    );

    tauri_build::build();
}
