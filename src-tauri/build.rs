use std::fs;
use std::path::Path;

fn load_env_value(key: &str, env_file: &Path) -> Option<String> {
    if let Ok(val) = std::env::var(key) {
        let trimmed = val.trim().to_string();
        if !trimmed.is_empty() {
            return Some(trimmed);
        }
    }
    if let Ok(contents) = fs::read_to_string(env_file) {
        for raw_line in contents.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some((k, v)) = line.split_once('=') {
                if k.trim() == key {
                    let cleaned = v.trim().trim_matches('"').trim_matches('\'').to_string();
                    if !cleaned.is_empty() {
                        return Some(cleaned);
                    }
                }
            }
        }
    }
    None
}

fn main() {
    let env_path = Path::new("../.env");
    println!("cargo:rerun-if-changed=../.env");
    for key in ["KURO_ADMIN_SALT", "KURO_ADMIN_PW_HASH_HEX"] {
        println!("cargo:rerun-if-env-changed={}", key);
        if let Some(val) = load_env_value(key, env_path) {
            println!("cargo:rustc-env={}={}", key, val);
        }
    }
    tauri_build::build();
}
