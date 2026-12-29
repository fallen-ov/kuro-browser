use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use ring::pbkdf2;
use ring::rand::{SecureRandom, SystemRandom};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{BufReader, Read};
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

const VAULT_PREFIX: &str = "enc:v1:";
const VAULT_AAD: &[u8] = b"kuro-local-vault-aes256gcm-v1";
const KEY_FILENAME: &str = "kuro.key";

// Salted PBKDF2-HMAC-SHA256 (120,000 rounds) verifier for Admin Panel password.
// Credentials are injected from local `.env` at build time (via build.rs) or runtime env vars;
// no personal password hash or salt is ever hardcoded in the public source code.
const ADMIN_PBKDF2_ITERS: u32 = 120_000;

fn parse_hex_32(hex: &str) -> Option<[u8; 32]> {
    let s = hex.trim();
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

fn load_admin_credentials() -> Option<([u8; 16], [u8; 32])> {
    let salt_str = std::env::var("KURO_ADMIN_SALT")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| option_env!("KURO_ADMIN_SALT").map(|s| s.to_string()))?;
    let hash_hex = std::env::var("KURO_ADMIN_PW_HASH_HEX")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| option_env!("KURO_ADMIN_PW_HASH_HEX").map(|s| s.to_string()))?;

    let salt_bytes = salt_str.as_bytes();
    if salt_bytes.len() != 16 {
        return None;
    }
    let mut salt = [0u8; 16];
    salt.copy_from_slice(salt_bytes);
    let pw_hash = parse_hex_32(&hash_hex)?;
    Some((salt, pw_hash))
}

const MAX_FAILED_LOGINS: u32 = 5;
const LOCKOUT_SECS: u64 = 30;
const ADMIN_SESSION_TTL_SECS: u64 = 900; // 15 minutes sliding window

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= std::hint::black_box(x ^ y);
    }
    std::hint::black_box(diff) == 0
}

pub fn is_sensitive_setting_key(key: &str) -> bool {
    matches!(
        key,
        "vt_api_key" | "ai_api_key" | "sync_token" | "sync_passphrase"
    )
}

/* ---------- Windows DPAPI (crypt32.dll) Master Key Sealing ---------- */

#[cfg(windows)]
mod win_dpapi {
    use std::ptr;

    #[repr(C)]
    struct DataBlob {
        cb_data: u32,
        pb_data: *mut u8,
    }

    const CRYPTPROTECT_UI_FORBIDDEN: u32 = 0x1;
    const ENTROPY: &[u8] = b"KuroBrowser::VaultMasterKey::v1";

    #[link(name = "crypt32")]
    extern "system" {
        fn CryptProtectData(
            p_data_in: *const DataBlob,
            sz_data_descr: *const u16,
            p_optional_entropy: *const DataBlob,
            pv_reserved: *mut core::ffi::c_void,
            p_prompt_struct: *mut core::ffi::c_void,
            dw_flags: u32,
            p_data_out: *mut DataBlob,
        ) -> i32;

        fn CryptUnprotectData(
            p_data_in: *const DataBlob,
            ppsz_data_descr: *mut *mut u16,
            p_optional_entropy: *const DataBlob,
            pv_reserved: *mut core::ffi::c_void,
            p_prompt_struct: *mut core::ffi::c_void,
            dw_flags: u32,
            p_data_out: *mut DataBlob,
        ) -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn LocalFree(h_mem: *mut core::ffi::c_void) -> *mut core::ffi::c_void;
    }

    pub fn protect(raw: &[u8]) -> Result<Vec<u8>, String> {
        let mut input = raw.to_vec();
        let mut entropy = ENTROPY.to_vec();
        let in_blob = DataBlob {
            cb_data: input.len() as u32,
            pb_data: input.as_mut_ptr(),
        };
        let ent_blob = DataBlob {
            cb_data: entropy.len() as u32,
            pb_data: entropy.as_mut_ptr(),
        };
        let mut out_blob = DataBlob {
            cb_data: 0,
            pb_data: ptr::null_mut(),
        };

        let ok = unsafe {
            CryptProtectData(
                &in_blob,
                ptr::null(),
                &ent_blob,
                ptr::null_mut(),
                ptr::null_mut(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out_blob,
            )
        };
        // Scrub temporary plaintext key copy
        for b in &mut input {
            *b = 0;
        }
        if ok == 0 || out_blob.pb_data.is_null() {
            return Err("DPAPI CryptProtectData failed".into());
        }
        let sealed =
            unsafe { std::slice::from_raw_parts(out_blob.pb_data, out_blob.cb_data as usize) }
                .to_vec();
        unsafe {
            LocalFree(out_blob.pb_data as *mut core::ffi::c_void);
        }
        Ok(sealed)
    }

    pub fn unprotect(sealed: &[u8]) -> Result<Vec<u8>, String> {
        let mut input = sealed.to_vec();
        let mut entropy = ENTROPY.to_vec();
        let in_blob = DataBlob {
            cb_data: input.len() as u32,
            pb_data: input.as_mut_ptr(),
        };
        let ent_blob = DataBlob {
            cb_data: entropy.len() as u32,
            pb_data: entropy.as_mut_ptr(),
        };
        let mut out_blob = DataBlob {
            cb_data: 0,
            pb_data: ptr::null_mut(),
        };

        let ok = unsafe {
            CryptUnprotectData(
                &in_blob,
                ptr::null_mut(),
                &ent_blob,
                ptr::null_mut(),
                ptr::null_mut(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out_blob,
            )
        };
        if ok == 0 || out_blob.pb_data.is_null() {
            return Err("DPAPI CryptUnprotectData failed".into());
        }
        let plain =
            unsafe { std::slice::from_raw_parts(out_blob.pb_data, out_blob.cb_data as usize) }
                .to_vec();
        unsafe {
            // Scrub DPAPI buffer before releasing
            std::ptr::write_bytes(out_blob.pb_data, 0, out_blob.cb_data as usize);
            LocalFree(out_blob.pb_data as *mut core::ffi::c_void);
        }
        Ok(plain)
    }
}

#[cfg(not(windows))]
mod win_dpapi {
    pub fn protect(raw: &[u8]) -> Result<Vec<u8>, String> {
        Ok(raw.to_vec())
    }
    pub fn unprotect(sealed: &[u8]) -> Result<Vec<u8>, String> {
        Ok(sealed.to_vec())
    }
}

/* ---------- AES-256-GCM Local Secrets Vault ---------- */

pub struct CryptoVault {
    master_key: Mutex<[u8; 32]>,
    dpapi_backed: bool,
    key_path: PathBuf,
}

impl CryptoVault {
    pub fn init(app_data_dir: &Path) -> Self {
        let _ = std::fs::create_dir_all(app_data_dir);
        let key_path = app_data_dir.join(KEY_FILENAME);

        if let Ok(sealed) = std::fs::read(&key_path) {
            if let Ok(mut plain) = win_dpapi::unprotect(&sealed) {
                if plain.len() == 32 {
                    let mut key = [0u8; 32];
                    key.copy_from_slice(&plain);
                    for b in &mut plain {
                        *b = 0;
                    }
                    return Self {
                        master_key: Mutex::new(key),
                        dpapi_backed: cfg!(windows),
                        key_path,
                    };
                }
                for b in &mut plain {
                    *b = 0;
                }
            }
        }

        let rng = SystemRandom::new();
        let mut key = [0u8; 32];
        rng.fill(&mut key).expect("OS CSPRNG failed to generate vault key");
        let dpapi_ok = match win_dpapi::protect(&key) {
            Ok(sealed) => std::fs::write(&key_path, sealed).is_ok() && cfg!(windows),
            Err(_) => false,
        };

        Self {
            master_key: Mutex::new(key),
            dpapi_backed: dpapi_ok,
            key_path,
        }
    }

    pub fn is_dpapi_backed(&self) -> bool {
        self.dpapi_backed
    }

    pub fn cipher_label(&self) -> &'static str {
        if self.dpapi_backed {
            "AES-256-GCM + Windows DPAPI"
        } else {
            "AES-256-GCM (Local Key)"
        }
    }

    fn encrypt_with_key(key_bytes: &[u8; 32], plaintext: &str) -> Result<String, String> {
        if plaintext.is_empty() {
            return Ok(String::new());
        }
        let unbound = UnboundKey::new(&AES_256_GCM, key_bytes)
            .map_err(|_| "AES-256 key init failed".to_string())?;
        let key = LessSafeKey::new(unbound);

        let rng = SystemRandom::new();
        let mut nonce_bytes = [0u8; 12];
        rng.fill(&mut nonce_bytes)
            .map_err(|_| "CSPRNG nonce generation failed".to_string())?;
        let nonce = Nonce::assume_unique_for_key(nonce_bytes);

        let mut in_out = plaintext.as_bytes().to_vec();
        key.seal_in_place_append_tag(nonce, Aad::from(VAULT_AAD), &mut in_out)
            .map_err(|_| "AES-256-GCM encryption failed".to_string())?;

        let mut combined = Vec::with_capacity(12 + in_out.len());
        combined.extend_from_slice(&nonce_bytes);
        combined.extend_from_slice(&in_out);
        Ok(format!("{}{}", VAULT_PREFIX, STANDARD.encode(combined)))
    }

    pub fn encrypt_secret(&self, plaintext: &str) -> Result<String, String> {
        if plaintext.is_empty() {
            return Ok(String::new());
        }
        if plaintext.starts_with(VAULT_PREFIX) {
            return Ok(plaintext.to_string());
        }

        let key_bytes = *self.master_key.lock().map_err(|_| "vault lock error")?;
        Self::encrypt_with_key(&key_bytes, plaintext)
    }

    pub fn decrypt_secret(&self, stored: &str) -> String {
        if stored.is_empty() {
            return String::new();
        }
        let Some(b64) = stored.strip_prefix(VAULT_PREFIX) else {
            // Backward-compatible fallback for pre-encryption plaintext settings
            return stored.to_string();
        };

        let Ok(combined) = STANDARD.decode(b64) else {
            return String::new();
        };
        if combined.len() <= 12 + 16 {
            return String::new();
        }

        let Ok(key_guard) = self.master_key.lock() else {
            return String::new();
        };
        let Ok(unbound) = UnboundKey::new(&AES_256_GCM, &*key_guard) else {
            return String::new();
        };
        let key = LessSafeKey::new(unbound);

        let mut nonce_bytes = [0u8; 12];
        nonce_bytes.copy_from_slice(&combined[..12]);
        let nonce = Nonce::assume_unique_for_key(nonce_bytes);

        let mut ct = combined[12..].to_vec();
        match key.open_in_place(nonce, Aad::from(VAULT_AAD), &mut ct) {
            Ok(plain) => String::from_utf8(plain.to_vec()).unwrap_or_default(),
            Err(_) => String::new(),
        }
    }

    /// Generates a brand-new 256-bit master key, seals it to a temp file, atomically
    /// re-encrypts all sensitive DB secrets inside a SQLite transaction, then swaps `kuro.key`
    /// and updates the in-memory key only after the transaction commits cleanly.
    pub fn rotate_master_key(&self, conn: &mut rusqlite::Connection) -> Result<usize, String> {
        // 1. Decrypt all sensitive settings & proxy passwords with the current key
        let mut plain_settings: Vec<(String, String)> = Vec::new();
        for key in ["vt_api_key", "ai_api_key", "sync_token", "sync_passphrase"] {
            let cur: Option<String> = conn
                .query_row(
                    "SELECT value FROM settings WHERE key = ?1",
                    rusqlite::params![key],
                    |r| r.get(0),
                )
                .ok();
            if let Some(v) = cur {
                if !v.is_empty() {
                    plain_settings.push((key.to_string(), self.decrypt_secret(&v)));
                }
            }
        }

        let mut plain_proxies: Vec<(i64, String)> = Vec::new();
        if let Ok(mut stmt) = conn.prepare("SELECT id, password FROM proxy_profiles") {
            if let Ok(rows) = stmt.query_map([], |r| {
                Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?))
            }) {
                for (id, pw) in rows.flatten() {
                    if !pw.is_empty() {
                        plain_proxies.push((id, self.decrypt_secret(&pw)));
                    }
                }
            }
        }

        // 2. Generate new 256-bit key & pre-encrypt all rows BEFORE touching disk key or live DB
        let rng = SystemRandom::new();
        let mut new_key = [0u8; 32];
        rng.fill(&mut new_key)
            .map_err(|_| "CSPRNG key rotation failed".to_string())?;

        let mut re_settings = Vec::with_capacity(plain_settings.len());
        for (k, plain) in &plain_settings {
            re_settings.push((k.clone(), Self::encrypt_with_key(&new_key, plain)?));
        }
        let mut re_proxies = Vec::with_capacity(plain_proxies.len());
        for (id, plain) in &plain_proxies {
            re_proxies.push((*id, Self::encrypt_with_key(&new_key, plain)?));
        }

        // 3. Stage sealed new key to temp file first so disk errors fail before DB mutation
        let sealed = win_dpapi::protect(&new_key)?;
        let tmp_path = self.key_path.with_extension("key.tmp");
        std::fs::write(&tmp_path, sealed)
            .map_err(|e| format!("Не удалось записать временный ключ: {}", e))?;

        // 4. Re-encrypt DB inside an atomic SQLite transaction
        let tx = conn.transaction().map_err(|e| {
            let _ = std::fs::remove_file(&tmp_path);
            e.to_string()
        })?;
        let mut count = 0usize;
        for (k, enc) in &re_settings {
            if let Err(e) = tx.execute(
                "UPDATE settings SET value = ?1 WHERE key = ?2",
                rusqlite::params![enc, k],
            ) {
                let _ = std::fs::remove_file(&tmp_path);
                return Err(e.to_string());
            }
            count += 1;
        }
        for (id, enc) in &re_proxies {
            if let Err(e) = tx.execute(
                "UPDATE proxy_profiles SET password = ?1 WHERE id = ?2",
                rusqlite::params![enc, id],
            ) {
                let _ = std::fs::remove_file(&tmp_path);
                return Err(e.to_string());
            }
            count += 1;
        }
        if let Err(e) = tx.commit() {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(e.to_string());
        }

        // 5. Atomically replace kuro.key and swap in-memory master key
        if let Err(e) = std::fs::rename(&tmp_path, &self.key_path) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(format!("Не удалось заменить файл ключа: {}", e));
        }

        {
            let mut guard = self.master_key.lock().map_err(|_| "vault lock error")?;
            *guard = new_key;
        }
        for b in &mut new_key {
            *b = 0;
        }

        Ok(count)
    }
}

/* ---------- Admin Authentication (PBKDF2-SHA256 + Constant-Time + Rate Limit) ---------- */

#[derive(Serialize, Clone)]
pub struct AdminLoginResult {
    pub ok: bool,
    pub token: String,
    pub ttl_secs: u64,
    pub message: String,
    pub locked_secs: u64,
}

struct AdminAuthState {
    failed_attempts: u32,
    locked_until: Option<Instant>,
    active_token: Option<String>,
    token_expires_at: Option<Instant>,
}

pub struct AdminAuthManager {
    credentials: Option<([u8; 16], [u8; 32])>,
    inner: Mutex<AdminAuthState>,
}

impl AdminAuthManager {
    pub fn new() -> Self {
        Self {
            credentials: load_admin_credentials(),
            inner: Mutex::new(AdminAuthState {
                failed_attempts: 0,
                locked_until: None,
                active_token: None,
                token_expires_at: None,
            }),
        }
    }

    #[cfg(test)]
    fn with_credentials(salt: [u8; 16], pw_hash: [u8; 32]) -> Self {
        Self {
            credentials: Some((salt, pw_hash)),
            inner: Mutex::new(AdminAuthState {
                failed_attempts: 0,
                locked_until: None,
                active_token: None,
                token_expires_at: None,
            }),
        }
    }

    pub fn login(&self, username: &str, password: &str) -> AdminLoginResult {
        let Some((salt, pw_hash)) = self.credentials else {
            return AdminLoginResult {
                ok: false,
                token: String::new(),
                ttl_secs: 0,
                message: "Админ-панель не настроена в этой сборке (задайте KURO_ADMIN_SALT и KURO_ADMIN_PW_HASH_HEX в .env).".into(),
                locked_secs: 0,
            };
        };

        let Ok(mut st) = self.inner.lock() else {
            return AdminLoginResult {
                ok: false,
                token: String::new(),
                ttl_secs: 0,
                message: "Ошибка блокировки авторизации".into(),
                locked_secs: 0,
            };
        };

        let now = Instant::now();
        if let Some(until) = st.locked_until {
            if now < until {
                let rem = until.duration_since(now).as_secs().max(1);
                return AdminLoginResult {
                    ok: false,
                    token: String::new(),
                    ttl_secs: 0,
                    message: format!("Слишком много попыток. Повторите через {} сек.", rem),
                    locked_secs: rem,
                };
            }
            st.locked_until = None;
            st.failed_attempts = 0;
        }

        // Accept both Latin "admin" and Cyrillic "админ" (case-insensitive)
        let user_norm = username.trim().to_lowercase();
        let user_ok = user_norm == "admin" || user_norm == "админ";

        let mut derived = [0u8; 32];
        pbkdf2::derive(
            pbkdf2::PBKDF2_HMAC_SHA256,
            NonZeroU32::new(ADMIN_PBKDF2_ITERS).unwrap(),
            &salt,
            password.as_bytes(),
            &mut derived,
        );
        let pass_ok = ct_eq(&derived, &pw_hash);
        // Scrub derived hash from stack
        for b in &mut derived {
            *b = 0;
        }

        if !user_ok || !pass_ok {
            st.failed_attempts += 1;
            if st.failed_attempts >= MAX_FAILED_LOGINS {
                st.locked_until = Some(now + Duration::from_secs(LOCKOUT_SECS));
                return AdminLoginResult {
                    ok: false,
                    token: String::new(),
                    ttl_secs: 0,
                    message: format!(
                        "Неверные данные. Вход заблокирован на {} сек. (анти-брутфорс).",
                        LOCKOUT_SECS
                    ),
                    locked_secs: LOCKOUT_SECS,
                };
            }
            let left = MAX_FAILED_LOGINS - st.failed_attempts;
            return AdminLoginResult {
                ok: false,
                token: String::new(),
                ttl_secs: 0,
                message: format!("Неверный логин или пароль. Осталось попыток: {}", left),
                locked_secs: 0,
            };
        }

        // Authenticated — mint fresh 256-bit CSPRNG session token
        let rng = SystemRandom::new();
        let mut tok_bytes = [0u8; 32];
        if rng.fill(&mut tok_bytes).is_err() {
            return AdminLoginResult {
                ok: false,
                token: String::new(),
                ttl_secs: 0,
                message: "Ошибка системного генератора случайных чисел".into(),
                locked_secs: 0,
            };
        }
        let mut token = String::with_capacity(64);
        for b in tok_bytes {
            token.push_str(&format!("{:02x}", b));
        }

        st.failed_attempts = 0;
        st.locked_until = None;
        st.active_token = Some(token.clone());
        st.token_expires_at = Some(now + Duration::from_secs(ADMIN_SESSION_TTL_SECS));

        AdminLoginResult {
            ok: true,
            token,
            ttl_secs: ADMIN_SESSION_TTL_SECS,
            message: "Доступ разрешён · Root-сессия Kuro активна".into(),
            locked_secs: 0,
        }
    }

    pub fn verify(&self, token: &str) -> Result<(), String> {
        let mut st = self.inner.lock().map_err(|_| "auth lock error".to_string())?;
        let now = Instant::now();
        let Some(ref expected) = st.active_token else {
            return Err("Сессия администратора не активна".into());
        };
        if st.token_expires_at.is_none_or(|exp| now >= exp) {
            st.active_token = None;
            st.token_expires_at = None;
            return Err("Сессия администратора истекла — войдите заново".into());
        }
        if !ct_eq(token.as_bytes(), expected.as_bytes()) {
            return Err("Недействительный токен администратора".into());
        }
        // Extend sliding session TTL
        st.token_expires_at = Some(now + Duration::from_secs(ADMIN_SESSION_TTL_SECS));
        Ok(())
    }

    pub fn logout(&self, token: &str) {
        if token.is_empty() {
            return;
        }
        if let Ok(mut st) = self.inner.lock() {
            if let Some(ref expected) = st.active_token {
                if ct_eq(token.as_bytes(), expected.as_bytes()) {
                    st.active_token = None;
                    st.token_expires_at = None;
                }
            }
        }
    }
}

/* ---------- Binary Self-Integrity SHA-256 ---------- */

pub fn compute_self_binary_sha256() -> (String, u64) {
    let Ok(exe_path) = std::env::current_exe() else {
        return ("unavailable".into(), 0);
    };
    let size = std::fs::metadata(&exe_path).map(|m| m.len()).unwrap_or(0);
    let Ok(file) = File::open(&exe_path) else {
        return ("unavailable".into(), size);
    };
    let mut reader = BufReader::with_capacity(64 * 1024, file);
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => hasher.update(&buf[..n]),
            Err(_) => return ("error".into(), size),
        }
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        hex.push_str(&format!("{:02x}", b));
    }
    (hex, size)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vault_aes_256_gcm_roundtrip_and_tamper_rejection() {
        let dir = std::env::temp_dir().join(format!(
            "kuro-vault-test-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let vault = CryptoVault::init(&dir);
        let secret = "sk-test-super-secret-api-key-999";
        let enc = vault.encrypt_secret(secret).unwrap();
        assert!(enc.starts_with(VAULT_PREFIX));
        assert_ne!(enc, secret);
        assert_eq!(vault.decrypt_secret(&enc), secret);

        // Tampering with ciphertext must fail authentication tag check
        let mut tampered = enc.clone();
        tampered.pop();
        tampered.push(if enc.ends_with('A') { 'B' } else { 'A' });
        assert_eq!(vault.decrypt_secret(&tampered), "");

        // Legacy plaintext fallback still reads cleanly
        assert_eq!(vault.decrypt_secret("legacy-plain-key"), "legacy-plain-key");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn admin_auth_constant_time_and_bruteforce_lockout() {
        let test_salt = *b"TestKuroSalt0001";
        let test_pass = "unit-test-only-passphrase";
        let mut test_hash = [0u8; 32];
        pbkdf2::derive(
            pbkdf2::PBKDF2_HMAC_SHA256,
            NonZeroU32::new(ADMIN_PBKDF2_ITERS).unwrap(),
            &test_salt,
            test_pass.as_bytes(),
            &mut test_hash,
        );
        let auth = AdminAuthManager::with_credentials(test_salt, test_hash);

        // Wrong password fails
        let bad = auth.login("admin", "wrong123");
        assert!(!bad.ok);
        assert!(bad.token.is_empty());

        // Valid Cyrillic "админ" + password succeeds
        let ok_ru = auth.login("админ", test_pass);
        assert!(ok_ru.ok);
        assert_eq!(ok_ru.token.len(), 64);
        assert!(auth.verify(&ok_ru.token).is_ok());
        assert!(auth.verify("forged-token").is_err());

        // Empty logout token MUST NOT invalidate active session
        auth.logout("");
        assert!(auth.verify(&ok_ru.token).is_ok());

        // Valid Latin "admin" + password succeeds
        let ok_en = auth.login("Admin", test_pass);
        assert!(ok_en.ok);
        assert!(auth.verify(&ok_en.token).is_ok());

        // Logout with matching token invalidates token
        auth.logout(&ok_en.token);
        assert!(auth.verify(&ok_en.token).is_err());

        // 5 consecutive failures trigger lockout
        for _ in 0..4 {
            assert!(!auth.login("admin", "bad").ok);
        }
        let locked = auth.login("admin", "bad");
        assert!(!locked.ok);
        assert!(locked.locked_secs > 0);
        // Even correct password is rejected during lockout
        let during_lock = auth.login("admin", test_pass);
        assert!(!during_lock.ok);
        assert!(during_lock.locked_secs > 0);
    }
}
